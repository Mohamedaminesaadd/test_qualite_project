"""Ollama provider.

Two channels to the same server, each used for what it is good at:

* **Inference** goes through CrewAI's ``LLM(model="ollama/<name>", base_url=...)``.
  In crewai 1.15.41 this resolves to the native ``OpenAICompatibleCompletion``
  client (Ollama's ``/v1`` endpoint via the OpenAI SDK), not LiteLLM. With a
  task's ``output_pydantic`` it sends a strict JSON-schema ``response_format``,
  which Ollama enforces with grammar-constrained decoding.
* **Health / provisioning** goes through Ollama's native REST API (``/api/*``)
  with a small httpx client: version, installed models, model details
  (capabilities, configured ``num_ctx``), a tiny inference probe and model
  creation.

Important: Ollama's ``/v1`` endpoint ignores per-request ``options`` such as
``num_ctx`` (verified on Ollama 0.16.2), so a model served through it runs with
the server default context (4096). The context window must be baked into the
model (``provision_model``) or set server-wide via ``OLLAMA_CONTEXT_LENGTH``.
``health_check`` verifies the effective value so silent prompt truncation is
caught before any agent runs.
"""

from __future__ import annotations

import re
import time
from typing import TYPE_CHECKING, Any, ClassVar

import httpx

from aisec_worker.config import OllamaSettings, validate_model_name
from aisec_worker.errors import (
    LLMConnectionError,
    LLMProviderError,
    LLMTimeoutError,
    ModelNotAvailableError,
)
from aisec_worker.llm.base import HealthCheck, HealthReport, HealthStatus, LLMProvider
from aisec_worker.logging_setup import get_logger

if TYPE_CHECKING:
    from crewai.llms.base_llm import BaseLLM

log = get_logger(__name__)

_NUM_CTX_RE = re.compile(r"^\s*num_ctx\s+(\d+)\s*$", re.MULTILINE)
OLLAMA_SERVER_DEFAULT_CTX = 4096


def normalize_model_name(name: str) -> str:
    """Ollama treats ``foo`` and ``foo:latest`` as the same model."""
    return name if ":" in name else f"{name}:latest"


class OllamaClient:
    """Minimal client for Ollama's native REST API (not used for agent inference)."""

    def __init__(
        self,
        base_url: str,
        *,
        timeout_s: float = 5.0,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._timeout = timeout_s
        self._owns_client = http_client is None
        self._http = http_client or httpx.Client(base_url=self.base_url, timeout=timeout_s)

    def close(self) -> None:
        if self._owns_client:
            self._http.close()

    def _request(
        self,
        method: str,
        path: str,
        *,
        json: dict[str, Any] | None = None,
        timeout_s: float | None = None,
    ) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        try:
            response = self._http.request(
                method, url, json=json, timeout=timeout_s or self._timeout
            )
        except httpx.TimeoutException as exc:
            raise LLMTimeoutError(f"Ollama did not respond within the timeout ({url})") from exc
        except httpx.TransportError as exc:
            raise LLMConnectionError(f"Cannot reach Ollama at {self.base_url}: {exc}") from exc

        if response.status_code == 404:
            detail = _error_text(response)
            raise ModelNotAvailableError(f"Ollama returned 404 for {path}: {detail}")
        if response.status_code >= 400:
            raise LLMProviderError(
                f"Ollama returned HTTP {response.status_code} for {path}: {_error_text(response)}"
            )
        try:
            payload = response.json()
        except ValueError as exc:
            raise LLMProviderError(f"Ollama returned non-JSON for {path}") from exc
        if not isinstance(payload, dict):
            raise LLMProviderError(f"Unexpected Ollama response shape for {path}")
        return payload

    def version(self) -> str:
        return str(self._request("GET", "/api/version").get("version", "unknown"))

    def list_models(self) -> list[dict[str, Any]]:
        return list(self._request("GET", "/api/tags").get("models", []))

    def running_models(self) -> list[dict[str, Any]]:
        return list(self._request("GET", "/api/ps").get("models", []))

    def show(self, model: str) -> dict[str, Any]:
        return self._request("POST", "/api/show", json={"model": model})

    def generate(
        self, model: str, prompt: str, *, num_predict: int, timeout_s: float
    ) -> dict[str, Any]:
        body = {
            "model": model,
            "prompt": prompt,
            "stream": False,
            "options": {"num_predict": num_predict, "temperature": 0},
        }
        return self._request("POST", "/api/generate", json=body, timeout_s=timeout_s)

    def create(self, name: str, *, base: str, parameters: dict[str, Any], timeout_s: float) -> None:
        body = {"model": name, "from": base, "parameters": parameters, "stream": False}
        result = self._request("POST", "/api/create", json=body, timeout_s=timeout_s)
        if result.get("status") != "success":
            raise LLMProviderError(f"Ollama could not create model {name!r}: {result}")


def _error_text(response: httpx.Response) -> str:
    try:
        data = response.json()
        if isinstance(data, dict) and "error" in data:
            return str(data["error"])
    except ValueError:
        pass
    return response.text[:200]


def _elapsed_ms(start: float) -> float:
    return round((time.perf_counter() - start) * 1000, 1)


class OllamaProvider(LLMProvider):
    name: ClassVar[str] = "ollama"

    def __init__(self, settings: OllamaSettings, *, client: OllamaClient | None = None) -> None:
        self.settings = settings
        self.client = client or OllamaClient(settings.base_url, timeout_s=settings.health_timeout_s)

    def close(self) -> None:
        self.client.close()

    # -- inference ---------------------------------------------------------------------------

    def create_llm(self, model: str, *, temperature: float | None = None) -> BaseLLM:
        from crewai import LLM  # deferred: keeps `import aisec_worker.config` light

        model = validate_model_name(model)
        s = self.settings
        llm = LLM(
            model=f"ollama/{model}",
            base_url=s.base_url,
            temperature=s.temperature if temperature is None else temperature,
            seed=s.seed,
            max_tokens=s.max_tokens,
            timeout=s.request_timeout_s,
            max_retries=s.max_retries,
            context_window_size=s.num_ctx,
        )
        log.debug("llm.created", provider=self.name, model=model, llm_class=type(llm).__name__)
        return llm

    def list_models(self) -> list[str]:
        return [str(m.get("name", "")) for m in self.client.list_models()]

    # -- health ------------------------------------------------------------------------------

    def health_check(self, model: str, *, deep: bool = False) -> HealthReport:
        checks: list[HealthCheck] = []

        def report() -> HealthReport:
            return HealthReport.from_checks(
                provider=self.name, base_url=self.settings.base_url, model=model, checks=checks
            )

        reachable = self._check_reachable()
        checks.append(reachable)
        if not reachable.ok:
            return report()

        available, model_entry = self._check_model_available(model)
        checks.append(available)
        if not available.ok:
            return report()

        details = self._safe_show(model)
        checks.append(self._check_capabilities(details))
        checks.append(self._check_context_window(model, details))

        if deep:
            checks.append(self._check_inference(model))

        result = report()
        log.info(
            "llm.health_check",
            provider=self.name,
            model=model,
            status=result.status.value,
            failed=[c.name for c in result.failed()],
            digest=(model_entry or {}).get("digest", "")[:12],
        )
        return result

    def _check_reachable(self) -> HealthCheck:
        start = time.perf_counter()
        try:
            version = self.client.version()
        except LLMProviderError as exc:
            return HealthCheck(
                name="reachable",
                ok=False,
                severity=HealthStatus.UNHEALTHY,
                detail=f"{exc.message} ({exc.hint})" if exc.hint else exc.message,
                latency_ms=_elapsed_ms(start),
            )
        return HealthCheck(
            name="reachable",
            ok=True,
            severity=HealthStatus.UNHEALTHY,
            detail=f"Ollama {version} at {self.settings.base_url}",
            latency_ms=_elapsed_ms(start),
            data={"version": version},
        )

    def _check_model_available(self, model: str) -> tuple[HealthCheck, dict[str, Any] | None]:
        start = time.perf_counter()
        try:
            installed = self.client.list_models()
        except LLMProviderError as exc:
            return (
                HealthCheck(
                    name="model_available",
                    ok=False,
                    severity=HealthStatus.UNHEALTHY,
                    detail=exc.message,
                    latency_ms=_elapsed_ms(start),
                ),
                None,
            )
        wanted = normalize_model_name(model)
        entry = next(
            (m for m in installed if normalize_model_name(str(m.get("name", ""))) == wanted), None
        )
        if entry is None:
            names = sorted(str(m.get("name", "")) for m in installed)
            return (
                HealthCheck(
                    name="model_available",
                    ok=False,
                    severity=HealthStatus.UNHEALTHY,
                    detail=(
                        f"Model {model!r} is not installed. "
                        f"Installed: {', '.join(names) or 'none'}. "
                        f"{ModelNotAvailableError.default_hint}"
                    ),
                    latency_ms=_elapsed_ms(start),
                    data={"installed": names},
                ),
                None,
            )
        info = entry.get("details", {}) or {}
        return (
            HealthCheck(
                name="model_available",
                ok=True,
                severity=HealthStatus.UNHEALTHY,
                detail=(
                    f"{entry.get('name')} ({info.get('parameter_size', '?')}, "
                    f"{info.get('quantization_level', '?')})"
                ),
                latency_ms=_elapsed_ms(start),
                data={
                    "digest": entry.get("digest"),
                    "size_bytes": entry.get("size"),
                    "parameter_size": info.get("parameter_size"),
                    "quantization": info.get("quantization_level"),
                    "family": info.get("family"),
                },
            ),
            entry,
        )

    def _safe_show(self, model: str) -> dict[str, Any] | None:
        try:
            return self.client.show(model)
        except LLMProviderError as exc:
            log.warning("llm.show_failed", model=model, error=exc.message)
            return None

    def _check_capabilities(self, details: dict[str, Any] | None) -> HealthCheck:
        if details is None:
            return HealthCheck(
                name="capabilities",
                ok=False,
                severity=HealthStatus.DEGRADED,
                detail="Could not read model details from /api/show",
            )
        caps = [str(c) for c in details.get("capabilities") or []]
        if caps and "completion" not in caps:
            return HealthCheck(
                name="capabilities",
                ok=False,
                severity=HealthStatus.UNHEALTHY,
                detail=f"Model cannot do text completion (capabilities: {caps})",
                data={"capabilities": caps},
            )
        if caps and "tools" not in caps:
            return HealthCheck(
                name="capabilities",
                ok=False,
                severity=HealthStatus.DEGRADED,
                detail=(
                    f"Model lacks tool calling (capabilities: {caps}); the Executor agent "
                    "will need it in later phases"
                ),
                data={"capabilities": caps},
            )
        return HealthCheck(
            name="capabilities",
            ok=True,
            severity=HealthStatus.DEGRADED,
            detail=f"capabilities: {', '.join(caps) or 'not reported'}",
            data={"capabilities": caps},
        )

    def _effective_context(self, model: str, details: dict[str, Any] | None) -> tuple[int, str]:
        """Best available evidence for the context window the model will actually get."""
        try:
            wanted = normalize_model_name(model)
            for running in self.client.running_models():
                if normalize_model_name(str(running.get("name", ""))) == wanted:
                    ctx = running.get("context_length")
                    if isinstance(ctx, int) and ctx > 0:
                        return ctx, "loaded model (/api/ps)"
        except LLMProviderError:
            pass
        params = str((details or {}).get("parameters") or "")
        match = _NUM_CTX_RE.search(params)
        if match:
            return int(match.group(1)), "model parameters (num_ctx)"
        return OLLAMA_SERVER_DEFAULT_CTX, "server default (no num_ctx on the model)"

    def _check_context_window(self, model: str, details: dict[str, Any] | None) -> HealthCheck:
        required = self.settings.num_ctx
        effective, source = self._effective_context(model, details)
        model_info = (details or {}).get("model_info") or {}
        trained = next(
            (
                v
                for k, v in model_info.items()
                if k.endswith(".context_length") and isinstance(v, int)
            ),
            None,
        )
        data = {"effective": effective, "required": required, "source": source, "trained": trained}
        if effective < required:
            return HealthCheck(
                name="context_window",
                ok=False,
                severity=HealthStatus.DEGRADED,
                detail=(
                    f"Effective context {effective} < OLLAMA_NUM_CTX {required} ({source}). "
                    "Prompts may be silently truncated. Fix: `aisec-worker provision-model "
                    f"--base {model}` or set OLLAMA_CONTEXT_LENGTH on the Ollama server."
                ),
                data=data,
            )
        return HealthCheck(
            name="context_window",
            ok=True,
            severity=HealthStatus.DEGRADED,
            detail=f"effective context {effective} >= required {required} ({source})",
            data=data,
        )

    def _check_inference(self, model: str) -> HealthCheck:
        start = time.perf_counter()
        try:
            result = self.client.generate(
                model,
                "Reply with the single word OK.",
                num_predict=8,
                timeout_s=self.settings.request_timeout_s,
            )
        except LLMProviderError as exc:
            return HealthCheck(
                name="inference",
                ok=False,
                severity=HealthStatus.UNHEALTHY,
                detail=exc.message,
                latency_ms=_elapsed_ms(start),
            )
        text = str(result.get("response", "")).strip()
        eval_count = int(result.get("eval_count") or 0)
        eval_ns = int(result.get("eval_duration") or 0)
        tps = round(eval_count / (eval_ns / 1e9), 1) if eval_ns else None
        load_s = round(int(result.get("load_duration") or 0) / 1e9, 1)
        return HealthCheck(
            name="inference",
            ok=bool(text),
            severity=HealthStatus.UNHEALTHY,
            detail=(
                f"replied {text[:20]!r}; {tps} tokens/s; model load {load_s}s"
                if text
                else "model returned an empty response"
            ),
            latency_ms=_elapsed_ms(start),
            data={"tokens_per_s": tps, "load_s": load_s},
        )

    # -- provisioning ------------------------------------------------------------------------

    def provision_model(self, *, base: str, name: str, num_ctx: int) -> None:
        """Create ``name`` from ``base`` with ``num_ctx`` baked in (shares the base weights)."""
        validate_model_name(base)
        validate_model_name(name)
        if normalize_model_name(base) not in {normalize_model_name(n) for n in self.list_models()}:
            raise ModelNotAvailableError(
                f"Base model {base!r} is not installed",
                hint=f"Pull it first: `ollama pull {base}`",
            )
        self.client.create(
            name,
            base=base,
            parameters={"num_ctx": num_ctx},
            timeout_s=self.settings.request_timeout_s,
        )
        log.info("llm.model_provisioned", base=base, name=name, num_ctx=num_ctx)


def derived_model_name(base: str, num_ctx: int) -> str:
    """``qwen2.5:14b`` + 8192 -> ``aisec-qwen2.5:14b-ctx8k``."""
    name, _, tag = base.partition(":")
    name = name.rsplit("/", 1)[-1]
    size = f"{num_ctx // 1024}k" if num_ctx % 1024 == 0 else str(num_ctx)
    return f"aisec-{name}:{tag or 'latest'}-ctx{size}"
