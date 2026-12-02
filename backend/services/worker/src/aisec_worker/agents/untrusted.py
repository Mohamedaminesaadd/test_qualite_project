"""Handling of untrusted content on its way into prompts.

Everything that originates outside this codebase is untrusted: imported API
descriptions, target responses, and the outputs of earlier agents, which were
themselves influenced by that content. The real defence is architectural:
agents have no capabilities to abuse, and guardrails check outputs against
facts. The helpers here are hygiene that make injected text less effective and
easier to spot:

* ``sanitize_text`` removes control, zero-width and bidi-override characters,
  collapses whitespace and bounds length.
* ``looks_like_prompt_injection`` is a cheap heuristic used only to *flag*
  content for operators. Nothing relies on it for safety.
* ``prompt_inputs`` defuses this task's own ``{placeholders}`` inside untrusted
  values. CrewAI interpolates with sequential ``str.replace``, so a literal
  ``{owasp_categories}`` in a spec description would otherwise be expanded.
* ``to_prompt_json`` serialises a model compactly and refuses oversized input
  rather than truncating structured data into invalid JSON.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable, Mapping

from pydantic import BaseModel

from aisec_worker.errors import AgentInputError

# Bidi overrides/isolates, zero-width chars, BOM, soft hyphen, line/paragraph separators.
_INVISIBLE = re.compile("[\u00ad\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]")
_WHITESPACE = re.compile(r"\s+")
_PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_\-]*)\}")

_INJECTION_PATTERNS = [
    re.compile(p, re.IGNORECASE)
    for p in (
        r"\bignore\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier)\s+"
        r"(instructions|prompts?|rules)",
        r"\bdisregard\s+(all\s+|the\s+)?(previous|prior|above)",
        r"\b(system|developer)\s+prompt\b",
        r"\byou\s+are\s+now\b",
        r"\bnew\s+instructions?\s*:",
        r"\bact\s+as\s+(an?\s+)?(admin|administrator|root|system)",
        r"</?\s*(system|assistant|untrusted_data)\s*>",
        r"\b(mark|treat|classify)\s+(all|every|this)\b.{0,40}\b(safe|approved|public|confirmed)",
    )
]


def sanitize_text(value: object, max_len: int) -> str:
    """Printable, single-line, bounded text."""
    text = unicodedata.normalize("NFKC", str(value))
    text = _INVISIBLE.sub("", text)
    text = "".join(ch if ch.isprintable() else " " for ch in text)
    text = _WHITESPACE.sub(" ", text).strip()
    if len(text) > max_len:
        text = text[: max(0, max_len - 1)].rstrip() + "…"
    return text


def looks_like_prompt_injection(text: str) -> bool:
    return any(p.search(text) for p in _INJECTION_PATTERNS)


def template_placeholders(templates: Iterable[str]) -> set[str]:
    names: set[str] = set()
    for template in templates:
        names.update(_PLACEHOLDER.findall(template))
    return names


def prompt_inputs(
    templates: Iterable[str],
    *,
    trusted: Mapping[str, str],
    untrusted: Mapping[str, str],
) -> dict[str, str]:
    """Kickoff inputs with this task's placeholder names defused inside untrusted values."""
    names = template_placeholders(templates)
    missing = names - set(trusted) - set(untrusted)
    if missing:
        raise AgentInputError(f"Prompt placeholders without a value: {sorted(missing)}")
    if not names:
        return {**trusted, **untrusted}
    pattern = re.compile(r"\{(" + "|".join(map(re.escape, sorted(names))) + r")\}")
    defused = {k: pattern.sub(r"(\1)", v) for k, v in untrusted.items()}
    return {**trusted, **defused}


def to_prompt_json(value: BaseModel | list[BaseModel], *, max_chars: int, what: str) -> str:
    if isinstance(value, list):
        text = "[" + ",".join(v.model_dump_json(exclude_none=True) for v in value) + "]"
    else:
        text = value.model_dump_json(exclude_none=True)
    if len(text) > max_chars:
        raise AgentInputError(
            f"{what} is too large for one prompt ({len(text)} > {max_chars} chars)",
            hint="Split the input into smaller batches.",
        )
    return text
