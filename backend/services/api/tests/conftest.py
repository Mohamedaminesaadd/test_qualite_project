"""Integration-test harness: real PostgreSQL (migrated with Alembic), real FastAPI app, the
real CrewAI workflow in an embedded scan worker driven by a scripted mock brain (no model
server), and a fake ZAP. Set AISEC_TEST_DATABASE_URL to use an existing database;
otherwise a disposable PostgreSQL container is started (Docker required).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import time
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from support.fake_llm import ScriptedLLM, ScriptedProvider
from support.fake_zap import FakeZap, make_controller
from support.mock_brain import MockCrewBrain

from aisec_api.app import create_app
from aisec_api.db.models import ApiToken, Role, ScanStatus, User
from aisec_api.db.session import Database
from aisec_api.engine.runner import RecordingAgentRunner
from aisec_api.engine.worker import ScanWorker
from aisec_api.security.auth import new_token, token_digest
from aisec_api.settings import ApiSettings
from aisec_worker.config import OllamaSettings, load_settings
from aisec_worker.llm.factory import LLMFactory
from aisec_worker.zap.active import ActiveScanGuard

API_ROOT = Path(__file__).resolve().parents[1]
REPO = API_ROOT.parents[2]
POSTGRES_IMAGE = (
    "postgres:16@sha256:11a9d238fbb48bab14599c57e41123254452b1a2d93c6c8595bce96f346bd082"
)
BOOTSTRAP_TOKEN = "aisec_bootstrap-test-token-0123456789abcdef"
_PREFIXES = (
    "OLLAMA_",
    "LOG_",
    "LAB_",
    "ZAP_",
    "DATABASE_",
    "API_TOKEN",
    "SCAN_WORKER",
    "CAMPAIGN_",
)


# -- PostgreSQL ------------------------------------------------------------------------------


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    url = os.environ.get("AISEC_TEST_DATABASE_URL")
    if url:
        yield url
        return
    if shutil.which("docker") is None:
        pytest.skip(
            "integration tests need PostgreSQL: set AISEC_TEST_DATABASE_URL or install Docker"
        )
    name = f"aisec-api-test-{uuid.uuid4().hex[:8]}"
    subprocess.run(
        [
            "docker",
            "run",
            "-d",
            "--rm",
            "--name",
            name,
            "-p",
            "127.0.0.1::5432",
            "--tmpfs",
            "/var/lib/postgresql/data",
            "-e",
            "POSTGRES_USER=aisec",
            "-e",
            "POSTGRES_PASSWORD=aisec-test-only",
            "-e",
            "POSTGRES_DB=aisec",
            POSTGRES_IMAGE,
        ],
        check=True,
        capture_output=True,
        timeout=120,
    )
    try:
        port = (
            subprocess.run(
                ["docker", "port", name, "5432/tcp"],
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )
            .stdout.split(":")[-1]
            .strip()
        )
        url = f"postgresql+psycopg://aisec:aisec-test-only@127.0.0.1:{port}/aisec"
        deadline = time.monotonic() + 60
        while True:
            probe = create_engine(url)
            try:
                with probe.connect() as conn:
                    conn.execute(text("SELECT 1"))
                break
            except Exception:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.5)
            finally:
                probe.dispose()
        yield url
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=60, check=False)


@pytest.fixture(scope="session")
def migrated(database_url: str) -> str:
    config = Config(str(API_ROOT / "alembic.ini"))
    config.attributes["url"] = database_url
    command.downgrade(config, "base")
    command.upgrade(config, "head")  # the schema under test is exactly the migration's
    return database_url


@pytest.fixture
def clean_db(migrated: str) -> str:
    engine = create_engine(migrated)
    with engine.begin() as conn:
        tables = [
            r[0]
            for r in conn.execute(
                text(
                    "SELECT tablename FROM pg_tables "
                    "WHERE schemaname='public' AND tablename <> 'alembic_version'"
                )
            )
        ]
        conn.execute(text(f"TRUNCATE {', '.join(tables)} RESTART IDENTITY CASCADE"))
    engine.dispose()
    return migrated


@pytest.fixture(autouse=True)
def hermetic_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for key in list(os.environ):
        if key.startswith(_PREFIXES):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.chdir(tmp_path)


# -- the application -------------------------------------------------------------------------


@dataclass
class Lab:
    client: TestClient
    db: Database
    zap: FakeZap
    brain: MockCrewBrain
    tokens: dict[str, str] = field(default_factory=dict)
    delay_s: list[float] = field(default_factory=lambda: [0.0])

    def h(self, who: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.tokens[who]}"}

    def add_user(self, username: str, role: Role) -> str:
        token = new_token()
        with self.db.sync_session() as s:
            user = User(username=username, role=role, active=True)
            s.add(user)
            s.flush()
            s.add(
                ApiToken(
                    user_id=user.id,
                    name="test",
                    token_prefix=token[:12],
                    token_sha256=token_digest(token),
                )
            )
            s.commit()
        self.tokens[username] = token
        return token

    def wait(self, scan_id: str, *statuses: ScanStatus, timeout: float = 60.0) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        while True:
            body = self.client.get(f"/api/v1/scans/{scan_id}", headers=self.h("viewer")).json()
            if body["status"] in {s.value for s in statuses}:
                return body
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"scan {scan_id} stuck in {body['status']}: {body.get('error_message')}"
                )
            time.sleep(0.1)


@pytest.fixture
def make_lab(clean_db: str) -> Iterator[Callable[..., Lab]]:
    opened: list[TestClient] = []

    def _make(
        *,
        separate_approver: bool = True,
        brain: MockCrewBrain | None = None,
        settings_update: dict[str, Any] | None = None,
        lab_transport: httpx.BaseTransport | None = None,
    ) -> Lab:
        settings = load_settings(ollama=OllamaSettings(model="scripted:test")).model_copy(
            update={"lab_targets_path": REPO / "policies" / "lab-targets.yaml"}
            | (settings_update or {})
        )
        api_settings = ApiSettings(
            database_url=clean_db,
            api_token=BOOTSTRAP_TOKEN,
            scan_worker="embedded",
            require_separate_approver=separate_approver,
        )
        db = Database(clean_db)
        zap = FakeZap()
        brain_ = brain or MockCrewBrain()
        lab_holder: list[Lab] = []

        def runner_factory(s, scan_pk: int, job_pk: int):  # type: ignore[no-untyped-def]
            llm = ScriptedLLM(model="scripted:test")

            def responder(prompt: str, tools: list[str]) -> Any:
                if lab_holder and lab_holder[0].delay_s[0]:
                    time.sleep(lab_holder[0].delay_s[0])
                return brain_(prompt, tools)

            llm.responder = responder
            factory = LLMFactory(ScriptedProvider(llm), default_model="scripted:test")
            return RecordingAgentRunner(
                s, factory, sessions=db.sync_session, scan_pk=scan_pk, job_pk=job_pk
            )

        app = create_app(
            api_settings=api_settings,
            settings=settings,
            db=db,
            zap_controller=lambda: make_controller(zap),
            active_scan_guard=lambda reg: ActiveScanGuard(
                reg,
                None,
                config_path=REPO / "policies" / "zap-active-scan.yaml",
                expected_sha256=None,
            ),
            worker_factory=lambda database: ScanWorker(
                database,
                settings=settings,
                runner_factory=runner_factory,
                poll_interval_s=0.05,
                lab_transport=lab_transport,
            ),
            ollama_version=lambda: "0.16.2",
        )
        client = TestClient(app)
        client.__enter__()  # runs the lifespan: registry sync, bootstrap admin, worker thread
        opened.append(client)
        lab = Lab(client=client, db=db, zap=zap, brain=brain_, tokens={"admin": BOOTSTRAP_TOKEN})
        lab_holder.append(lab)
        lab.add_user("alice", Role.ANALYST)
        lab.add_user("bob", Role.APPROVER)
        lab.add_user("victor", Role.VIEWER)
        lab.tokens["viewer"] = lab.tokens["victor"]
        return lab

    yield _make
    for client in opened:
        client.__exit__(None, None, None)


@pytest.fixture
def lab(make_lab: Callable[..., Lab]) -> Lab:
    return make_lab()


MOCK_SPEC = (
    REPO
    / "backend"
    / "services"
    / "worker"
    / "src"
    / "aisec_worker"
    / "demo"
    / "mock-library-api.yaml"
)


def import_mock_spec(lab: Lab, who: str = "alice") -> dict[str, Any]:
    response = lab.client.post(
        "/api/v1/specifications/import",
        headers=lab.h(who),
        json={
            "target_id": "mock-library",
            "name": "mock-library-api.yaml",
            "content": MOCK_SPEC.read_text(),
        },
    )
    assert response.status_code in (200, 201), response.text
    return response.json()


def start_scan(lab: Lab, who: str = "alice", **options: int) -> dict[str, Any]:
    spec = import_mock_spec(lab, who)
    response = lab.client.post(
        "/api/v1/scans",
        headers=lab.h(who),
        json={
            "target_id": "mock-library",
            "specification_id": spec["id"],
            "options": {"campaign_max_endpoints": 3, "campaign_tests_per_endpoint": 2, **options},
        },
    )
    assert response.status_code == 202, response.text
    return response.json()
