"""Scan worker queue semantics on PostgreSQL: exclusive claims, stale-job recovery."""

from __future__ import annotations

import threading
from datetime import UTC, datetime, timedelta

from conftest import Lab, start_scan
from sqlalchemy import select, update

from aisec_api.db.models import (
    AgentExecution,
    AgentRunStatus,
    JobStatus,
    ScanJob,
    ScanStatus,
    SecurityScan,
)
from aisec_api.engine.worker import ScanWorker
from aisec_worker.config import OllamaSettings, load_settings


def _idle_worker(lab: Lab, **kw) -> ScanWorker:  # type: ignore[no-untyped-def]
    settings = load_settings(ollama=OllamaSettings(model="scripted:test"))
    return ScanWorker(lab.db, settings=settings, **kw)


def test_concurrent_workers_never_claim_the_same_job(make_lab) -> None:  # type: ignore[no-untyped-def]
    lab = make_lab()
    lab.delay_s[0] = 0.3  # keep the embedded worker busy with the first scan
    start_scan(lab)
    for _ in range(4):
        start_scan(lab)
    workers = [_idle_worker(lab, worker_id=f"w{i}") for i in range(6)]
    claims: list[tuple[str, int]] = []
    lock = threading.Lock()

    def grab(worker: ScanWorker) -> None:
        claimed = worker.claim()
        if claimed is not None:
            with lock:
                claims.append((worker.worker_id, claimed[0]))

    threads = [threading.Thread(target=grab, args=(w,)) for w in workers]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    job_ids = [job for _, job in claims]
    assert len(job_ids) == len(set(job_ids))  # SKIP LOCKED: each job at most once
    with lab.db.sync_session() as s:
        for worker_id, job_id in claims:
            assert s.get(ScanJob, job_id).claimed_by == worker_id
    lab.delay_s[0] = 0.0


def test_a_job_whose_worker_died_is_failed_not_left_running(lab: Lab) -> None:
    scan = start_scan(lab)
    lab.wait(scan["scan_id"], ScanStatus.WAITING_FOR_APPROVAL, ScanStatus.FAILED)
    with lab.db.sync_session() as s:  # simulate a worker that crashed mid-job two days ago
        scan_pk = s.scalar(select(SecurityScan.id).where(SecurityScan.scan_id == scan["scan_id"]))
        s.execute(
            update(SecurityScan).where(SecurityScan.id == scan_pk).values(status=ScanStatus.RUNNING)
        )
        s.add(
            ScanJob(
                scan_pk=scan_pk,
                kind="execute",
                status=JobStatus.RUNNING,
                claimed_by="dead",
                heartbeat_at=datetime.now(UTC) - timedelta(days=2),
            )
        )
        s.add(  # the agent that was running when the worker died
            AgentExecution(
                scan_pk=scan_pk,
                stage="test_execution",
                agent_key="executor",
                agent_title="Security Test Executor Agent",
                status=AgentRunStatus.RUNNING,
                models=[],
                metrics={},
                input_sha256="0" * 64,
                input_bytes=1,
            )
        )
        s.commit()
    assert _idle_worker(lab).recover_stale() == 1
    final = lab.client.get(f"/api/v1/scans/{scan['scan_id']}", headers=lab.h("viewer")).json()
    assert final["status"] == "FAILED" and final["error_code"] == "worker_lost"
    agents = lab.client.get(
        f"/api/v1/scans/{scan['scan_id']}/agents", headers=lab.h("viewer")
    ).json()
    assert not [a for a in agents if a["status"] == "running"]  # no run left dangling
    lost = [a for a in agents if a["agent_key"] == "executor"]
    assert lost[0]["status"] == "failed" and lost[0]["error_code"] == "worker_lost"
