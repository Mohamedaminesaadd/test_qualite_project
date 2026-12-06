"""Scan worker: runs the CrewAI workflow outside the request path.

The API only writes a ``scan_jobs`` row and returns ``202 Accepted``. Workers claim jobs
with ``SELECT ... FOR UPDATE SKIP LOCKED`` (several workers never take the same job),
run steps 1-5 (``plan``) or 6-8 (``execute``, only after a recorded human approval),
and move the scan through its statuses. A job whose worker died is detected by its stale
heartbeat and failed, so a scan never stays RUNNING forever.

Run as a separate process (``aisec-scan-worker``, the default in Docker) or, for
development and tests, as a thread inside the API (``SCAN_WORKER=embedded``).
"""

from __future__ import annotations

import os
import signal
import socket
import threading
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import httpx
import structlog
from sqlalchemy import select, update

from aisec_api.db.models import (
    TERMINAL_STATUSES,
    AgentExecution,
    AgentRunStatus,
    JobKind,
    JobStatus,
    ScanJob,
    ScanStatus,
    SecurityScan,
)
from aisec_api.db.session import Database
from aisec_api.engine.campaign import build_campaign, campaign_settings
from aisec_api.engine.runner import RecordingAgentRunner, ScanCancelled
from aisec_api.engine.store import PHASE_STATUS
from aisec_api.redaction import redact_text
from aisec_api.security.audit import record_sync
from aisec_worker.agents.base import AgentRunner
from aisec_worker.config import Settings
from aisec_worker.errors import classify_exception
from aisec_worker.workflow.contracts import ScanPhase

log = structlog.get_logger("aisec.scan_worker")

RunnerFactory = Callable[[Settings, int, int], AgentRunner]  # (settings, scan_pk, job_pk)


def default_runner_factory(db: Database) -> RunnerFactory:
    def make(settings: Settings, scan_pk: int, job_pk: int) -> AgentRunner:
        return RecordingAgentRunner(
            settings, sessions=db.sync_session, scan_pk=scan_pk, job_pk=job_pk
        )

    return make


class ScanWorker:
    def __init__(
        self,
        db: Database,
        *,
        settings: Settings,
        runner_factory: RunnerFactory | None = None,
        worker_id: str | None = None,
        poll_interval_s: float = 1.0,
        stale_after: timedelta = timedelta(hours=3),
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        lab_transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.db = db
        self.settings = settings
        self.lab_transport = lab_transport  # tests only (httpx.MockTransport); None in service
        self.runner_factory = runner_factory or default_runner_factory(db)
        self.worker_id = worker_id or f"{socket.gethostname()}:{os.getpid()}"
        self.poll_interval_s = poll_interval_s
        self.stale_after = stale_after
        self.clock = clock

    # -- queue -------------------------------------------------------------------------------

    def recover_stale(self) -> int:
        """Fail jobs whose worker stopped sending heartbeats (crash, restart)."""
        cutoff = self.clock() - self.stale_after
        recovered = 0
        with self.db.sync_session() as session:
            jobs = session.scalars(
                select(ScanJob).where(
                    ScanJob.status == JobStatus.RUNNING, ScanJob.heartbeat_at < cutoff
                )
            ).all()
            for job in jobs:
                job.status, job.finished_at = JobStatus.FAILED, self.clock()
                job.error = "worker stopped responding (stale heartbeat)"
                # agent runs that were in flight when the worker died will never finish
                session.execute(
                    update(AgentExecution)
                    .where(
                        AgentExecution.scan_pk == job.scan_pk,
                        AgentExecution.status == AgentRunStatus.RUNNING,
                    )
                    .values(
                        status=AgentRunStatus.FAILED,
                        finished_at=self.clock(),
                        error_code="worker_lost",
                        error_message="the worker stopped while this agent was running",
                    )
                )
                scan = session.get(SecurityScan, job.scan_pk)
                if scan is not None and scan.status not in TERMINAL_STATUSES:
                    self._set_failed(scan, "worker_lost", job.error)
                    record_sync(
                        session,
                        actor="worker",
                        action="scan.failed",
                        resource_type="scan",
                        resource_id=scan.scan_id,
                        outcome="error",
                        details={"reason": job.error},
                    )
                recovered += 1
            # Also sweep agent runs left "running" on scans that already ended (e.g. a scan
            # failed by an earlier recovery that predates this sweep).
            terminal = select(SecurityScan.id).where(
                SecurityScan.status.in_(list(TERMINAL_STATUSES))
            )
            session.execute(
                update(AgentExecution)
                .where(
                    AgentExecution.status == AgentRunStatus.RUNNING,
                    AgentExecution.scan_pk.in_(terminal),
                )
                .values(
                    status=AgentRunStatus.FAILED,
                    finished_at=self.clock(),
                    error_code="worker_lost",
                    error_message="the worker stopped while this agent was running",
                )
            )
            session.commit()
        return recovered

    def claim(self) -> tuple[int, int, JobKind] | None:
        now = self.clock()
        with self.db.sync_session() as session:
            job = session.scalars(
                select(ScanJob)
                .where(ScanJob.status == JobStatus.QUEUED, ScanJob.available_at <= now)
                .order_by(ScanJob.id)
                .with_for_update(skip_locked=True)
                .limit(1)
            ).first()
            if job is None:
                return None
            job.status, job.attempts = JobStatus.RUNNING, job.attempts + 1
            job.claimed_by, job.claimed_at, job.heartbeat_at = self.worker_id, now, now
            session.commit()
            return job.id, job.scan_pk, job.kind

    # -- processing --------------------------------------------------------------------------

    def run_once(self) -> bool:
        claimed = self.claim()
        if claimed is None:
            return False
        self.process(*claimed)
        return True

    def process(self, job_pk: int, scan_pk: int, kind: JobKind) -> None:
        with structlog.contextvars.bound_contextvars(job=job_pk, kind=kind.value):
            with self.db.sync_session() as session:
                scan = session.get(SecurityScan, scan_pk)
                if scan is None:
                    return
                scan_id, options = scan.scan_id, dict(scan.options)
                if scan.cancel_requested or scan.status in TERMINAL_STATUSES:
                    self._finish_job(
                        session, job_pk, JobStatus.CANCELLED, "scan cancelled before start"
                    )
                    if scan.status not in TERMINAL_STATUSES:
                        self._set_cancelled(scan)
                    session.commit()
                    return
                scan.status = ScanStatus.RUNNING
                scan.started_at = scan.started_at or self.clock()
                record_sync(
                    session,
                    actor="worker",
                    action=f"scan.{kind.value}.started",
                    resource_type="scan",
                    resource_id=scan_id,
                    details={"job": job_pk},
                )
                session.commit()

            structlog.contextvars.bind_contextvars(scan_id=scan_id)
            try:
                runner = self.runner_factory(
                    campaign_settings(self.settings, options), scan_pk, job_pk
                )
                try:
                    campaign = build_campaign(
                        self.db,
                        scan_pk,
                        runner=runner,
                        clock=self.clock,
                        lab_transport=self.lab_transport,
                    )
                    state = campaign.plan() if kind is JobKind.PLAN else campaign.execute()
                finally:
                    runner.close()
            except Exception as exc:
                # The workflow wraps a cancellation in a stage error; the flag is authoritative.
                if _cancellation(exc) is not None or self._cancel_requested(scan_pk):
                    self._end(
                        scan_pk,
                        job_pk,
                        JobStatus.CANCELLED,
                        cancelled=True,
                        reason="scan cancelled",
                    )
                    return
                error = classify_exception(exc)
                log.warning(
                    "scan.failed", scan_id=scan_id, error_code=error.code, error=error.message[:300]
                )
                self._end(
                    scan_pk, job_pk, JobStatus.FAILED, error_code=error.code, reason=error.message
                )
                return
            finally:
                structlog.contextvars.unbind_contextvars("scan_id")
            if state.phase is ScanPhase.FAILED:
                # Depending on timing, CrewAI may log a failed listener and return its state
                # instead of raising: derive the outcome from the failed stage record.
                failed = next((r for r in reversed(state.stages) if r.status == "failed"), None)
                reason = (failed.error if failed else None) or state.error or "stage failed"
                if self._cancel_requested(scan_pk) or "ScanCancelled" in reason:
                    self._end(scan_pk, job_pk, JobStatus.CANCELLED, cancelled=True, reason=reason)
                else:
                    code = (failed.error_code if failed else None) or "stage_failed"
                    self._end(scan_pk, job_pk, JobStatus.FAILED, error_code=code, reason=reason)
                return
            self._end(scan_pk, job_pk, JobStatus.DONE, phase=state.phase.value)

    def _cancel_requested(self, scan_pk: int) -> bool:
        with self.db.sync_session() as session:
            return bool(
                session.scalar(
                    select(SecurityScan.cancel_requested).where(SecurityScan.id == scan_pk)
                )
            )

    def _end(
        self,
        scan_pk: int,
        job_pk: int,
        job_status: JobStatus,
        *,
        cancelled: bool = False,
        error_code: str | None = None,
        reason: str | None = None,
        phase: str | None = None,
    ) -> None:
        with self.db.sync_session() as session:
            scan = session.get(SecurityScan, scan_pk)
            if scan is None:
                return
            self._finish_job(session, job_pk, job_status, reason)
            if cancelled:
                self._set_cancelled(scan)
                action, outcome = "scan.cancelled", "success"
            elif job_status is JobStatus.FAILED:
                self._set_failed(scan, error_code or "internal_error", reason or "failed")
                action, outcome = "scan.failed", "error"
            else:
                if scan.status not in TERMINAL_STATUSES and phase is not None:
                    scan.status = PHASE_STATUS[ScanPhase(phase)]  # e.g. COMPLETED, WAITING_...
                    if scan.status in TERMINAL_STATUSES:
                        scan.finished_at = self.clock()
                action, outcome = f"scan.{scan.status.value.lower()}", "success"
            record_sync(
                session,
                actor="worker",
                action=action,
                resource_type="scan",
                resource_id=scan.scan_id,
                outcome=outcome,
                details={
                    "status": scan.status.value,
                    "phase": phase or scan.phase,
                    "error_code": error_code,
                },
            )
            session.commit()

    def _finish_job(self, session, job_pk: int, status: JobStatus, error: str | None) -> None:  # type: ignore[no-untyped-def]
        job = session.get(ScanJob, job_pk)
        if job is not None:
            job.status, job.finished_at = status, self.clock()
            job.error = redact_text(error, 2000) if error else None

    def _set_failed(self, scan: SecurityScan, code: str, message: str) -> None:
        scan.status, scan.finished_at = ScanStatus.FAILED, self.clock()
        scan.error_code, scan.error_message = code[:64], redact_text(message, 2000)
        if scan.state is not None:
            scan.state = {**scan.state, "phase": "failed"}
        scan.phase = "failed"

    def _set_cancelled(self, scan: SecurityScan) -> None:
        scan.status, scan.finished_at = ScanStatus.CANCELLED, self.clock()
        scan.error_code = scan.error_code or "cancelled"
        scan.phase = "cancelled"  # the interrupted stage stays "failed" in the stage records

    # -- loops -------------------------------------------------------------------------------

    def run_forever(self, stop: threading.Event) -> None:
        self.recover_stale()
        log.info("scan_worker.started", worker=self.worker_id)
        while not stop.is_set():
            try:
                if not self.run_once():
                    stop.wait(self.poll_interval_s)
            except Exception as exc:
                log.exception("scan_worker.loop_error", error=str(exc))
                stop.wait(self.poll_interval_s)
        log.info("scan_worker.stopped", worker=self.worker_id)

    def start_thread(self) -> tuple[threading.Thread, threading.Event]:
        stop = threading.Event()
        thread = threading.Thread(
            target=self.run_forever, args=(stop,), name="scan-worker", daemon=True
        )
        thread.start()
        return thread, stop


def _cancellation(exc: BaseException) -> ScanCancelled | None:
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        if isinstance(current, ScanCancelled):
            return current
        seen.add(id(current))
        current = current.__cause__ or current.__context__
    return None


def main() -> int:  # pragma: no cover - process entry point
    import sys

    from aisec_api.settings import ApiSettings
    from aisec_worker.config import load_settings
    from aisec_worker.logging_setup import configure_logging

    if "--healthcheck" in sys.argv:  # kept for compatibility; prefer aisec_api.healthcheck
        from aisec_api.healthcheck import main as healthcheck

        return healthcheck()
    settings = load_settings()
    configure_logging(settings.log_level, settings.log_format)
    db = Database(ApiSettings().sqlalchemy_url())
    worker = ScanWorker(db, settings=settings)
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    worker.run_forever(stop)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
