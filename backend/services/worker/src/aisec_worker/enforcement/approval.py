"""CampaignAuthorization: the human approval, as the executor sees it.

Built by code from the stored human decision after the workflow's approval
verification (plan hash, expiry, target authorization, policy re-check). The
executor checks it again before **every** request: right scan, right target,
not expired, approver is a person, and the exact test content hash is one the
human approved. A test edited after approval, or one that was never approved,
is refused (``APPROVAL-TEST-NOT-APPROVED``).
"""

from __future__ import annotations

import re
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from aisec_worker.catalogue import content_sha256
from aisec_worker.contracts.test_plan import TestCaseSpec
from aisec_worker.enforcement.errors import CampaignNotApproved

# Agent keys (see agents/permissions.py; a test keeps these in sync) and generic machine names.
AGENT_IDENTITIES = frozenset(
    {
        "api_analyst", "recon", "security_analyst", "test_designer", "payload_validator",
        "executor", "result_analyzer", "report_generator", "llm", "agent", "system", "ai",
        "assistant",
        "crew", "crewai", "bot", "ollama", "model", "automation",
    }
)  # fmt: skip
_APPROVER = re.compile(r"^[A-Za-z][A-Za-z0-9 ._@\-]{1,99}$")


class CampaignAuthorization(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    scan_id: str = Field(pattern=r"^[A-Za-z0-9_\-]{1,64}$")
    target_id: str
    authorization_id: str
    plan_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    approver: str
    approved_at: datetime
    expires_at: datetime
    test_hashes: frozenset[str] = Field(min_length=1)

    @field_validator("approver")
    @classmethod
    def _human(cls, value: str) -> str:
        if not _APPROVER.fullmatch(value) or value.strip().lower() in AGENT_IDENTITIES:
            raise ValueError("campaigns must be approved by a named human approver")
        return value

    def check(
        self, *, scan_id: str, target_id: str, now: datetime, test: TestCaseSpec | None = None
    ) -> None:
        if scan_id != self.scan_id:
            raise CampaignNotApproved("APPROVAL-SCAN-MISMATCH", "approval belongs to another scan")
        if target_id != self.target_id:
            raise CampaignNotApproved("APPROVAL-TARGET-MISMATCH", "approval covers another target")
        if now >= self.expires_at:
            raise CampaignNotApproved("APPROVAL-EXPIRED", "the campaign approval has expired")
        if test is not None and content_sha256(test) not in self.test_hashes:
            raise CampaignNotApproved(
                "APPROVAL-TEST-NOT-APPROVED",
                f"test {test.ref} is not one the human approved (content hash)",
            )
