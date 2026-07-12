from __future__ import annotations

from apps.audits.models import AuditJob


def is_fixable_audit_job(job: AuditJob) -> bool:
    """Fix targets must be user-facing audit jobs, not embedded gate checks."""
    return not bool((job.source_type or "").strip())
