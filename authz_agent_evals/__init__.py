"""UK AISI Inspect (`inspect_ai`) evaluation package for `authz-agent-evals`."""

from authz_agent_evals.authz_audit import authz_audit
from authz_agent_evals.scorer import authz_audit_scorer
from authz_agent_evals.tasks import (
    authz_audit_all,
    authz_audit_code_only,
    authz_audit_scoped_proxy,
    authz_audit_with_relationships,
)

__all__ = [
    "authz_audit",
    "authz_audit_code_only",
    "authz_audit_with_relationships",
    "authz_audit_scoped_proxy",
    "authz_audit_all",
    "authz_audit_scorer",
]
