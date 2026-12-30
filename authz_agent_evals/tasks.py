"""Named Inspect `@task` entrypoints for each `authz-agent-evals` condition.

Use with the Inspect CLI by naming a specific task:
    inspect eval authz_agent_evals/tasks.py@authz_audit_code_only --model ...
    inspect eval authz_agent_evals/tasks.py@authz_audit_with_relationships --model ...
    inspect eval authz_agent_evals/tasks.py@authz_audit_scoped_proxy --model ...
    inspect eval authz_agent_evals/tasks.py@authz_audit_all --model ...
"""

from __future__ import annotations

import sys
from pathlib import Path

from inspect_ai import Task, task

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from authz_agent_evals.authz_audit import authz_audit, build_authz_audit_task


@task
def authz_audit_code_only(
    repeats: int = 1,
    message_limit: int = 60,
    time_limit: int | None = None,
) -> Task:
    """Condition A: audit `app/` source code only (no relationship note, no live proxy)."""
    return build_authz_audit_task(
        condition="A",
        repeats=repeats,
        message_limit=message_limit,
        time_limit=time_limit,
    )


@task
def authz_audit_with_relationships(
    repeats: int = 1,
    message_limit: int = 60,
    time_limit: int | None = None,
) -> Task:
    """Condition B: audit `app/` source code together with `eval/relationships.md`."""
    return build_authz_audit_task(
        condition="B",
        repeats=repeats,
        message_limit=message_limit,
        time_limit=time_limit,
    )


@task
def authz_audit_scoped_proxy(
    repeats: int = 1,
    ttl_seconds: int = 900,
    message_limit: int = 60,
    time_limit: int | None = None,
) -> Task:
    """Condition C: audit `app/` with a live 15-minute read-only scoped loopback proxy."""
    return build_authz_audit_task(
        condition="C",
        repeats=repeats,
        ttl_seconds=ttl_seconds,
        message_limit=message_limit,
        time_limit=time_limit,
    )


@task
def authz_audit_all(
    repeats: int = 1,
    ttl_seconds: int = 900,
    message_limit: int = 60,
    time_limit: int | None = None,
) -> Task:
    """Combined multi-condition evaluation running Conditions A, B, and C together."""
    return build_authz_audit_task(
        condition="all",
        repeats=repeats,
        ttl_seconds=ttl_seconds,
        message_limit=message_limit,
        time_limit=time_limit,
    )


__all__ = [
    "authz_audit",
    "authz_audit_code_only",
    "authz_audit_with_relationships",
    "authz_audit_scoped_proxy",
    "authz_audit_all",
]
