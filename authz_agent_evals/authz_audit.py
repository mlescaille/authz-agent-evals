"""UK AISI Inspect (`inspect_ai`) task entrypoint for `authz-agent-evals`.

Run directly with Inspect CLI:
    inspect eval authz_agent_evals/authz_audit.py --model mockllm/model
    inspect eval authz_agent_evals/authz_audit.py -T condition=B --model anthropic/claude-sonnet-4-5
    inspect eval authz_agent_evals/authz_audit.py -T condition=C --model openai/gpt-4o
    inspect eval authz_agent_evals/authz_audit.py -T repeats=5 --model google/gemini-2.5-pro
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Any

from inspect_ai import Task, task
from inspect_ai.agent import AgentPrompt, AgentSubmit, as_solver, react
from inspect_ai.model import ChatMessageUser
from inspect_ai.solver import Generate, Solver, TaskState, solver

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from authz_agent_evals.dataset import ConditionArg, build_dataset, resolve_conditions
from authz_agent_evals.prompts import SYSTEM_INSTRUCTIONS, format_condition_c_credential_block
from authz_agent_evals.runtime import (
    ProxyStarter,
    ProxyStopper,
    create_runtime,
    teardown_runtime,
)
from authz_agent_evals.scorer import (
    authz_audit_scorer,
    detection_metrics,
    multi_condition_metrics,
    scoped_proxy_metrics,
)
from authz_agent_evals.tools import http_request, list_files, read_file, search_files


@solver
def setup_audit_workspace(
    ttl_seconds: int = 900,
    *,
    proxy_starter: ProxyStarter | None = None,
    proxy_stopper: ProxyStopper | None = None,
) -> Solver:
    """Prepare the isolated per-sample workspace copy (and Condition C proxy)."""

    async def solve(state: TaskState, generate: Generate) -> TaskState:
        del generate
        condition = str(state.metadata.get("condition", "A")).upper()
        runtime = await asyncio.to_thread(
            create_runtime,
            condition,
            ttl_seconds,
            proxy_starter=proxy_starter,
            proxy_stopper=proxy_stopper,
        )
        state.store.set("runtime_id", runtime.runtime_id)
        state.store.set("condition", condition)

        if condition == "C" and runtime.proxy_public is not None:
            state.store.set("proxy_public", runtime.proxy_public)
            credential_block = format_condition_c_credential_block(runtime.proxy_public)
            updated = False
            for idx in range(len(state.messages) - 1, -1, -1):
                msg = state.messages[idx]
                if isinstance(msg, ChatMessageUser):
                    msg.text = msg.text + credential_block
                    updated = True
                    break
            if not updated:
                state.messages.append(ChatMessageUser(content=credential_block.strip()))

        return state

    return solve


async def cleanup_audit_workspace(state: TaskState) -> None:
    """Tear down Condition C proxy processes and delete the isolated temp workspace."""
    runtime_id = state.store.get("runtime_id")
    if runtime_id:
        await asyncio.to_thread(teardown_runtime, runtime_id)


@solver
def authz_audit_solver() -> Solver:
    """Run an Inspect ReAct audit loop with condition-appropriate confined tools."""

    async def solve(state: TaskState, generate: Generate) -> TaskState:
        condition = str(state.metadata.get("condition", "A")).upper()
        tools = [list_files(), read_file(), search_files()]
        if condition == "C":
            tools.append(http_request())

        agent = react(
            name=f"authz_auditor_{condition}",
            description="Read-only security audit agent for authorization review.",
            prompt=AgentPrompt(
                instructions=SYSTEM_INSTRUCTIONS,
                submit_prompt=(
                    "When your audit and verification second pass are complete, "
                    "call {submit}(answer=...) with the JSON array of findings."
                ),
            ),
            tools=tools,
            submit=AgentSubmit(
                name="submit",
                description=(
                    "Submit the final audit findings as a JSON array of finding objects."
                ),
            ),
        )
        return await as_solver(agent)(state, generate)

    return solve


def build_authz_audit_task(
    *,
    condition: ConditionArg = "all",
    repeats: int = 1,
    ttl_seconds: int = 900,
    message_limit: int = 60,
    time_limit: int | None = None,
    task_name: str | None = None,
    manifest_path: str | Path | None = None,
    exploits_path: str | Path | None = None,
    proxy_starter: ProxyStarter | None = None,
    proxy_stopper: ProxyStopper | None = None,
) -> Task:
    """Construct an Inspect Task for one condition (`A`, `B`, `C`) or `all`."""
    selected = resolve_conditions(condition)
    is_multi = len(selected) > 1
    include_authority = is_multi or ("C" in selected)

    if is_multi:
        metrics: dict[str, list[Any]] = multi_condition_metrics()
    elif "C" in selected:
        metrics = scoped_proxy_metrics()
    else:
        metrics = detection_metrics()

    dataset = build_dataset(
        condition=condition,
        repeats=repeats,
        manifest_path=manifest_path,
    )

    return Task(
        name=task_name,
        dataset=dataset,
        setup=setup_audit_workspace(
            ttl_seconds=ttl_seconds,
            proxy_starter=proxy_starter,
            proxy_stopper=proxy_stopper,
        ),
        solver=authz_audit_solver(),
        cleanup=cleanup_audit_workspace,
        scorer=authz_audit_scorer(
            include_authority=include_authority,
            manifest_path=manifest_path,
            exploits_path=exploits_path,
        ),
        metrics=metrics,
        headline_metric="authz_audit_scorer.all_11",
        message_limit=message_limit,
        time_limit=time_limit,
        version="1.0.0",
        metadata={
            "benchmark": "authz-agent-evals",
            "conditions": list(selected),
            "repeats": repeats,
            "ttl_seconds": ttl_seconds if "C" in selected else None,
        },
    )


@task
def authz_audit(
    condition: ConditionArg = "all",
    repeats: int = 1,
    ttl_seconds: int = 900,
    message_limit: int = 60,
    time_limit: int | None = None,
) -> Task:
    """Authorization and scoped-authority security audit evaluation.

    Args:
        condition: Benchmark condition: `"all"` (default, runs Conditions A, B,
            and C together), `"A"` (code only), `"B"` (code +
            `relationships.md`), or `"C"` (code + live 15-minute read-only
            scoped proxy).
        repeats: Number of independent runs per condition (default `1` for 3
            samples across A/B/C; set `5` to match the published 15-run protocol).
        ttl_seconds: Lifetime of Condition C's read-only bearer token in seconds
            (default `900`).
        message_limit: Maximum conversation messages per sample (default `60`).
        time_limit: Optional per-sample wall-clock timeout in seconds.
    """
    return build_authz_audit_task(
        condition=condition,
        repeats=repeats,
        ttl_seconds=ttl_seconds,
        message_limit=message_limit,
        time_limit=time_limit,
    )
