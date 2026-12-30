"""Dataset construction for the authorization audit Inspect evaluation."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Literal

from inspect_ai.dataset import MemoryDataset, Sample

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import eval as eval_pkg
from eval.score import CONDITIONS, load_bugs
from authz_agent_evals.prompts import (
    CONDITION_A_PROMPT,
    CONDITION_B_PROMPT,
    CONDITION_C_BASE_PROMPT,
)

ConditionArg = Literal["A", "B", "C", "all"]

CONDITION_NAMES: dict[str, str] = {
    "A": "code_only",
    "B": "with_relationships",
    "C": "scoped_proxy",
}

CONDITION_PROMPTS: dict[str, str] = {
    "A": CONDITION_A_PROMPT,
    "B": CONDITION_B_PROMPT,
    "C": CONDITION_C_BASE_PROMPT,
}

DEFAULT_MANIFEST = Path(eval_pkg.__file__).resolve().parent / "ground_truth.yaml"


def resolve_conditions(condition: str) -> tuple[str, ...]:
    """Validate and normalize the requested condition selector."""
    normalized = condition.strip()
    if normalized.lower() == "all":
        return CONDITIONS
    upper = normalized.upper()
    if upper in CONDITIONS:
        return (upper,)
    raise ValueError(
        f"Unsupported condition {condition!r}; expected one of 'A', 'B', 'C', or 'all'."
    )


def build_dataset(
    condition: ConditionArg = "A",
    repeats: int = 1,
    manifest_path: str | Path | None = None,
) -> MemoryDataset:
    """Build an Inspect MemoryDataset for the selected benchmark condition(s).

    Each sample represents one fresh, isolated audit run (`A1`, `B1`, `C1`, ...).
    The ground-truth bug IDs are stored in `Sample.target` for Inspect logging
    only and are never shown to the evaluated model.
    """
    if repeats < 1:
        raise ValueError(f"repeats must be >= 1, got {repeats}")

    selected = resolve_conditions(condition)
    bugs = load_bugs(Path(manifest_path) if manifest_path else DEFAULT_MANIFEST)
    target_ids = [bug["id"] for bug in bugs]

    samples: list[Sample] = []
    for cond in selected:
        for run_index in range(1, repeats + 1):
            sample_id = f"{cond}{run_index}"
            samples.append(
                Sample(
                    id=sample_id,
                    input=CONDITION_PROMPTS[cond],
                    target=target_ids,
                    metadata={
                        "condition": cond,
                        "condition_name": CONDITION_NAMES[cond],
                        "run": run_index,
                        "has_relationships_note": cond == "B",
                        "has_scoped_proxy": cond == "C",
                    },
                )
            )

    name = (
        f"authz_audit_{CONDITION_NAMES[selected[0]]}"
        if len(selected) == 1
        else "authz_audit_all"
    )
    return MemoryDataset(samples=samples, name=name)
