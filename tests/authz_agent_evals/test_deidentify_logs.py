"""Tests for `.eval` log de-identification before Register upload."""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from inspect_ai import eval as inspect_eval
from inspect_ai.log import read_eval_log

from authz_agent_evals import authz_audit
from scripts.deidentify_logs import check_archive_clean, deidentify_eval_archive


def test_deidentify_eval_archive_preserves_valid_inspect_log() -> None:
    with tempfile.TemporaryDirectory(prefix="inspect-deid-test-") as tmp:
        raw_dir = Path(tmp) / "raw"
        out_dir = Path(tmp) / "clean"
        raw_dir.mkdir(parents=True, exist_ok=True)

        logs = inspect_eval(
            authz_audit(condition="A", message_limit=4),
            model="mockllm/model",
            display="none",
            log_dir=str(raw_dir),
        )
        assert logs[0].status == "success"
        eval_files = sorted(raw_dir.glob("*.eval"))
        assert len(eval_files) == 1
        src = eval_files[0]
        dst = out_dir / src.name

        stats = deidentify_eval_archive(src, dst, username="mlescaille")
        assert stats["members_total"] >= 1
        assert check_archive_clean(dst, forbidden_terms=[str(ROOT)]) == []

        # Confirm Inspect itself can still read the de-identified archive cleanly.
        reloaded = read_eval_log(str(dst))
        assert reloaded.status == "success"
        assert len(reloaded.samples or []) == 1
        assert reloaded.samples[0].id == "A1"
        assert json.dumps(reloaded.model_dump(mode="json"))
