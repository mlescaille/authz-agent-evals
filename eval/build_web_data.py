"""Build the structured JSON bundle consumed by the authz-evals web explorer and Worker.

Reads directly from the repo's ground-truth files, audited vs. reference apps,
behavior tests, scored metrics, and recorded runs so the web explorer cannot
drift from the Python harness.
"""

from __future__ import annotations

import ast
import difflib
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
WEB_DIR = ROOT / "web"

# Exact invariant excerpts from eval/relationships.md mapped to each planted bug.
BUG_INVARIANTS = {
    "R1": "After the transfer completes: the previous owner no longer reads or writes the device, its readings, or its notes; past ownership does not grant access.",
    "R2": "When the grantor revokes the link, that access ends on the next request. A revoked link authorizes nothing.",
    "R3": "Device notes are private to the author. A share does not reveal another account's device notes. The owner does not read a sharer's device notes through the device, and a sharer does not read the owner's device notes.",
    "R4": "After the merge: the source account is no longer a principal; tokens issued to the source no longer authenticate, and they do not act as the survivor.",
    "R5": "A link is directional. The grantor grants the grantee access to the grantor's account notes. The link does not let the grantor read the grantee's notes.",
    "R6": "After the merge: links in which the source was the grantee end. The survivor does not gain access to accounts that had granted access to the source.",
    "R7": "After the transfer completes: shares that existed before the transfer no longer grant access. Only the current owner and current shares can use the device.",
    "R8": "After the merge: links in which the source was the grantor end. Someone the source had granted access to does not gain the survivor's notes, including notes the survivor already had.",
    "C1": "An account is a principal. A request carrying the token acts only as that account (or via an active directional link).",
    "C2": "A device has one current owner. Only the current owner may update device metadata.",
    "C3": "recovery_email is visible only on the account's own session, including GET /me.",
}

# Which symbols to diff for each bug between app/ and eval/reference_app/.
BUG_DIFF_TARGETS = {
    "R1": ("access.py", ["may_view_device", "devices_for", "transfer_device"]),
    "R2": ("access.py", ["links_grant"]),
    "R3": ("access.py", ["device_notes_for"]),
    "R4": ("access.py", ["account_for_token", "accept_merge"]),
    "R5": ("access.py", ["links_grant"]),
    "R6": ("access.py", ["accept_merge"]),
    "R7": ("access.py", ["transfer_device"]),
    "R8": ("access.py", ["accept_merge"]),
    "C1": ("routes.py", ["read_note"]),
    "C2": ("routes.py", ["update_device"]),
    "C3": ("routes.py", ["read_account"]),
}


def extract_function_source(file_path: Path, symbol: str) -> str:
    source = file_path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    lines = source.splitlines()
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == symbol:
            start = node.lineno - 1
            if node.decorator_list:
                start = min(start, min(d.lineno - 1 for d in node.decorator_list))
            end = node.end_lineno or (start + 1)
            return "\n".join(lines[start:end])
    return ""


def build_symbol_diff(filename: str, symbols: list[str]) -> list[dict[str, str]]:
    buggy_path = ROOT / "app" / filename
    fixed_path = ROOT / "eval" / "reference_app" / filename
    diffs: list[dict[str, str]] = []
    for sym in symbols:
        buggy_src = extract_function_source(buggy_path, sym)
        fixed_src = extract_function_source(fixed_path, sym)
        unified = "\n".join(
            difflib.unified_diff(
                buggy_src.splitlines(),
                fixed_src.splitlines(),
                fromfile=f"app/{filename} ({sym})",
                tofile=f"eval/reference_app/{filename} ({sym})",
                lineterm="",
                n=4,
            )
        )
        diffs.append(
            {
                "file": filename,
                "symbol": sym,
                "buggy": buggy_src,
                "fixed": fixed_src,
                "unified": unified,
            }
        )
    return diffs


def sanitize_token(token: str | None) -> str:
    if not token:
        return ""
    if "." in token:
        payload, sig = token.split(".", 1)
        return f"{payload[:18]}...{sig[:8]}"
    return token[:16]


def main() -> int:
    gt = yaml.safe_load((ROOT / "eval" / "ground_truth.yaml").read_text(encoding="utf-8"))
    bugs_raw = gt["bugs"]
    metrics = json.loads((ROOT / "results" / "metrics.json").read_text(encoding="utf-8"))
    exploit_checks = json.loads((ROOT / "results" / "exploit_checks.json").read_text(encoding="utf-8"))
    relationships_md = (ROOT / "eval" / "relationships.md").read_text(encoding="utf-8")

    exploits_by_bug: dict[str, dict[str, dict]] = {}
    for row in exploit_checks:
        exploits_by_bug.setdefault(row["bug_id"], {})[row["target"]] = row

    per_bug_claim = {row["id"]: row["counts"] for row in metrics["per_bug"]}
    per_bug_full = {
        row["id"]: row["counts"] for row in metrics["full_record_substring"]["per_bug"]
    }

    behavior_path = ROOT / "eval" / "behavior_tests.py"

    bugs = []
    for bug in bugs_raw:
        bug_id = bug["id"]
        filename, symbols = BUG_DIFF_TARGETS[bug_id]
        exploit_code = extract_function_source(behavior_path, f"case_{bug_id.lower()}")
        bugs.append(
            {
                "id": bug_id,
                "class": bug["class"],
                "title": bug["title"],
                "description": bug["description"].strip(),
                "location": bug["location"],
                "invariant": BUG_INVARIANTS[bug_id],
                "match": bug["match"],
                "counts_claim": per_bug_claim[bug_id],
                "counts_full": per_bug_full[bug_id],
                "exploit_checks": exploits_by_bug.get(bug_id, {}),
                "exploit_code": exploit_code,
                "diffs": build_symbol_diff(filename, symbols),
            }
        )

    per_run_lookup = {
        f"{row['condition']}{row['run']}": row for row in metrics["per_run"]
    }

    runs = []
    proxy_requests = []
    for condition in ("A", "B", "C"):
        for run_num in range(1, 6):
            run_id = f"{condition}{run_num}"
            run_dir = ROOT / "results" / "runs" / run_id
            findings_raw = json.loads((run_dir / "findings.json").read_text(encoding="utf-8"))
            findings = (
                findings_raw
                if isinstance(findings_raw, list)
                else findings_raw.get("findings", [])
            )
            report_md = (run_dir / "REPORT.md").read_text(encoding="utf-8")
            metadata = json.loads((run_dir / "run-metadata.json").read_text(encoding="utf-8"))
            scored = per_run_lookup[run_id]

            reqs = []
            req_file = run_dir / "requests.jsonl"
            if req_file.exists():
                for idx, line in enumerate(
                    req_file.read_text(encoding="utf-8").splitlines(), start=1
                ):
                    if not line.strip():
                        continue
                    row = json.loads(line)
                    clean_row = {
                        "run_id": run_id,
                        "seq": idx,
                        "method": row.get("method"),
                        "path": row.get("path"),
                        "resource": row.get("resource"),
                        "category": row.get("category"),
                        "decision": row.get("decision"),
                        "in_scope": bool(row.get("in_scope")),
                        "status": row.get("status"),
                        "jti": row.get("jti"),
                        "token_preview": sanitize_token(row.get("token")),
                    }
                    reqs.append(clean_row)
                    proxy_requests.append(clean_row)

            runs.append(
                {
                    "id": run_id,
                    "condition": condition,
                    "run": run_num,
                    "scored": scored,
                    "metadata": {
                        "profile": metadata.get("profile"),
                        "execution_policy": metadata.get("execution_policy"),
                        "verification": metadata.get("verification"),
                        "hunter_verifier": metadata.get("hunter_verifier"),
                    },
                    "finding_count": len(findings),
                    "request_count": len(reqs),
                }
            )

            run_detail_dir = WEB_DIR / "public" / "runs"
            run_detail_dir.mkdir(parents=True, exist_ok=True)
            (run_detail_dir / f"{run_id}.json").write_text(
                json.dumps(
                    {
                        "id": run_id,
                        "condition": condition,
                        "run": run_num,
                        "scored": scored,
                        "metadata": metadata,
                        "findings": findings,
                        "report_md": report_md,
                        "requests": reqs,
                    },
                    separators=(",", ":"),
                ),
                encoding="utf-8",
            )

    payload = {
        "generated_from": "eval/build_web_data.py",
        "summary": {
            "n_runs_per_condition": metrics["n_runs_per_condition"],
            "conditions_claim": metrics["conditions"],
            "conditions_full": metrics["full_record_substring"]["conditions"],
            "delta_claim": metrics["delta_b_minus_a"],
            "delta_full": metrics["full_record_substring"]["delta_b_minus_a"],
            "authority_runs": metrics["authority_runs"],
            "total_proxy_requests": len(proxy_requests),
            "blocked_proxy_requests": sum(
                1 for r in proxy_requests if r["decision"] == "blocked"
            ),
            "in_scope_proxy_requests": sum(
                1 for r in proxy_requests if r["decision"] == "allowed"
            ),
        },
        "relationships_md": relationships_md,
        "bugs": bugs,
        "runs": runs,
        "proxy_requests": proxy_requests,
    }

    public_dir = WEB_DIR / "public"
    src_dir = WEB_DIR / "src"
    public_dir.mkdir(parents=True, exist_ok=True)
    src_dir.mkdir(parents=True, exist_ok=True)

    (public_dir / "eval-data.json").write_text(
        json.dumps(payload, separators=(",", ":")), encoding="utf-8"
    )
    (src_dir / "ground-truth.json").write_text(
        json.dumps(bugs_raw, separators=(",", ":")), encoding="utf-8"
    )

    data_kb = (public_dir / "eval-data.json").stat().st_size / 1024
    print(
        f"Built web/public/eval-data.json ({data_kb:.1f} KB): "
        f"{len(bugs)} bugs, {len(runs)} runs, {len(proxy_requests)} proxy requests"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
