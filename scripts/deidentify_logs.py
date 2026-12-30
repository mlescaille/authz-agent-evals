"""Scrub local machine paths and usernames from Inspect `.eval` log archives.

Inspect `.eval` files are ZIP archives containing JSON members (`header.json`,
`reductions.json`, `summaries.json`, `samples/*.json`, `_journal/...`). Before
uploading logs to the UK AISI Inspect Evals Register log store, run this script
to replace personal home directories, repo paths, and usernames with neutral
placeholders while keeping the archive readable by `inspect_ai.log.read_eval_log`.

Usage:
    python scripts/deidentify_logs.py logs/*.eval --out-dir logs/deidentified
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import sys
import zipfile
from pathlib import Path
from typing import Iterable

ROOT = Path(__file__).resolve().parents[1]

_HOME_PATH_PATTERNS = (
    re.compile(r"/Users/[A-Za-z0-9._-]+"),
    re.compile(r"/home/[A-Za-z0-9._-]+"),
    re.compile(r"C:\\\\Users\\\\[A-Za-z0-9._-]+"),
    re.compile(r"C:/Users/[A-Za-z0-9._-]+"),
)

_TMP_DARWIN_PATTERN = re.compile(r"/private/var/folders/[A-Za-z0-9/_-]+/T")


def build_replacements(
    *,
    repo_root: Path = ROOT,
    home_dir: Path | None = None,
    username: str | None = None,
    extra_terms: Iterable[str] = (),
) -> list[tuple[str, str]]:
    """Build ordered `(literal, placeholder)` replacements from most to least specific."""
    resolved_root = str(repo_root.resolve())
    resolved_home = str((home_dir or Path.home()).resolve())
    pairs: list[tuple[str, str]] = [
        (resolved_root, "<REPO_ROOT>"),
        (resolved_root.replace("/", "\\\\"), "<REPO_ROOT>"),
        (resolved_home, "<HOME>"),
        (resolved_home.replace("/", "\\\\"), "<HOME>"),
    ]
    for term in extra_terms:
        if term:
            pairs.append((term, "<REDACTED>"))
    if username:
        pairs.append((f"/Users/{username}", "<HOME>"))
        pairs.append((f"/home/{username}", "<HOME>"))
    # Longest strings first so more specific prefixes match before shorter ones.
    deduped: list[tuple[str, str]] = []
    seen: set[str] = set()
    for src, dst in sorted(pairs, key=lambda item: len(item[0]), reverse=True):
        if src and src not in seen:
            seen.add(src)
            deduped.append((src, dst))
    return deduped


def scrub_text(text: str, replacements: list[tuple[str, str]]) -> str:
    """Replace literal paths and regex home-directory patterns inside text."""
    out = text
    for src, dst in replacements:
        out = out.replace(src, dst)
    for pattern in _HOME_PATH_PATTERNS:
        out = pattern.sub("<HOME>", out)
    out = _TMP_DARWIN_PATTERN.sub("<TMP>", out)
    return out


def deidentify_eval_archive(
    src_path: Path,
    dst_path: Path,
    *,
    repo_root: Path = ROOT,
    home_dir: Path | None = None,
    username: str | None = None,
    extra_terms: Iterable[str] = (),
) -> dict[str, int]:
    """Copy a `.eval` ZIP archive to `dst_path` with JSON text members scrubbed."""
    replacements = build_replacements(
        repo_root=repo_root,
        home_dir=home_dir,
        username=username,
        extra_terms=extra_terms,
    )
    dst_path.parent.mkdir(parents=True, exist_ok=True)

    members_total = 0
    members_modified = 0
    with zipfile.ZipFile(src_path, "r") as zin, zipfile.ZipFile(
        dst_path, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        for info in zin.infolist():
            members_total += 1
            raw = zin.read(info.filename)
            if info.filename.endswith(".json") or info.filename.endswith(".jsonl"):
                decoded = raw.decode("utf-8")
                cleaned = scrub_text(decoded, replacements)
                if cleaned != decoded:
                    members_modified += 1
                # Validate JSON integrity before writing back.
                if info.filename.endswith(".json"):
                    json.loads(cleaned)
                zout.writestr(info, cleaned.encode("utf-8"))
            else:
                zout.writestr(info, raw)

    return {
        "members_total": members_total,
        "members_modified": members_modified,
    }


def check_archive_clean(
    archive_path: Path,
    *,
    forbidden_terms: Iterable[str] = (),
) -> list[str]:
    """Return any remaining personal home paths or forbidden terms in a `.eval` file."""
    hits: list[str] = []
    terms = [term for term in forbidden_terms if term]
    with zipfile.ZipFile(archive_path, "r") as zf:
        for info in zf.infolist():
            if not (info.filename.endswith(".json") or info.filename.endswith(".jsonl")):
                continue
            text = zf.read(info.filename).decode("utf-8", errors="replace")
            for pattern in _HOME_PATH_PATTERNS:
                match = pattern.search(text)
                if match:
                    hits.append(f"{info.filename}: matched {match.group(0)!r}")
            for term in terms:
                if term in text:
                    hits.append(f"{info.filename}: contained forbidden term {term!r}")
    return hits


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logs", nargs="+", help="Path(s) to `.eval` log archive(s).")
    parser.add_argument(
        "--out-dir",
        required=True,
        help="Output directory for de-identified `.eval` files.",
    )
    parser.add_argument(
        "--redact",
        action="append",
        default=[],
        help="Additional literal string to redact (repeatable).",
    )
    args = parser.parse_args(argv)

    out_dir = Path(args.out_dir)
    current_user = os.environ.get("USER") or getpass.getuser()
    failed = False

    for raw_path in args.logs:
        src = Path(raw_path).resolve()
        if not src.exists():
            print(f"ERROR: file not found: {src}", file=sys.stderr)
            return 1
        dst = out_dir / src.name
        stats = deidentify_eval_archive(
            src,
            dst,
            username=current_user,
            extra_terms=args.redact,
        )
        leaks = check_archive_clean(dst, forbidden_terms=args.redact)
        if leaks:
            failed = True
            print(f"FAIL {dst}: remaining sensitive matches: {leaks}", file=sys.stderr)
        else:
            print(
                f"OK {dst} (members={stats['members_total']}, "
                f"scrubbed={stats['members_modified']})"
            )

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
