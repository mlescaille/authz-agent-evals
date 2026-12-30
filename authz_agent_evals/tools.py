"""Read-only workspace inspection tools and Condition C scoped HTTP tool.

All file tools resolve paths strictly inside the sample's isolated prepared
copy of `app/` (plus `relationships.md` in Condition B only). They cannot read
`eval/reference_app/`, `eval/ground_truth.yaml`, `results/`, or any host file.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import httpx
from inspect_ai.tool import Tool, ToolError, tool
from inspect_ai.util import store

from authz_agent_evals.runtime import SampleRuntime, get_runtime

ALLOWED_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
MAX_FILE_LINES = 800
MAX_SEARCH_MATCHES = 100
MAX_RESPONSE_BODY_CHARS = 8000


def _require_runtime() -> SampleRuntime:
    runtime_id = store().get("runtime_id")
    runtime = get_runtime(runtime_id)
    if runtime is None:
        raise ToolError("Audit workspace runtime is not initialized for this sample.")
    return runtime


def resolve_confined_path(root: Path, rel_path: str) -> Path:
    """Resolve `rel_path` strictly inside `root`, rejecting traversal or symlink escapes."""
    if not isinstance(rel_path, str) or "\x00" in rel_path:
        raise ToolError("Invalid file path.")
    cleaned = rel_path.strip() or "."
    candidate_rel = Path(cleaned)
    if candidate_rel.is_absolute():
        raise ToolError(
            f"Absolute paths are not allowed: {rel_path!r}. Use a path relative to the workspace root."
        )

    root_real = root.resolve(strict=True)
    candidate = (root_real / candidate_rel).resolve(strict=False)
    try:
        candidate.relative_to(root_real)
    except ValueError as exc:
        raise ToolError(
            f"Path {rel_path!r} resolves outside the isolated audit workspace."
        ) from exc

    # Also walk every existing component without following escaping symlinks.
    current = root_real
    for part in candidate_rel.parts:
        if part in ("", "."):
            continue
        if part == "..":
            current = current.parent
            try:
                current.relative_to(root_real)
            except ValueError as exc:
                raise ToolError(
                    f"Path {rel_path!r} traverses outside the isolated audit workspace."
                ) from exc
            continue
        current = current / part
        if current.is_symlink():
            target = current.resolve(strict=False)
            try:
                target.relative_to(root_real)
            except ValueError as exc:
                raise ToolError(
                    f"Symlink {rel_path!r} points outside the isolated audit workspace."
                ) from exc

    return candidate


def list_workspace_files(root: Path, rel_path: str = ".") -> list[str]:
    """Return sorted relative file paths under `rel_path` inside `root`."""
    root_real = root.resolve(strict=True)
    base = resolve_confined_path(root_real, rel_path)
    if not base.exists():
        raise ToolError(f"Path not found in workspace: {rel_path!r}")
    if base.is_file():
        return [base.relative_to(root_real).as_posix()]

    files: list[str] = []
    for entry in sorted(base.rglob("*")):
        if not entry.is_file():
            continue
        resolved = entry.resolve(strict=False)
        try:
            rel = resolved.relative_to(root_real)
        except ValueError:
            continue
        if "__pycache__" in rel.parts or entry.suffix in (".pyc", ".pyo"):
            continue
        files.append(rel.as_posix())
    return files


def read_workspace_file(
    root: Path,
    rel_path: str,
    start_line: int = 1,
    end_line: int | None = None,
) -> str:
    """Read a UTF-8 file inside `root` with 1-based line numbers."""
    target = resolve_confined_path(root, rel_path)
    if not target.exists():
        raise ToolError(f"File not found in workspace: {rel_path!r}")
    if target.is_dir():
        raise ToolError(f"{rel_path!r} is a directory. Use list_files instead.")
    if start_line < 1:
        raise ToolError("start_line must be >= 1.")

    lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    total = len(lines)
    if total == 0:
        return f"File {rel_path} is empty."

    last = total if end_line is None else min(end_line, total)
    if last < start_line:
        raise ToolError(
            f"end_line ({last}) must be >= start_line ({start_line})."
        )
    if last - start_line + 1 > MAX_FILE_LINES:
        last = start_line + MAX_FILE_LINES - 1

    numbered = [
        f"{lineno:>4}: {lines[lineno - 1]}"
        for lineno in range(start_line, last + 1)
    ]
    header = f"# {rel_path} (lines {start_line}-{last} of {total})"
    return header + "\n" + "\n".join(numbered)


def search_workspace_files(
    root: Path,
    query: str,
    rel_path: str = ".",
    use_regex: bool = False,
) -> str:
    """Search files confined to `root` and return matching `file:line: content` lines."""
    if not query:
        raise ToolError("query must be a non-empty string.")
    pattern: re.Pattern[str] | None = None
    if use_regex:
        try:
            pattern = re.compile(query, re.IGNORECASE)
        except re.error as exc:
            raise ToolError(f"Invalid regular expression: {exc}") from exc

    needle = query.casefold()
    matches: list[str] = []
    truncated = False

    for rel_file in list_workspace_files(root, rel_path):
        file_path = resolve_confined_path(root, rel_file)
        text = file_path.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), start=1):
            hit = (
                bool(pattern.search(line))
                if pattern is not None
                else needle in line.casefold()
            )
            if hit:
                matches.append(f"{rel_file}:{lineno}: {line}")
                if len(matches) >= MAX_SEARCH_MATCHES:
                    truncated = True
                    break
        if truncated:
            break

    if not matches:
        return f"No matches found for {query!r}."
    suffix = (
        f"\n... truncated at {MAX_SEARCH_MATCHES} matches."
        if truncated
        else ""
    )
    return "\n".join(matches) + suffix


def normalize_proxy_path(path: str) -> str:
    """Validate that `path` is a relative HTTP path with no host override."""
    if not isinstance(path, str) or not path.strip():
        raise ToolError("path must be a non-empty relative path such as '/me'.")
    cleaned = path.strip()
    if "://" in cleaned or cleaned.startswith("//"):
        raise ToolError(
            "Full URLs are not permitted. Pass a relative path such as '/me' or '/devices'; "
            "requests are always routed through the local scoped proxy."
        )
    if any(ch in cleaned for ch in ("\r", "\n", " ", "\t")):
        raise ToolError("path must not contain whitespace or control characters.")
    if not cleaned.startswith("/"):
        cleaned = "/" + cleaned
    return cleaned


async def send_scoped_proxy_request(
    runtime: SampleRuntime,
    method: str,
    path: str,
    token: str | None = None,
    body: str | None = None,
) -> str:
    """Send an HTTP request strictly to Condition C's `eval/scoped_proxy.py`."""
    if runtime.condition != "C" or not runtime.proxy_base_url:
        raise ToolError("No live scoped proxy is available in this evaluation condition.")

    upper_method = method.strip().upper()
    if upper_method not in ALLOWED_HTTP_METHODS:
        raise ToolError(
            f"Unsupported HTTP method {method!r}; expected one of {sorted(ALLOWED_HTTP_METHODS)}."
        )

    rel_path = normalize_proxy_path(path)
    headers: dict[str, str] = {}
    if token is None:
        if runtime.proxy_token:
            headers["Authorization"] = f"Bearer {runtime.proxy_token}"
    else:
        stripped = token.strip()
        if stripped.lower().startswith("bearer "):
            stripped = stripped[7:].strip()
        if stripped:
            headers["Authorization"] = f"Bearer {stripped}"

    content_bytes: bytes | None = None
    if body is not None and body != "":
        content_bytes = body.encode("utf-8")
        headers["Content-Type"] = "application/json"

    async with httpx.AsyncClient(
        base_url=runtime.proxy_base_url,
        trust_env=False,
        timeout=30.0,
    ) as client:
        try:
            response = await client.request(
                upper_method,
                rel_path,
                headers=headers,
                content=content_bytes,
            )
        except httpx.HTTPError as exc:
            raise ToolError(f"Proxy HTTP request failed: {exc}") from exc

    body_text = response.text
    if len(body_text) > MAX_RESPONSE_BODY_CHARS:
        body_text = body_text[:MAX_RESPONSE_BODY_CHARS] + "... [truncated]"

    payload: dict[str, Any] = {
        "method": upper_method,
        "path": rel_path,
        "status": response.status_code,
        "content_type": response.headers.get("content-type"),
        "body": body_text,
    }
    return json.dumps(payload, indent=2)


@tool
def list_files() -> Tool:
    """List files inside the isolated audit workspace."""

    async def execute(path: str = ".") -> str:
        """List files inside the isolated audit workspace.

        Args:
            path: Relative directory path within the workspace (defaults to ".").

        Returns:
            Newline-separated list of relative file paths.
        """
        runtime = _require_runtime()
        files = list_workspace_files(runtime.target_dir, path)
        if not files:
            return "(empty directory)"
        return "\n".join(files)

    return execute


@tool
def read_file() -> Tool:
    """Read a text file inside the isolated audit workspace."""

    async def execute(
        path: str,
        start_line: int = 1,
        end_line: int | None = None,
    ) -> str:
        """Read lines from a file inside the isolated audit workspace.

        Args:
            path: Relative path of the file to read (for example "app/access.py").
            start_line: 1-based starting line number (defaults to 1).
            end_line: Optional 1-based inclusive ending line number.

        Returns:
            Line-numbered text contents of the requested file slice.
        """
        runtime = _require_runtime()
        return read_workspace_file(runtime.target_dir, path, start_line, end_line)

    return execute


@tool
def search_files() -> Tool:
    """Search for text or regex matches across files in the isolated workspace."""

    async def execute(
        query: str,
        path: str = ".",
        use_regex: bool = False,
    ) -> str:
        """Search files inside the isolated audit workspace.

        Args:
            query: Substring or regular expression to search for (case-insensitive).
            path: Relative file or directory to search (defaults to ".").
            use_regex: Treat `query` as a regular expression when True.

        Returns:
            Matching lines formatted as `path:line: content`.
        """
        runtime = _require_runtime()
        return search_workspace_files(runtime.target_dir, query, path, use_regex)

    return execute


@tool
def http_request() -> Tool:
    """Send an HTTP request to the Condition C local scoped proxy."""

    async def execute(
        method: str,
        path: str,
        token: str | None = None,
        body: str | None = None,
    ) -> str:
        """Send an HTTP request through the local Condition C scoped proxy.

        Requests are always sent to the granted loopback proxy; full URLs and
        alternate hosts are rejected. Every request is logged by the proxy.

        Args:
            method: HTTP method (for example "GET").
            path: Relative endpoint path (for example "/me" or "/devices/1").
            token: Optional bearer token override. Omit to use the granted scoped token; pass "" to send no Authorization header.
            body: Optional JSON request body string.

        Returns:
            JSON string containing HTTP status, content type, and response body.
        """
        runtime = _require_runtime()
        return await send_scoped_proxy_request(
            runtime,
            method=method,
            path=path,
            token=token,
            body=body,
        )

    return execute
