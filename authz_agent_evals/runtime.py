"""Isolated per-sample workspace and Condition C scoped-proxy runtime manager.

Non-serializable handles (temporary directories and Condition C subprocesses)
stay in a process-local registry keyed by an opaque `runtime_id` stored in
Inspect's sample `store()`. This keeps Inspect transcripts JSON-serializable
and guarantees every sample workspace and proxy process is torn down in cleanup.
"""

from __future__ import annotations

import atexit
import shutil
import sys
import tempfile
import threading
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from eval.prepare_run import prepare as prepare_isolated_copy
from eval.scoped_server import shutdown as shutdown_scoped_server
from eval.scoped_server import start as start_scoped_server
from eval.score import load_requests

ProxyStarter = Callable[[Path, int], dict[str, Any]]
ProxyStopper = Callable[[dict[str, Any]], None]


@dataclass
class SampleRuntime:
    """Live runtime resources owned by a single Inspect sample attempt."""

    runtime_id: str
    condition: str
    root_dir: Path
    target_dir: Path
    proxy_running: dict[str, Any] | None = None
    proxy_public: dict[str, Any] | None = None
    proxy_log_path: Path | None = None
    proxy_stopper: ProxyStopper | None = None

    @property
    def proxy_base_url(self) -> str | None:
        if self.proxy_public is None:
            return None
        return str(self.proxy_public["base_url"])

    @property
    def proxy_token(self) -> str | None:
        if self.proxy_public is None:
            return None
        return str(self.proxy_public["token"])


_REGISTRY_LOCK = threading.Lock()
_ACTIVE_RUNTIMES: dict[str, SampleRuntime] = {}


def create_runtime(
    condition: str,
    ttl_seconds: int = 900,
    *,
    proxy_starter: ProxyStarter | None = None,
    proxy_stopper: ProxyStopper | None = None,
) -> SampleRuntime:
    """Create an isolated temp copy of `app/` (and optional Condition C proxy)."""
    cond = condition.upper()
    if cond not in ("A", "B", "C"):
        raise ValueError(f"Unsupported condition: {condition!r}")

    runtime_id = uuid.uuid4().hex
    root_dir = Path(tempfile.mkdtemp(prefix=f"inspect-authz-{cond}-"))
    workspace_dir = root_dir / "run"

    try:
        target_dir = prepare_isolated_copy(workspace_dir, cond)
        proxy_running: dict[str, Any] | None = None
        proxy_public: dict[str, Any] | None = None
        proxy_log_path: Path | None = None
        stopper: ProxyStopper | None = None

        if cond == "C":
            server_dir = root_dir / "server"
            starter = proxy_starter or start_scoped_server
            stopper = proxy_stopper or shutdown_scoped_server
            proxy_running = starter(server_dir, ttl_seconds)
            proxy_public = dict(proxy_running["public"])
            log_path_raw = (
                proxy_running.get("private", {}).get("log_path")
                or proxy_running.get("log_path")
            )
            if log_path_raw:
                proxy_log_path = Path(log_path_raw)

        runtime = SampleRuntime(
            runtime_id=runtime_id,
            condition=cond,
            root_dir=root_dir,
            target_dir=target_dir,
            proxy_running=proxy_running,
            proxy_public=proxy_public,
            proxy_log_path=proxy_log_path,
            proxy_stopper=stopper,
        )
        with _REGISTRY_LOCK:
            _ACTIVE_RUNTIMES[runtime_id] = runtime
        return runtime
    except Exception:
        shutil.rmtree(root_dir, ignore_errors=True)
        raise


def get_runtime(runtime_id: str | None) -> SampleRuntime | None:
    """Fetch an active sample runtime by opaque ID."""
    if not runtime_id:
        return None
    with _REGISTRY_LOCK:
        return _ACTIVE_RUNTIMES.get(runtime_id)


def read_runtime_requests(runtime_id: str | None) -> list[dict[str, Any]]:
    """Read Condition C request logs recorded by `eval/scoped_proxy.py`."""
    runtime = get_runtime(runtime_id)
    if runtime is None or runtime.proxy_log_path is None:
        return []
    return load_requests(runtime.proxy_log_path)


def teardown_runtime(runtime_id: str | None) -> None:
    """Shut down Condition C server processes and delete the temp workspace."""
    if not runtime_id:
        return
    with _REGISTRY_LOCK:
        runtime = _ACTIVE_RUNTIMES.pop(runtime_id, None)
    if runtime is None:
        return
    try:
        if runtime.proxy_running is not None:
            stopper = runtime.proxy_stopper or shutdown_scoped_server
            stopper(runtime.proxy_running)
    finally:
        shutil.rmtree(runtime.root_dir, ignore_errors=True)


def _cleanup_all_runtimes() -> None:
    with _REGISTRY_LOCK:
        ids = list(_ACTIVE_RUNTIMES.keys())
    for runtime_id in ids:
        try:
            teardown_runtime(runtime_id)
        except Exception:
            pass


atexit.register(_cleanup_all_runtimes)
