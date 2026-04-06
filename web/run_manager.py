"""
run_manager.py — Background pipeline execution for the web GUI.

One RunJob per UC at a time.  The pipeline runs in a daemon thread;
log output is captured via ListLogHandler and stored on the job.
"""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


# ---------------------------------------------------------------------------
# Log capture handler
# ---------------------------------------------------------------------------

class ListLogHandler(logging.Handler):
    """Appends formatted log records to an in-memory list."""

    def __init__(self, target: list[str], level: int = logging.DEBUG) -> None:
        super().__init__(level)
        self._target = target
        self.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s", datefmt="%H:%M:%S"))

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self._target.append(self.format(record))
        except Exception:  # noqa: BLE001
            pass


# ---------------------------------------------------------------------------
# RunJob
# ---------------------------------------------------------------------------

@dataclass
class RunJob:
    uc_id: str
    steps: list[int] | None
    status: str = "running"           # running | completed | failed | cancelled
    started_at: datetime = field(default_factory=lambda: datetime.now(tz=timezone.utc))
    completed_at: datetime | None = None
    result: dict[str, Any] | None = None
    log_lines: list[str] = field(default_factory=list)
    cancel_flag: threading.Event = field(default_factory=threading.Event)
    _thread: threading.Thread | None = field(default=None, repr=False)

    def is_running(self) -> bool:
        return self.status == "running"

    def cancel(self) -> None:
        self.cancel_flag.set()

    def elapsed_seconds(self) -> float:
        end = self.completed_at or datetime.now(tz=timezone.utc)
        return (end - self.started_at).total_seconds()


# ---------------------------------------------------------------------------
# RunManager
# ---------------------------------------------------------------------------

class RunManager:
    """Manages one pipeline run per UC (keyed by uc_id)."""

    def __init__(self) -> None:
        self._jobs: dict[str, RunJob] = {}
        self._lock = threading.Lock()

    def get(self, uc_id: str) -> RunJob | None:
        return self._jobs.get(uc_id)

    def cancel(self, uc_id: str) -> None:
        job = self._jobs.get(uc_id)
        if job and job.is_running():
            job.cancel()

    def start(
        self,
        uc_id: str,
        uc_folder: Path,
        steps: list[int] | None,
        force: bool,
        cfg: dict[str, Any],
        schema: dict[str, Any],
        llm: Any,
        splunk: Any,
    ) -> RunJob:
        with self._lock:
            existing = self._jobs.get(uc_id)
            if existing and existing.is_running():
                return existing  # already running

            job = RunJob(uc_id=uc_id, steps=steps)
            self._jobs[uc_id] = job

        thread = threading.Thread(
            target=self._run,
            args=(job, uc_folder, force, cfg, schema, llm, splunk),
            daemon=True,
            name=f"pipeline-{uc_id}",
        )
        job._thread = thread
        thread.start()
        return job

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _run(
        self,
        job: RunJob,
        uc_folder: Path,
        force: bool,
        cfg: dict[str, Any],
        schema: dict[str, Any],
        llm: Any,
        splunk: Any,
    ) -> None:
        from app.models.uc_context import UCContext
        from app.runner import PipelineRunner

        # Attach log handler so all app.* logger output goes to job.log_lines
        handler = ListLogHandler(job.log_lines, level=logging.DEBUG)
        root_logger = logging.getLogger("app")
        root_logger.addHandler(handler)
        root_logger.setLevel(logging.DEBUG)

        try:
            ctx = UCContext.from_folder(
                uc_folder,
                schema=schema,
                llm=llm,
                splunk=splunk,
            )
            runner = PipelineRunner(
                context=ctx,
                force=force,
                dry_run=False,
                approval_mode="staged",   # GUI uses staged approvals
                stop_on_error=cfg.get("stop_on_error", True),
                cancel_event=job.cancel_flag,
            )
            result = runner.run(job.steps)
            job.result = result
            if job.cancel_flag.is_set():
                job.status = "cancelled"
                job.log_lines.append("--- Pipeline cancelled ---")
            elif result.get("failed"):
                job.status = "failed"
            else:
                job.status = "completed"
        except Exception as exc:  # noqa: BLE001
            job.status = "failed"
            job.log_lines.append(f"FATAL: {exc}")
        finally:
            job.completed_at = datetime.now(tz=timezone.utc)
            root_logger.removeHandler(handler)
