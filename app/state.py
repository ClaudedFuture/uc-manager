"""
StateManager — persists pipeline step status and outputs to .uc_state.json.

The state file lives inside the UC's own folder so each UC has independent
state that survives across CLI invocations.

State file schema
-----------------
{
  "use_case_id": "UC001",
  "steps": {
    "1": {
      "status": "completed",       // pending|running|completed|failed|awaiting_approval|skipped
      "started_at": "2026-04-06T10:00:00Z",
      "completed_at": "2026-04-06T10:00:05Z",
      "output": { ... }            // the dict returned by step.run()
    },
    ...
  }
}
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

logger = logging.getLogger(__name__)

StepStatus = Literal["pending", "running", "completed", "failed", "awaiting_approval", "skipped"]

_VALID_STATUSES: set[str] = {
    "pending", "running", "completed", "failed", "awaiting_approval", "skipped"
}


class StateManager:
    """
    Read/write pipeline state for a single use case.

    Parameters
    ----------
    state_path:
        Path to the .uc_state.json file (typically <uc_folder>/.uc_state.json).
    use_case_id:
        Identifier stored in the file for human reference.
    """

    def __init__(self, state_path: Path, use_case_id: str) -> None:
        self.state_path = Path(state_path)
        self.use_case_id = use_case_id
        self._state: dict[str, Any] = self._load()

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------

    def _load(self) -> dict[str, Any]:
        if self.state_path.exists():
            try:
                data = json.loads(self.state_path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    logger.debug("Loaded existing state from %s", self.state_path)
                    return data
            except (json.JSONDecodeError, OSError) as exc:
                logger.warning("Could not read state file %s: %s", self.state_path, exc)
        return {"use_case_id": self.use_case_id, "steps": {}}

    def save(self) -> None:
        try:
            self.state_path.write_text(
                json.dumps(self._state, indent=2, default=str), encoding="utf-8"
            )
            logger.debug("State saved to %s", self.state_path)
        except OSError as exc:
            logger.error("Failed to save state to %s: %s", self.state_path, exc)

    # ------------------------------------------------------------------
    # Step status
    # ------------------------------------------------------------------

    def get_status(self, step_number: int) -> StepStatus:
        entry = self._state.get("steps", {}).get(str(step_number), {})
        status = entry.get("status", "pending")
        return status if status in _VALID_STATUSES else "pending"  # type: ignore[return-value]

    def set_status(self, step_number: int, status: StepStatus) -> None:
        steps = self._state.setdefault("steps", {})
        entry = steps.setdefault(str(step_number), {})
        entry["status"] = status
        now = datetime.now(tz=timezone.utc).isoformat()
        if status == "running":
            entry["started_at"] = now
        elif status in ("completed", "failed", "skipped", "awaiting_approval"):
            entry["completed_at"] = now
        self.save()

    def is_completed(self, step_number: int) -> bool:
        return self.get_status(step_number) == "completed"

    def is_skipped(self, step_number: int) -> bool:
        return self.get_status(step_number) == "skipped"

    # ------------------------------------------------------------------
    # Step output (cached results)
    # ------------------------------------------------------------------

    def get_output(self, step_number: int) -> dict[str, Any]:
        return self._state.get("steps", {}).get(str(step_number), {}).get("output", {})

    def set_output(self, step_number: int, output: dict[str, Any]) -> None:
        steps = self._state.setdefault("steps", {})
        entry = steps.setdefault(str(step_number), {})
        entry["output"] = output
        self.save()

    # ------------------------------------------------------------------
    # Bulk helpers
    # ------------------------------------------------------------------

    def load_all_outputs_into_context(self, context: Any) -> None:
        """
        Populate *context.step_outputs* with all persisted step outputs.
        Used when resuming a pipeline run (--from-step or re-run).
        """
        for key, entry in self._state.get("steps", {}).items():
            try:
                step_num = int(key)
            except ValueError:
                continue
            output = entry.get("output", {})
            if output:
                context.step_outputs[step_num] = output

    def reset_step(self, step_number: int) -> None:
        """Clear state for *step_number* so it will be re-run."""
        steps = self._state.get("steps", {})
        steps.pop(str(step_number), None)
        self.save()

    def reset_from(self, step_number: int) -> None:
        """Clear state for *step_number* and all subsequent steps."""
        steps = self._state.get("steps", {})
        keys_to_remove = [k for k in steps if int(k) >= step_number]
        for k in keys_to_remove:
            steps.pop(k)
        self.save()

    def summary(self) -> dict[int, str]:
        """Return {step_number: status} for all recorded steps."""
        return {
            int(k): v.get("status", "pending")
            for k, v in self._state.get("steps", {}).items()
        }
