"""
UCContext — shared state object for a single use-case pipeline run.

One UCContext is created per UC folder and passed to every step.  Steps read
from it and write their outputs back via step_outputs[step_number].
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional

if TYPE_CHECKING:
    from app.clients.llm_client import LLMClient
    from app.clients.splunk_client import SplunkClient


@dataclass
class UCContext:
    """
    Shared context for one UC pipeline run.

    Attributes
    ----------
    use_case_id:
        e.g. "UC001"
    use_case_name:
        Human-readable name from settings.json.
    uc_folder:
        Absolute path to the UC's folder on disk.
    spl_raw:
        Raw SPL text read from search.spl.
    readme_text:
        Raw README.md content.
    settings:
        Parsed settings.json as a dict.
    schema:
        Merged CIM schema dict loaded from schema/ files.
    llm:
        Configured LLMClient instance (may be None for offline/dry-run).
    splunk:
        Configured SplunkClient instance (may be None for offline/dry-run).
    step_outputs:
        Dict mapping step_number (int) → output dict written by that step.
    baseline_sid:
        Splunk job SID for the unmodified baseline search (set by Step 08).
    dry_run:
        When True, no LLM calls or Splunk submissions are made.
    """

    use_case_id: str
    use_case_name: str
    uc_folder: Path
    spl_raw: str
    readme_text: str
    settings: dict[str, Any]
    schema: dict[str, Any] = field(default_factory=dict)

    llm: Optional["LLMClient"] = field(default=None, repr=False)
    splunk: Optional["SplunkClient"] = field(default=None, repr=False)

    step_outputs: dict[int, dict[str, Any]] = field(default_factory=dict)
    baseline_sid: Optional[str] = None
    dry_run: bool = False

    # ------------------------------------------------------------------
    # Convenience properties
    # ------------------------------------------------------------------

    @property
    def spl_path(self) -> Path:
        return self.uc_folder / "search.spl"

    @property
    def readme_path(self) -> Path:
        return self.uc_folder / "README.md"

    @property
    def settings_path(self) -> Path:
        return self.uc_folder / "settings.json"

    @property
    def state_path(self) -> Path:
        return self.uc_folder / ".uc_state.json"

    # ------------------------------------------------------------------
    # Factory
    # ------------------------------------------------------------------

    @classmethod
    def from_folder(
        cls,
        uc_folder: Path,
        schema: dict[str, Any] | None = None,
        llm: "LLMClient | None" = None,
        splunk: "SplunkClient | None" = None,
        dry_run: bool = False,
    ) -> "UCContext":
        """
        Load a UCContext by reading search.spl, README.md, and settings.json
        from *uc_folder*.

        Raises
        ------
        FileNotFoundError
            If any of the three required files is missing.
        ValueError
            If settings.json cannot be parsed.
        """
        import json

        uc_folder = Path(uc_folder)

        spl_path = uc_folder / "search.spl"
        readme_path = uc_folder / "README.md"
        settings_path = uc_folder / "settings.json"

        for p in (spl_path, settings_path):
            if not p.exists():
                raise FileNotFoundError(f"Required file not found: {p}")

        spl_raw = spl_path.read_text(encoding="utf-8")

        readme_text = ""
        if readme_path.exists():
            readme_text = readme_path.read_text(encoding="utf-8")

        try:
            settings: dict[str, Any] = json.loads(settings_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ValueError(f"Could not parse {settings_path}: {exc}") from exc

        use_case_id: str = settings.get("use_case_id", uc_folder.name)
        use_case_name: str = settings.get("name", use_case_id)

        return cls(
            use_case_id=use_case_id,
            use_case_name=use_case_name,
            uc_folder=uc_folder,
            spl_raw=spl_raw,
            readme_text=readme_text,
            settings=settings,
            schema=schema or {},
            llm=llm,
            splunk=splunk,
            dry_run=dry_run,
        )

    def __repr__(self) -> str:
        return (
            f"UCContext(id={self.use_case_id!r}, name={self.use_case_name!r}, "
            f"steps_done={list(self.step_outputs.keys())})"
        )
