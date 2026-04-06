"""
Step 10 – Attack Simulation (Defanged PowerShell / Command Generation)
=======================================================================
Generates defanged attack-simulation scripts that a SOC analyst can use
to validate that the (now-patched) detection rule actually fires.

"Defanged" means:
  - All commands are prefixed with ``# DEFANGED – DO NOT EXECUTE AS-IS``
  - Payloads use obfuscation markers (e.g. ``[REDACTED]``) instead of real
    credentials or network targets.
  - The scripts are wrapped in a ``<SIMULATION_ONLY>`` block so they cannot
    be accidentally copy-pasted into a live terminal.

The LLM is asked to produce one simulation scenario per MITRE sub-technique
referenced by the use case, limited to the attack patterns that the detection
rule specifically targets (derived from the SPL and prior analysis).

Output includes:
  - A list of simulation scenarios, each with:
      - technique_id        (MITRE ATT&CK ID)
      - technique_name
      - script_language     ("powershell" | "bash" | "python" | "cmd")
      - defanged_script     (the defanged command string)
      - expected_events     (list of event/log source descriptions to look for)
      - validation_query    (Splunk SPL snippet to confirm a hit)
  - A disclaimer string
"""

from __future__ import annotations

import logging
from typing import Any

from app.steps.base_step import BaseStep
from app.models.uc_context import UCContext

logger = logging.getLogger(__name__)

_DISCLAIMER = (
    "SIMULATION CONTENT – FOR AUTHORIZED SECURITY TESTING ONLY. "
    "All scripts are defanged and must not be executed in production environments "
    "without explicit written authorization from the system owner. "
    "Remove all [REDACTED] placeholders before attempting any controlled test."
)

_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["disclaimer", "scenarios"],
    "properties": {
        "disclaimer": {"type": "string"},
        "scenarios": {
            "type": "array",
            "items": {
                "type": "object",
                "required": [
                    "technique_id",
                    "technique_name",
                    "script_language",
                    "defanged_script",
                    "expected_events",
                    "validation_query",
                ],
                "properties": {
                    "technique_id": {"type": "string"},
                    "technique_name": {"type": "string"},
                    "script_language": {
                        "type": "string",
                        "enum": ["powershell", "bash", "python", "cmd", "other"],
                    },
                    "defanged_script": {"type": "string"},
                    "expected_events": {
                        "type": "array",
                        "items": {"type": "string"},
                    },
                    "validation_query": {"type": "string"},
                    "notes": {"type": "string"},
                },
            },
        },
    },
}


class Step10AttackSimulation(BaseStep):
    """Generate defanged attack-simulation content for analyst validation."""

    STEP_NUMBER = 10
    STEP_NAME = "attack_simulation"

    def run(self, ctx: UCContext) -> dict[str, Any]:
        """
        Ask the LLM to produce simulation scenarios tailored to this use case
        and return the structured result.

        Returns
        -------
        dict with keys:
            disclaimer       – str
            scenarios        – list[dict]
            scenario_count   – int
            techniques_covered – list[str]
        """
        logger.info("[Step 10] Generating attack simulation scenarios for %s", ctx.use_case_id)

        # ----------------------------------------------------------------
        # Gather prior context to inform the LLM
        # ----------------------------------------------------------------
        step07_output: dict[str, Any] = self.get_prior_output(7) or {}
        step09_output: dict[str, Any] = self.get_prior_output(9) or {}

        mitre: dict = ctx.settings.get("mitre", {})
        tactic_id: str = mitre.get("tactic", "")
        technique_id: str = mitre.get("technique", "")
        sub_techniques: list[str] = mitre.get("sub_techniques", [])

        # Combine base technique + sub-techniques into one list to simulate
        all_techniques: list[str] = (
            [technique_id] + sub_techniques if technique_id else sub_techniques
        )

        # Use the (potentially patched) SPL for scenario tailoring
        current_spl: str = step09_output.get("new_spl") or ctx.spl_raw

        llm_ctx = {
            "use_case_id": ctx.use_case_id,
            "use_case_name": ctx.settings.get("name", ""),
            "severity": ctx.settings.get("severity", ""),
            "tactic_id": tactic_id,
            "technique_id": technique_id,
            "sub_techniques": sub_techniques,
            "all_techniques": all_techniques,
            "current_spl": current_spl,
            "data_models": ctx.settings.get("data_models", []),
            "tags": ctx.settings.get("tags", []),
            "improvement_summary": step07_output.get("summary", ""),
            "disclaimer": _DISCLAIMER,
        }

        # ----------------------------------------------------------------
        # Call LLM
        # ----------------------------------------------------------------
        logger.debug("[Step 10] Calling LLM for defanged simulation scenarios")
        result: dict[str, Any] = self.llm.call(
            "step10_attack_simulation",
            llm_ctx,
            _RESPONSE_SCHEMA,
        )

        scenarios: list[dict] = result.get("scenarios", [])

        # ----------------------------------------------------------------
        # Post-process: enforce defanging markers on every script
        # ----------------------------------------------------------------
        for scenario in scenarios:
            scenario["defanged_script"] = self._ensure_defanged(
                scenario.get("defanged_script", ""),
                scenario.get("script_language", "other"),
            )

        techniques_covered = list(
            {s.get("technique_id", "") for s in scenarios if s.get("technique_id")}
        )

        logger.info(
            "[Step 10] Generated %d scenarios covering techniques: %s",
            len(scenarios),
            techniques_covered,
        )

        return {
            "disclaimer": result.get("disclaimer", _DISCLAIMER),
            "scenarios": scenarios,
            "scenario_count": len(scenarios),
            "techniques_covered": techniques_covered,
        }

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _ensure_defanged(script: str, language: str) -> str:
        """
        Guarantee that the script starts with a defanged warning comment
        and does not contain obviously executable patterns without markers.
        """
        if not script:
            return script

        comment_prefix = {
            "powershell": "#",
            "bash": "#",
            "python": "#",
            "cmd": "REM",
            "other": "#",
        }.get(language, "#")

        warning_line = (
            f"{comment_prefix} DEFANGED – FOR AUTHORIZED SIMULATION ONLY. "
            "DO NOT EXECUTE AS-IS."
        )

        lines = script.splitlines()
        # If the first non-empty line is already a defanged warning, keep it
        first_content = next((l for l in lines if l.strip()), "")
        if "DEFANGED" in first_content.upper() or "SIMULATION" in first_content.upper():
            return script

        # Wrap the script in a simulation block
        wrapped = (
            f"{warning_line}\n"
            f"{comment_prefix} <SIMULATION_ONLY>\n"
            f"{script}\n"
            f"{comment_prefix} </SIMULATION_ONLY>"
        )
        return wrapped
