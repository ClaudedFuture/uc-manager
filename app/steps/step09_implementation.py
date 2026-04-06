"""
Step 09 – Implementation (SPL Patching with Backup and Version Bump)
=====================================================================
Applies the approved suggestions from Step 07 (cross-referenced with the
live-test results from Step 08) to the on-disk SPL and settings.json.

Workflow
--------
1. Load the current SPL raw text and settings from ``ctx``.
2. Filter suggestions to those that:
   a. Have a non-empty ``proposed_spl_snippet``.
   b. Passed live testing in Step 08 (status == "pass"), or are marked
      ``approved`` on the suggestion itself (for non-SPL changes).
3. For each approved SPL patch:
   - Replace the targeted segment in the original SPL with the snippet.
   - Multiple patches are applied in *descending* segment-index order so
     that earlier indices are not shifted by later replacements.
4. Write a timestamped backup of the original SPL file.
5. Overwrite the SPL file with the patched version.
6. Bump the patch version field in settings.json  (1.2.3 → 1.2.4).
7. Return a detailed change manifest.
"""

from __future__ import annotations

import json
import logging
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.steps.base_step import BaseStep
from app.models.uc_context import UCContext
from app.parser.spl_parser import SPLParser

logger = logging.getLogger(__name__)


class Step09Implementation(BaseStep):
    """Patch SPL + settings in-place with backup and version bump."""

    STEP_NUMBER = 9
    STEP_NAME = "implementation"

    def run(self, ctx: UCContext) -> dict[str, Any]:
        """
        Apply approved SPL patches, write backup, bump version.

        Returns
        -------
        dict with keys:
            patches_applied    – int
            backup_path        – str | None
            new_spl            – str
            old_version        – str
            new_version        – str
            change_manifest    – list[dict]
            skipped_count      – int
        """
        logger.info("[Step 09] Starting implementation for %s", ctx.use_case_id)

        # ----------------------------------------------------------------
        # 1. Gather suggestions and live-test results
        # ----------------------------------------------------------------
        step07_output: dict[str, Any] = self.get_prior_output(7) or {}
        step08_output: dict[str, Any] = self.get_prior_output(8) or {}

        suggestions: list[dict] = step07_output.get("suggestions", [])
        test_results: list[dict] = step08_output.get("test_results", [])

        # Build a quick lookup: suggestion_id → test status
        test_status_by_id: dict[str, str] = {
            tr["suggestion_id"]: tr["status"]
            for tr in test_results
            if "suggestion_id" in tr
        }

        # ----------------------------------------------------------------
        # 2. Determine which suggestions to apply
        # ----------------------------------------------------------------
        spl_patches: list[dict] = []
        non_spl_approved: list[dict] = []
        skipped: list[dict] = []

        for sug in suggestions:
            sug_id = sug.get("id", "")
            snippet = sug.get("proposed_spl_snippet", "").strip()
            seg_idx = sug.get("affected_segment_index", -1)

            if snippet and seg_idx >= 0:
                # SPL patch – only apply if live-test passed
                test_st = test_status_by_id.get(sug_id, "not_tested")
                if test_st == "pass":
                    spl_patches.append(sug)
                else:
                    skipped.append({**sug, "skip_reason": f"live_test_status={test_st}"})
            elif sug.get("approved", False):
                # Non-SPL suggestion (threshold, schedule, etc.) that was
                # explicitly approved upstream
                non_spl_approved.append(sug)
            else:
                skipped.append({**sug, "skip_reason": "no_snippet_and_not_approved"})

        logger.info(
            "[Step 09] %d SPL patches, %d non-SPL approved, %d skipped",
            len(spl_patches),
            len(non_spl_approved),
            len(skipped),
        )

        # ----------------------------------------------------------------
        # 3. Parse original SPL into segments
        # ----------------------------------------------------------------
        parser = SPLParser()
        raw_segments: list[tuple[int, str, str, str]] = parser.split_into_segments(ctx.spl_raw)

        # ----------------------------------------------------------------
        # 4. Build patched SPL (apply in descending segment-index order)
        # ----------------------------------------------------------------
        # Work on a mutable list of raw_text values
        seg_texts: list[str] = list(raw_segments)

        # Sort patches descending so index-based replacements don't shift
        spl_patches_sorted = sorted(
            spl_patches, key=lambda s: s.get("affected_segment_index", 0), reverse=True
        )

        change_manifest: list[dict] = []

        for patch in spl_patches_sorted:
            idx = patch["affected_segment_index"]
            if idx >= len(seg_texts):
                logger.warning(
                    "[Step 09] Patch %s targets segment %d which is out of range (%d segments)",
                    patch.get("id"),
                    idx,
                    len(seg_texts),
                )
                skipped.append({**patch, "skip_reason": "segment_index_out_of_range"})
                continue

            old_text = seg_texts[idx]
            new_text = patch["proposed_spl_snippet"].strip()
            seg_texts[idx] = new_text

            change_manifest.append({
                "suggestion_id": patch.get("id", ""),
                "title": patch.get("title", ""),
                "segment_index": idx,
                "old_text": old_text,
                "new_text": new_text,
                "category": patch.get("category", ""),
                "priority": patch.get("priority", ""),
            })

        new_spl: str = " | ".join(seg_texts)

        # ----------------------------------------------------------------
        # 5. Write backup of original SPL file
        # ----------------------------------------------------------------
        backup_path: str | None = None
        spl_file: Path | None = getattr(ctx, "spl_path", None)

        if spl_file and Path(spl_file).exists() and change_manifest:
            spl_file = Path(spl_file)
            ts = datetime.now(tz=timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            backup = spl_file.with_suffix(f".{ts}.bak.spl")
            shutil.copy2(spl_file, backup)
            backup_path = str(backup)
            logger.info("[Step 09] Backup written to %s", backup_path)

            # Overwrite the live SPL file
            spl_file.write_text(new_spl, encoding="utf-8")
            logger.info("[Step 09] Patched SPL written to %s", spl_file)

        # ----------------------------------------------------------------
        # 6. Bump the patch version in settings.json
        # ----------------------------------------------------------------
        old_version: str = ctx.settings.get("version", "1.0.0")
        new_version: str = old_version

        if change_manifest:
            new_version = self._bump_patch_version(old_version)
            settings_path: Path | None = getattr(ctx, "settings_path", None)
            if settings_path and Path(settings_path).exists():
                settings_copy = dict(ctx.settings)
                settings_copy["version"] = new_version
                settings_copy["last_modified"] = datetime.now(tz=timezone.utc).isoformat()
                Path(settings_path).write_text(
                    json.dumps(settings_copy, indent=2), encoding="utf-8"
                )
                logger.info(
                    "[Step 09] Version bumped %s → %s in %s",
                    old_version,
                    new_version,
                    settings_path,
                )

        # ----------------------------------------------------------------
        # 7. Record non-SPL change intentions in manifest
        # ----------------------------------------------------------------
        for sug in non_spl_approved:
            change_manifest.append({
                "suggestion_id": sug.get("id", ""),
                "title": sug.get("title", ""),
                "segment_index": -1,
                "old_text": "",
                "new_text": "",
                "category": sug.get("category", ""),
                "priority": sug.get("priority", ""),
                "note": "Non-SPL change – requires manual implementation",
            })

        logger.info(
            "[Step 09] Done – %d patches applied, version %s → %s",
            len(change_manifest),
            old_version,
            new_version,
        )

        return {
            "patches_applied": len([c for c in change_manifest if c.get("segment_index", -1) >= 0]),
            "backup_path": backup_path,
            "new_spl": new_spl,
            "old_version": old_version,
            "new_version": new_version,
            "change_manifest": change_manifest,
            "skipped_count": len(skipped),
        }

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _bump_patch_version(version: str) -> str:
        """Increment the patch (third) component of a semver string."""
        parts = version.split(".")
        if len(parts) == 3:
            try:
                parts[2] = str(int(parts[2]) + 1)
                return ".".join(parts)
            except ValueError:
                pass
        # Fallback: append -patched
        return f"{version}-patched"
