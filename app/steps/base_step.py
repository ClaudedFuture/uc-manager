"""
Base class for all verification pipeline steps.

Every step receives a UCContext (the shared state for one use-case run) and
produces a plain dict that gets stored back onto that context so later steps
can retrieve it via get_prior_output().
"""

from __future__ import annotations

import abc
import logging
from typing import Any

logger = logging.getLogger(__name__)


class BaseStep(abc.ABC):
    """
    Abstract base for a single pipeline step.

    Subclasses must implement run() and may optionally override name.

    Attributes
    ----------
    context : UCContext
        The shared use-case context for the current pipeline run.
    llm : LLMClient
        The language model client, taken from context.llm.
    step_number : int
        The 1-based index of this step (used when storing / retrieving output).
    """

    #: Override in subclasses to provide a human-readable label.
    name: str = "BaseStep"

    def __init__(self, context: Any) -> None:  # noqa: ANN401
        from app.models.uc_context import UCContext  # local import to avoid circular deps

        if not isinstance(context, UCContext):
            raise TypeError(f"Expected UCContext, got {type(context).__name__}")

        self.context = context
        self.llm = context.llm
        self.splunk = context.splunk
        logger.debug("Initialised step %s for use-case %s", self.name, context.use_case_id)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    @abc.abstractmethod
    def run(self) -> dict[str, Any]:
        """
        Execute the step and return a results dict.

        The returned dict is automatically persisted on the context under
        the key matching this step's step_number so that later steps can
        call self.get_prior_output(n).

        Raises
        ------
        StepError
            If the step cannot complete due to missing inputs or an LLM
            failure that cannot be recovered from.
        """

    # ------------------------------------------------------------------
    # Helpers available to all subclasses
    # ------------------------------------------------------------------

    def get_prior_output(self, step_num: int) -> dict[str, Any]:
        """
        Return the output dict produced by an earlier step.

        Parameters
        ----------
        step_num:
            The 1-based step number whose output is needed.

        Returns
        -------
        dict
            The results dict stored by that step, or an empty dict if the
            step has not yet run (which is a programming error and will
            also emit a warning).
        """
        result = self.context.step_outputs.get(step_num, {})
        if not result:
            logger.warning(
                "Step %s requested output from step %d but none was found",
                self.name,
                step_num,
            )
        return result

    def _store_output(self, output: dict[str, Any]) -> None:
        """Persist *output* onto the context under this step's number."""
        self.context.step_outputs[self.step_number] = output

    # ------------------------------------------------------------------
    # Dunder helpers
    # ------------------------------------------------------------------

    def __repr__(self) -> str:  # pragma: no cover
        return f"<{self.__class__.__name__} step={self.step_number} uc={self.context.use_case_id}>"


class StepError(RuntimeError):
    """Raised when a step encounters an unrecoverable error."""
