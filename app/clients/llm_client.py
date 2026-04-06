"""
LLMClient — provider-agnostic LLM wrapper with Jinja2 prompt rendering and JSON retry.

Supported providers
-------------------
  groq       — Groq API  (OpenAI-compatible, free tier available)
  anthropic  — Anthropic Messages API
  openai     — OpenAI Chat Completions API

Configuration (config.yaml)
---------------------------
  llm:
    provider: groq                     # groq | anthropic | openai
    model: llama-3.3-70b-versatile
    max_tokens: 4096
    temperature: 0.2

Environment variables
---------------------
  Provider         Env var
  --------         -------
  groq             LLama-Free   (or GROQ_API_KEY as fallback)
  anthropic        ANTHROPIC_API_KEY
  openai           OPENAI_API_KEY

Usage
-----
    client = LLMClient.from_config(cfg, prompts_dir=Path("app/prompts"))
    result = client.call("step02_technical_summary", context_vars, response_schema)
"""

from __future__ import annotations

import json
import logging
import os
import re
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, TemplateNotFound

logger = logging.getLogger(__name__)

_MAX_RETRIES = 3
_SYSTEM_TEMPLATE = "_system_context.jinja2"

# ---------------------------------------------------------------------------
# Provider API key resolution
# ---------------------------------------------------------------------------

_API_KEY_ENV: dict[str, list[str]] = {
    "groq":      ["LLama-Free", "GROQ_API_KEY"],
    "anthropic": ["ANTHROPIC_API_KEY"],
    "openai":    ["OPENAI_API_KEY"],
}


def _resolve_api_key(provider: str, explicit_key: str | None = None) -> str:
    if explicit_key:
        return explicit_key
    for env_var in _API_KEY_ENV.get(provider, []):
        value = os.environ.get(env_var, "")
        if value:
            return value
    return ""


# ---------------------------------------------------------------------------
# Provider backends  (thin wrappers around each SDK)
# ---------------------------------------------------------------------------

class _GroqBackend:
    def __init__(self, api_key: str, model: str, max_tokens: int, temperature: float) -> None:
        try:
            from groq import Groq
        except ImportError as exc:
            raise LLMError(
                "groq package not installed. Run: pip install groq"
            ) from exc
        self._client = Groq(api_key=api_key)
        self.model = model
        self.max_tokens = max_tokens
        self.temperature = temperature

    def send(self, system_prompt: str, messages: list[dict]) -> str:
        all_messages = [{"role": "system", "content": system_prompt}] + messages
        try:
            resp = self._client.chat.completions.create(
                model=self.model,
                messages=all_messages,
                max_tokens=self.max_tokens,
                temperature=self.temperature,
            )
        except Exception as exc:
            raise LLMError(f"Groq API error: {exc}") from exc
        return resp.choices[0].message.content or ""


class _AnthropicBackend:
    def __init__(self, api_key: str, model: str, max_tokens: int, temperature: float) -> None:
        try:
            import anthropic
        except ImportError as exc:
            raise LLMError(
                "anthropic package not installed. Run: pip install anthropic"
            ) from exc
        self._client = anthropic.Anthropic(api_key=api_key)
        self._anthropic = anthropic
        self.model = model
        self.max_tokens = max_tokens
        self.temperature = temperature

    def send(self, system_prompt: str, messages: list[dict]) -> str:
        try:
            resp = self._client.messages.create(
                model=self.model,
                max_tokens=self.max_tokens,
                temperature=self.temperature,
                system=system_prompt,
                messages=messages,
            )
        except Exception as exc:
            raise LLMError(f"Anthropic API error: {exc}") from exc
        return resp.content[0].text if resp.content else ""


class _OpenAIBackend:
    def __init__(self, api_key: str, model: str, max_tokens: int, temperature: float, base_url: str | None = None) -> None:
        try:
            import openai
        except ImportError as exc:
            raise LLMError(
                "openai package not installed. Run: pip install openai"
            ) from exc
        kwargs: dict[str, Any] = {"api_key": api_key}
        if base_url:
            kwargs["base_url"] = base_url
        self._client = openai.OpenAI(**kwargs)
        self.model = model
        self.max_tokens = max_tokens
        self.temperature = temperature

    def send(self, system_prompt: str, messages: list[dict]) -> str:
        all_messages = [{"role": "system", "content": system_prompt}] + messages
        try:
            resp = self._client.chat.completions.create(
                model=self.model,
                messages=all_messages,
                max_tokens=self.max_tokens,
                temperature=self.temperature,
            )
        except Exception as exc:
            raise LLMError(f"OpenAI API error: {exc}") from exc
        return resp.choices[0].message.content or ""


# ---------------------------------------------------------------------------
# Public LLMClient
# ---------------------------------------------------------------------------

class LLMClient:
    """
    Provider-agnostic LLM client.

    Instantiate via the factory:
        client = LLMClient.from_config(cfg, prompts_dir)

    Or directly:
        client = LLMClient(provider="groq", model="llama-3.3-70b-versatile",
                           api_key="...", prompts_dir=Path("app/prompts"))
    """

    def __init__(
        self,
        provider: str,
        model: str,
        prompts_dir: Path,
        api_key: str | None = None,
        max_tokens: int = 4096,
        temperature: float = 0.2,
        openai_base_url: str | None = None,
    ) -> None:
        self.provider = provider.lower()
        self.model = model
        self.max_tokens = max_tokens
        self.temperature = temperature

        resolved_key = _resolve_api_key(self.provider, api_key)
        if not resolved_key:
            logger.warning(
                "No API key found for provider '%s'. "
                "Set the appropriate env var (%s).",
                self.provider,
                " or ".join(_API_KEY_ENV.get(self.provider, ["<unknown>"])),
            )

        self._backend = self._build_backend(resolved_key, openai_base_url)
        self._jinja = Environment(
            loader=FileSystemLoader(str(prompts_dir)),
            autoescape=False,
            trim_blocks=True,
            lstrip_blocks=True,
        )
        logger.debug(
            "LLMClient initialised (provider=%s, model=%s, prompts=%s)",
            self.provider, model, prompts_dir,
        )

    # ------------------------------------------------------------------
    # Factory
    # ------------------------------------------------------------------

    @classmethod
    def from_config(cls, cfg: dict[str, Any], prompts_dir: Path) -> "LLMClient":
        """
        Build an LLMClient from the ``llm:`` section of config.yaml.

        cfg should be the *full* config dict (not just the llm sub-dict).
        """
        llm_cfg = cfg.get("llm", {})
        return cls(
            provider=llm_cfg.get("provider", "groq"),
            model=llm_cfg.get("model", "llama-3.3-70b-versatile"),
            prompts_dir=prompts_dir,
            max_tokens=llm_cfg.get("max_tokens", 4096),
            temperature=llm_cfg.get("temperature", 0.2),
            openai_base_url=llm_cfg.get("openai_base_url"),
        )

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def call(
        self,
        template_name: str,
        context_vars: dict[str, Any],
        response_schema: dict[str, Any],
    ) -> dict[str, Any]:
        """
        Render the prompt for *template_name*, send to the model, and return
        a parsed JSON dict.

        Retries up to _MAX_RETRIES times on JSON parse failure, sending the
        error back as a correction message each time.
        """
        system_prompt = self._render_system(context_vars)
        user_prompt = self._render_user(template_name, context_vars, response_schema)

        messages: list[dict[str, str]] = [{"role": "user", "content": user_prompt}]

        for attempt in range(1, _MAX_RETRIES + 1):
            logger.debug(
                "LLM call attempt %d/%d (provider=%s, template=%s)",
                attempt, _MAX_RETRIES, self.provider, template_name,
            )

            raw_text = self._backend.send(system_prompt, messages)
            logger.debug("Raw LLM response (%.200s…)", raw_text)

            parsed, error = self._parse_json(raw_text)
            if parsed is not None:
                return parsed

            logger.warning(
                "JSON parse failed on attempt %d for %s: %s", attempt, template_name, error
            )
            if attempt < _MAX_RETRIES:
                messages.append({"role": "assistant", "content": raw_text})
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            f"Your previous response could not be parsed as JSON: {error}\n"
                            "Please respond with ONLY a valid JSON object matching the schema. "
                            "No markdown, no explanation — just the raw JSON object."
                        ),
                    }
                )

        raise LLMError(
            f"Failed to get valid JSON from LLM after {_MAX_RETRIES} attempts "
            f"(provider={self.provider}, template={template_name})"
        )

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _build_backend(self, api_key: str, openai_base_url: str | None):
        if self.provider == "groq":
            return _GroqBackend(api_key, self.model, self.max_tokens, self.temperature)
        if self.provider == "anthropic":
            return _AnthropicBackend(api_key, self.model, self.max_tokens, self.temperature)
        if self.provider == "openai":
            return _OpenAIBackend(api_key, self.model, self.max_tokens, self.temperature, openai_base_url)
        raise LLMError(
            f"Unknown provider '{self.provider}'. "
            "Valid values: groq, anthropic, openai"
        )

    def _render_system(self, context_vars: dict[str, Any]) -> str:
        try:
            tmpl = self._jinja.get_template(_SYSTEM_TEMPLATE)
            return tmpl.render(**context_vars)
        except TemplateNotFound:
            return "You are an expert Splunk security content engineer."

    def _render_user(
        self,
        template_name: str,
        context_vars: dict[str, Any],
        response_schema: dict[str, Any],
    ) -> str:
        filename = f"{template_name}.jinja2"
        try:
            tmpl = self._jinja.get_template(filename)
        except TemplateNotFound as exc:
            raise LLMError(f"Prompt template not found: {filename}") from exc

        rendered = tmpl.render(**context_vars)
        schema_str = json.dumps(response_schema, indent=2)
        return (
            f"{rendered}\n\n"
            f"Respond with ONLY a valid JSON object matching this schema:\n"
            f"```json\n{schema_str}\n```"
        )

    @staticmethod
    def _parse_json(text: str) -> tuple[dict[str, Any] | None, str]:
        """Extract and parse a JSON object from *text*. Returns (dict, "") or (None, error)."""
        cleaned = text.strip()
        # Strip markdown code fences
        match = re.search(r"```(?:json)?\s*([\s\S]+?)```", cleaned)
        if match:
            cleaned = match.group(1).strip()
        # Grab the first JSON object even if there's surrounding text
        obj_match = re.search(r"\{[\s\S]*\}", cleaned)
        if obj_match:
            cleaned = obj_match.group(0)
        try:
            parsed = json.loads(cleaned)
            if isinstance(parsed, dict):
                return parsed, ""
            return None, f"Expected a JSON object, got {type(parsed).__name__}"
        except json.JSONDecodeError as exc:
            return None, str(exc)


class LLMError(RuntimeError):
    """Raised when the LLM client cannot complete a request."""
