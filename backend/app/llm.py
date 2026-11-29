"""LLM provider abstraction: Anthropic API with configurable base URL and model."""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from typing import Callable, Type, TypeVar

from pydantic import BaseModel, ValidationError
from sqlalchemy.orm import Session

from app.config import get_settings


class LlmNotConfiguredError(Exception):
    pass


class LlmValidationError(Exception):
    """The LLM could not produce a schema-valid response within the attempts."""


class LlmProviderError(Exception):
    """The LLM provider rejected or failed the request (auth, billing, rate
    limit, model/endpoint problems, outage). Carries an actionable message."""


_PROVIDER_STATUS_HINTS = {
    401: (
        "The LLM API key was rejected (401). Check ABL_ANTHROPIC_API_KEY — "
        "if using OpenRouter, verify the key at openrouter.ai/keys."
    ),
    402: (
        "The LLM account has no credits (402 payment required). If using "
        "OpenRouter, add credits at openrouter.ai/settings/credits."
    ),
    403: "The LLM API key is not allowed to use this model (403).",
    404: (
        "The LLM endpoint or model was not found (404). Check "
        "ABL_ANTHROPIC_BASE_URL and ABL_LLM_MODEL."
    ),
    429: "The LLM provider rate-limited the request (429). Wait a moment and retry.",
}


def _provider_error_message(exc: Exception) -> str:
    status = getattr(exc, "status_code", None)
    detail = getattr(exc, "message", "") or str(exc)
    hint = _PROVIDER_STATUS_HINTS.get(status)
    if hint:
        return f"{hint} Provider detail: {detail[:300]}"
    return f"LLM provider error: {detail[:300]}"


@dataclass
class LlmResponse:
    text: str
    model: str
    input_tokens: int
    output_tokens: int


class LlmClient:
    def __init__(self, api_key: str, base_url: str, model: str):
        self.api_key = api_key
        self.base_url = base_url
        self.model = model
        self._client = None

    def _anthropic(self):
        if self._client is None:
            import anthropic

            kwargs = {"api_key": self.api_key}
            if self.base_url:
                kwargs["base_url"] = self.base_url
            self._client = anthropic.Anthropic(**kwargs)
        return self._client

    def complete(self, system: str, user: str, max_tokens: int = 4096) -> LlmResponse:
        import anthropic

        try:
            message = self._anthropic().messages.create(
                model=self.model,
                max_tokens=max_tokens,
                system=system,
                messages=[{"role": "user", "content": user}],
            )
        except anthropic.APIConnectionError as exc:
            raise LlmProviderError(
                "Could not reach the LLM provider. Check ABL_ANTHROPIC_BASE_URL "
                f"and network connectivity. Detail: {str(exc)[:300]}"
            ) from exc
        except anthropic.APIStatusError as exc:
            raise LlmProviderError(_provider_error_message(exc)) from exc
        text = "".join(
            block.text for block in message.content if getattr(block, "type", "") == "text"
        )
        return LlmResponse(
            text=text,
            model=message.model,
            input_tokens=message.usage.input_tokens,
            output_tokens=message.usage.output_tokens,
        )


def get_llm_client() -> LlmClient:
    settings = get_settings()
    if not settings.anthropic_api_key:
        raise LlmNotConfiguredError(
            "No LLM configured. Set ABL_ANTHROPIC_API_KEY (and optionally "
            "ABL_ANTHROPIC_BASE_URL / ABL_LLM_MODEL)."
        )
    return LlmClient(
        api_key=settings.anthropic_api_key,
        base_url=settings.anthropic_base_url,
        model=settings.llm_model,
    )


T = TypeVar("T", bound=BaseModel)


def parse_json_block(text: str) -> dict:
    """Accepts raw JSON or a fenced ```json block."""
    stripped = text.strip()
    fenced = re.search(r"```(?:json)?\s*(\{.*\})\s*```", stripped, re.S)
    candidate = fenced.group(1) if fenced else stripped
    parsed = json.loads(candidate)
    if not isinstance(parsed, dict):
        raise ValueError("Response is not a JSON object")
    return parsed


def _log_call(
    db: Session,
    tenant_id: str,
    stage: str,
    prompt_version: str,
    response: LlmResponse,
    duration_ms: int,
    outcome: str,
) -> None:
    from app.models import LlmCallLog

    db.add(
        LlmCallLog(
            tenant_id=tenant_id,
            stage=stage,
            prompt_version=prompt_version,
            model=response.model,
            input_tokens=response.input_tokens,
            output_tokens=response.output_tokens,
            duration_ms=duration_ms,
            validation_outcome=outcome,
        )
    )


def complete_validated(
    db: Session,
    client: LlmClient,
    system: str,
    user: str,
    model_cls: Type[T],
    *,
    tenant_id: str,
    stage: str,
    prompt_version: str,
    max_attempts: int = 3,
    extra_check: Callable[[T], None] | None = None,
) -> T:
    """Calls the LLM and validates the JSON response against a Pydantic schema.

    Invalid responses are fed back to the model for retry. All attempts are
    logged to LlmCallLog with metadata only.
    """
    last_error = ""
    for attempt in range(1, max_attempts + 1):
        prompt = user
        if attempt > 1:
            prompt += (
                f"\n\nYour previous response was invalid: {last_error}\n"
                "Return corrected JSON only."
            )
        start = time.perf_counter()
        response = client.complete(system, prompt)
        duration_ms = int((time.perf_counter() - start) * 1000)

        try:
            parsed = parse_json_block(response.text)
            result = model_cls.model_validate(parsed)
            if extra_check is not None:
                extra_check(result)
            _log_call(db, tenant_id, stage, prompt_version, response, duration_ms, "valid")
            return result
        except (ValueError, ValidationError, json.JSONDecodeError) as exc:
            last_error = str(exc)[:500]
            _log_call(
                db, tenant_id, stage, prompt_version,
                response, duration_ms, f"invalid_attempt_{attempt}",
            )

    raise LlmValidationError(
        f"{stage} failed after {max_attempts} attempts: {last_error}"
    )
