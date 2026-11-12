"""LLM provider abstraction: Anthropic API with configurable base URL and model."""
from __future__ import annotations

from dataclasses import dataclass

from app.config import get_settings


class LlmNotConfiguredError(Exception):
    pass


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
        message = self._anthropic().messages.create(
            model=self.model,
            max_tokens=max_tokens,
            system=system,
            messages=[{"role": "user", "content": user}],
        )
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
