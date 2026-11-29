import httpx
import pytest
import anthropic as anthropic_sdk
from fastapi import status

from app.llm import LlmClient, LlmProviderError
from app.models import Project
from tests.conftest import auth_header
from tests.test_translate import make_finding


def _status_error(status_code: int, message: str) -> anthropic_sdk.APIStatusError:
    request = httpx.Request("POST", "https://openrouter.ai/api/v1/messages")
    response = httpx.Response(
        status_code, request=request, json={"error": {"message": message}}
    )
    return anthropic_sdk.APIStatusError(
        message, response=response, body={"error": {"message": message}}
    )


class BrokenMessages:
    def __init__(self, exc):
        self._exc = exc

    def create(self, **kwargs):
        raise self._exc


class BrokenAnthropic:
    def __init__(self, exc):
        self.messages = BrokenMessages(exc)


def client_raising(exc) -> LlmClient:
    client = LlmClient(api_key="k", base_url="", model="m")
    client._anthropic = lambda: BrokenAnthropic(exc)  # type: ignore[method-assign]
    return client


def test_billing_error_maps_to_credits_hint():
    client = client_raising(_status_error(402, "billing_error: account has no credits"))
    with pytest.raises(LlmProviderError) as exc:
        client.complete("system", "user")
    assert "credits" in str(exc.value)
    assert "openrouter.ai/settings/credits" in str(exc.value)


def test_auth_error_maps_to_key_hint():
    client = client_raising(_status_error(401, "invalid api key"))
    with pytest.raises(LlmProviderError) as exc:
        client.complete("system", "user")
    assert "API key" in str(exc.value)


def test_not_found_error_maps_to_endpoint_hint():
    client = client_raising(_status_error(404, "not found"))
    with pytest.raises(LlmProviderError) as exc:
        client.complete("system", "user")
    assert "ABL_ANTHROPIC_BASE_URL" in str(exc.value)


def test_rate_limit_maps_to_retry_hint():
    client = client_raising(_status_error(429, "rate limited"))
    with pytest.raises(LlmProviderError) as exc:
        client.complete("system", "user")
    assert "rate-limited" in str(exc.value)


def test_unknown_status_includes_provider_detail():
    client = client_raising(_status_error(503, "upstream unavailable"))
    with pytest.raises(LlmProviderError) as exc:
        client.complete("system", "user")
    assert "upstream unavailable" in str(exc.value)


def test_connection_error_maps_to_reachability_hint():
    request = httpx.Request("POST", "https://openrouter.ai/api/v1/messages")
    conn_error = anthropic_sdk.APIConnectionError(request=request)
    client = client_raising(conn_error)
    with pytest.raises(LlmProviderError) as exc:
        client.complete("system", "user")
    assert "Could not reach" in str(exc.value)


class ExplodingLlm:
    def complete(self, system: str, user: str, max_tokens: int = 4096):
        raise LlmProviderError(
            "The LLM account has no credits (402 payment required). If using "
            "OpenRouter, add credits at openrouter.ai/settings/credits. "
            "Provider detail: billing_error"
        )


def test_translate_endpoint_returns_502_with_actionable_message(
    client, tokens, session, tenant_a, monkeypatch
):
    project = Project(tenant_id=tenant_a.id, name="LLM error demo")
    session.add(project)
    session.commit()
    make_finding(session, project, "SQL Injection", "mail.example.com")

    monkeypatch.setattr("app.translate.get_llm_client", lambda: ExplodingLlm())

    response = client.post(
        f"/api/projects/{project.id}/translate",
        headers=auth_header(tokens["analyst"]),
    )
    assert response.status_code == status.HTTP_502_BAD_GATEWAY
    assert "credits" in response.json()["detail"]
