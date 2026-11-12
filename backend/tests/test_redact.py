from tests.test_ingest import make_document  # noqa: F401

from app.redact import REDACTED, redact


def test_bearer_token_redacted():
    text, changed = redact(
        "Replayed Authorization: Bearer AbCdEfGh1234567890AbCdEf in the request"
    )
    assert changed
    assert "AbCdEfGh1234567890" not in text
    assert REDACTED in text


def test_key_value_assignment_redacted():
    text, changed = redact("The config exposes api_key = 'hZk9Xw2QpLm4nR8vT3yB6cD1'")
    assert changed
    assert "hZk9Xw2QpLm4nR8vT3yB6cD1" not in text
    assert "api_key = " in text  # label kept, value gone
    assert REDACTED in text


def test_password_assignment_redacted():
    text, changed = redact("Password: Sup3rS3cretPass")
    assert changed
    assert "Sup3rS3cretPass" not in text


def test_provider_style_key_redacted():
    text, changed = redact("Found sk-ant-api03-example-key-material-in-config")
    assert changed
    assert "sk-ant-api03" not in text


def test_jwt_redacted():
    token = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c"
    )
    text, changed = redact(f"Session token captured: {token}")
    assert changed
    assert "eyJhbGci" not in text


def test_aws_access_key_redacted():
    text, changed = redact("Hardcoded AWS key AKIAIOSFODNN7EXAMPLE in terraform")
    assert changed
    assert "AKIAIOSFODNN7EXAMPLE" not in text


def test_connection_string_redacted():
    text, changed = redact(
        "Config shows postgres://admin:P4ssw0rd123@db.internal:5432/prod"
    )
    assert changed
    assert "P4ssw0rd123" not in text
    assert "postgres://" in text  # scheme kept


def test_long_hex_blob_redacted():
    text, changed = redact("Session id 4f3a2b1c8d9e0f1a2b3c4d5e6f708192a3b4c5d")
    assert changed
    assert "4f3a2b1c8d9e0f1a" not in text


def test_base64_blob_redacted():
    text, changed = redact("Response body: SGVsbG8gd29ybGQgdGhpcyBpcyBhIHNlY3JldCBibG9i")
    assert changed
    assert "SGVsbG8gd29ybGQ" not in text


def test_clean_evidence_untouched():
    original = (
        "The order_id parameter returns database rows when a UNION SELECT "
        "payload is appended; CVSS vector AV:N/AC:L/PR:N/UI:N. Confirmed on "
        "page 4 of the report against the staging checkout form."
    )
    text, changed = redact(original)
    assert text == original
    assert changed is False


def test_empty_evidence():
    assert redact("") == ("", False)


def test_redaction_applied_at_extraction(session, make_document):  # noqa: F811
    from tests.test_extract import FakeLlm, valid_batch

    def batch_with_secret():
        import json

        payload = json.loads(valid_batch([3]))
        payload["findings"][0]["evidence"] = (
            "Captured Authorization: Bearer AbCdEfGh1234567890AbCdEf "
            "and api_key: 9f8e7d6c5b4a32109f8e7d6c5b4a3210 in the response."
        )
        return json.dumps(payload)

    import samples_generator as sg
    from app.extract import run_extraction
    from app.ingest import ingest_document

    doc = make_document("report.pdf")
    ingest_document(session, doc, sg.build_pdf())

    created = run_extraction(session, doc, client=FakeLlm([batch_with_secret()]))
    assert created[0].evidence_redacted is True
    assert "AbCdEfGh" not in created[0].evidence
    assert "[REDACTED]" in created[0].evidence
