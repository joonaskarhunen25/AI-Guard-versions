from ai_guard import GuardConfig, guarded_call, validate_input


def test_invalid_type_rejected():
    res = validate_input(None)
    assert not res.ok and res.reason == "invalid_type"


def test_empty_input_rejected():
    res = validate_input("   \n\t  ")
    assert not res.ok and res.reason == "empty_input"


def test_too_long_input_rejected():
    cfg = GuardConfig(max_chars=20)
    res = validate_input("x" * 21, cfg)
    assert not res.ok and res.reason == "too_long"


def test_secret_leak_blocked():
    res = validate_input("Here is a key: sk-1234567890abcdef")
    assert not res.ok and res.reason == "secret_detected"


def test_normal_call_succeeds():
    captured = {}

    def fake_llm(messages):
        captured["messages"] = messages
        return "  OK response  "

    res = guarded_call(fake_llm, "  Hi  ")
    assert res.ok and res.text == "OK response" and res.reason == "ok"
    assert captured["messages"][0]["role"] == "system"


def test_llm_exception_returns_safe_result():
    def broken_llm(_messages):
        raise RuntimeError("timeout")

    res = guarded_call(broken_llm, "Hi")
    assert not res.ok and res.text == "" and res.reason == "llm_error"


def test_output_secret_leak_blocked():
    def leaky_llm(_messages):
        return "Key: sk-abcdef1234567890"

    res = guarded_call(leaky_llm, "Give an example response")
    assert not res.ok and res.text == "" and res.reason == "output_secret_detected"


def test_output_too_long_blocked():
    cfg = GuardConfig(max_output_chars=10)

    def long_llm(_messages):
        return "x" * 11

    res = guarded_call(long_llm, "Hi", config=cfg)
    assert not res.ok and res.text == "" and res.reason == "output_too_long"


def test_pii_email_blocked_in_default_mode():
    res = validate_input("Contact me: test@example.com")
    assert not res.ok and res.reason == "pii_detected"


def test_pii_email_and_secret_redacted_in_redact_mode():
    cfg = GuardConfig(mode="redact")
    res = validate_input("Email test@example.com and key sk-1234567890abcdef", cfg)
    assert res.ok
    assert res.redacted
    assert res.reason == "redacted"
    assert "[REDACTED_EMAIL]" in res.text
    assert "[REDACTED_SECRET]" in res.text


def test_output_pii_blocked_in_default_mode():
    def leaky_llm(_messages):
        return "Call +358 40 123 4567"

    res = guarded_call(leaky_llm, "Give a phone number")
    assert not res.ok and res.reason == "output_pii_detected"


def test_output_redacted_in_redact_mode():
    cfg = GuardConfig(mode="redact")

    def leaky_llm(_messages):
        return "Response: test@example.com"

    res = guarded_call(leaky_llm, "Hi", config=cfg)
    assert res.ok
    assert res.redacted
    assert res.reason == "output_redacted"
    assert "[REDACTED_EMAIL]" in res.text


def test_output_secret_redacted_in_redact_mode():
    cfg = GuardConfig(mode="redact")

    def leaky_llm(_messages):
        return "Key: sk-abcdef1234567890"

    res = guarded_call(leaky_llm, "Give an example response", config=cfg)
    assert res.ok
    assert res.redacted
    assert res.reason == "output_redacted"
    assert "[REDACTED_SECRET]" in res.text


def test_input_redacted_preserved_when_output_clean():
    cfg = GuardConfig(mode="redact")

    def clean_llm(_messages):
        return "All good."

    res = guarded_call(clean_llm, "My email is test@example.com", config=cfg)
    assert res.ok
    assert res.redacted
    assert res.reason == "redacted"
    assert "[REDACTED_EMAIL]" not in res.text
    