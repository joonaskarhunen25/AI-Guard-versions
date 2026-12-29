# AI-Guard    [Suomeksi (README.fi.md)](README.fi.md)

AI-Guard is a small experimental Python tool that checks user text before an LLM call and the model's response after the call. The goal is to block or redact some common secret and personal data leaks, such as keys starting with `sk-`, email addresses, and phone numbers.

> **Important:** This is a prototype, not a security guarantee. Do not rely on it to protect real secrets or sensitive data.

## What the tool does

- Checks that the user text is not empty and is within the allowed length.
- Tries to `block` or `redact` common secrets and basic personal data (email, phone number) from the user text before calling the model.
- Always returns the result as a `GuardResult` object: `ok`, `text`, `reason`, and `redacted`.
- Checks the model's response for type, length, known secrets, and basic personal data.
- Returns an error safely if `call_fn` raises an exception.

## Main limitations

- Secrets and personal data are detected using simple regex rules only. Many common keys, names, or specially formatted phone numbers will be missed, and some regular numbers might trigger a false match.
- The `system_prompt` text is not checked at all.
- The tool cannot see chat history, tool outputs, logs, or streaming responses.
- It does not replace proper security design or real data protection tools.

## Files

- `ai_guard.py` – checks, redaction, and the `guarded_call` function
- `test_guard.py` – unit tests
- `example_api.py` – a small FastAPI demo. The demo does not call a real AI; it simply echoes the user's text back.

## Running tests

```powershell
py -m pytest -v
```

If `pytest` is missing:

```powershell
py -m pip install pytest
```

## Usage

```python
from ai_guard import GuardConfig, guarded_call


def my_llm(messages):
    # Replace this with a real function that calls your chosen language model.
    return "This is an example response."


config = GuardConfig(max_chars=2000, max_output_chars=4000, mode="redact")
result = guarded_call(my_llm, "Hi! My email is test@example.com", config=config)

if result.ok:
    print(result.text)
    if result.redacted:
        print(f"Note: part of the text was redacted ({result.reason})")
else:
    print(f"Blocked: {result.reason}")
```

## Settings

- `max_chars` – maximum length of user text, defaults to 4000 characters
- `max_output_chars` – maximum length of model response, defaults to 8000 characters
- `mode` – handling mode: `"block"` (blocks the match, default) or `"redact"` (masks the match)
- `default_system_prompt` – default instruction for the model if no custom prompt is given
- `secret_patterns` – regex rules used to detect secrets
- `pii_patterns` – `(regex, replacement_text)` pairs used to detect and redact personal data

## Response `reason` values

| Value | Meaning |
| :--- | :--- |
| `ok` | Check passed without issues |
| `invalid_type` | User text is not a string |
| `empty_input` | User text is empty |
| `too_long` | User text is too long |
| `secret_detected` | Possible secret in user text (`block` mode) |
| `pii_detected` | Possible personal data in user text (`block` mode) |
| `redacted` | Secret or personal data was masked from user text (`redact` mode) |
| `llm_error` | `call_fn` raised an exception/error |
| `invalid_output_type` | Model response is not a string |
| `empty_output` | Model response is empty |
| `output_too_long` | Model response is too long |
| `output_secret_detected` | Possible secret in model response (`block` mode) |
| `output_pii_detected` | Possible personal data in model response (`block` mode) |
| `output_redacted` | Secret or personal data was masked from model response (`redact` mode) |
| `invalid_mode` | `GuardConfig.mode` is not `"block"` or `"redact"` |

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).
