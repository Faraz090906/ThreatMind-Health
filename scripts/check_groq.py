"""Diagnose Groq access using synthetic prompts and environment credentials."""
import os

from groq import Groq


def main() -> int:
    key = os.environ.get("GROQ_API_KEY", "")
    if not key:
        print("GROQ_API_KEY missing.")
        return 2
    client = Groq(api_key=key, timeout=30, max_retries=0)
    try:
        models = client.models.list()
        ids = [m.id for m in models.data]
        print("Available models:", ", ".join(ids))
        for model in dict.fromkeys([os.getenv("GROQ_MODEL", "openai/gpt-oss-120b"),
                                     "openai/gpt-oss-20b"]):
            try:
                result = client.chat.completions.create(
                    model=model, messages=[{"role": "user", "content": 'Return JSON {"ok": true}.'}],
                    response_format={"type": "json_object"}, max_tokens=256, temperature=0.15)
                print(model, "JSON completion:", bool(result.choices[0].message.content))
            except Exception as exc:
                print(model, type(exc).__name__, str(exc).replace(key, "[redacted]")[:400])
        return 0
    except Exception as exc:
        print(type(exc).__name__, str(exc).replace(key, "[redacted]")[:400])
        return 1
    finally:
        client.close()


if __name__ == "__main__":
    raise SystemExit(main())
