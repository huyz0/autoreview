from anthropic import Anthropic
from openai import OpenAI

def probe():
    OpenAI().responses.create(model="gpt-4.1", input="Reply alive.")
    Anthropic().messages.create(
        model="claude-sonnet-4-5-20250929",
        max_tokens=12,
        messages=[{"role": "user", "content": "Reply alive."}],
    )
