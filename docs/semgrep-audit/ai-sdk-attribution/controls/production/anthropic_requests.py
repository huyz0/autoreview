from anthropic import Anthropic as Provider
from anthropic import AsyncAnthropic as AsyncProvider

captured_client = Provider()


def sync_missing():
    client = Provider()
    return client.messages.create(  # attribution-anthropic
        model="claude-sonnet-4-5-20250929", max_tokens=160,
        messages=[{"role": "user", "content": "Explain the invoice."}],
    )


async def async_missing():
    async_client = AsyncProvider()
    return await async_client.messages.create(  # attribution-anthropic
        model="claude-sonnet-4-5-20250929", max_tokens=160,
        messages=[{"role": "user", "content": "Explain the invoice."}],
    )


def explicit_controls(subject_id, metadata, overrides):
    client = Provider()
    gateway = Provider(base_url="https://example.invalid")
    model = "claude-sonnet-4-5-20250929"
    messages = [{"role": "user", "content": "Explain the invoice."}]
    client.messages.create(model=model, max_tokens=160, messages=messages, metadata={})  # attribution-anthropic
    client.messages.create(model=model, max_tokens=160, messages=messages, metadata={"user_id": None})  # attribution-anthropic
    client.messages.create(model=model, max_tokens=160, messages=messages, metadata={"user_id": ""})  # attribution-anthropic
    client.messages.create(model=model, max_tokens=160, messages=messages, metadata={"user_id": subject_id})
    client.messages.create(model=model, max_tokens=160, messages=messages, metadata={"user_id": "opaque_123"})
    client.messages.create(model=model, max_tokens=160, messages=messages, metadata=metadata)
    client.messages.create(model=model, max_tokens=160, messages=messages, metadata={**metadata})
    client.messages.create(model=model, max_tokens=160, messages=messages, **overrides)
    gateway.messages.create(model=model, max_tokens=160, messages=messages)


def required_budget_control():
    client = Provider()
    return client.messages.create(  # baseline-anthropic-budget
        model="claude-sonnet-4-5-20250929",
        messages=[{"role": "user", "content": "Explain the invoice."}],
        metadata={"user_id": "opaque_123"},
    )


def module_capture():
    return captured_client.messages.create(  # attribution-anthropic
        model="claude-sonnet-4-5-20250929", max_tokens=160,
        messages=[{"role": "user", "content": "Module-captured client."}],
    )
