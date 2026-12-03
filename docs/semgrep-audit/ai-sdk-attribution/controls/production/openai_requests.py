from openai import AsyncOpenAI as AsyncProvider
from openai import OpenAI as Provider

captured_client = Provider()


def sync_missing():
    client = Provider()
    return client.responses.create(model="gpt-4.1", input="Explain the invoice.")  # attribution-openai


async def async_missing():
    async_client = AsyncProvider()
    return await async_client.responses.create(model="gpt-4.1", input="Explain the invoice.")  # attribution-openai


def scoped_controls(subject_id):
    client = Provider()
    compatible_gateway = Provider(base_url="https://example.invalid/v1")
    client.responses.create(model="gpt-4.1", input="Explain the invoice.", safety_identifier="")  # attribution-openai
    client.responses.create(model="gpt-4.1", input="Explain the invoice.", safety_identifier=None)  # attribution-openai
    client.responses.create(model="gpt-4.1", input="Explain the invoice.", prompt_cache_key="invoice-v1")  # attribution-openai
    client.responses.create(model="gpt-4.1", input="Explain the invoice.", user="legacy-subject")  # attribution-openai
    client.responses.create(model="gpt-4.1", input="Explain the invoice.", safety_identifier=subject_id)
    client.responses.create(model="gpt-4.1", input="Explain the invoice.", safety_identifier="opaque_123")
    client.chat.completions.create(
        model="gpt-4.1",
        messages=[{"role": "user", "content": "Explain the invoice."}],
        max_completion_tokens=120,
    )
    compatible_gateway.responses.create(model="gpt-4.1", input="Internal gateway request.")


def uncertain_options(overrides, other_backend):
    client = Provider()
    client.responses.create(model="gpt-4.1", input="Explain the invoice.", **overrides)
    other_backend.responses.create(model="gpt-4.1", input="Private service request.")


def budget_detector_control():
    client = Provider()
    return client.chat.completions.create(  # baseline-openai-budget
        model="gpt-4.1",
        messages=[{"role": "user", "content": "Explain the invoice."}],
    )


def module_capture():
    return captured_client.responses.create(model="gpt-4.1", input="Module-captured client.")  # attribution-openai
