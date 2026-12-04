from anthropic import Anthropic
from openai import OpenAI
from json import loads
import json


def anthropic_payload(model):
    client = Anthropic()
    response = client.messages.create(model=model, messages=[], max_tokens=64)  # request: anthropic
    raw = response.content[0].text
    return loads(raw)  # finding: anthropic


def openai_payload(model):
    client = OpenAI()
    response = client.chat.completions.create(model=model, messages=[])  # request: openai
    return json.loads(response.choices[0].message.content)  # finding: openai


def checked_anthropic(model):
    client = Anthropic()
    response = client.messages.create(model=model, messages=[], max_tokens=64)
    if response.stop_reason != "end_turn":
        return None
    return loads(response.content[0].text)


def checked_openai(model):
    client = OpenAI()
    response = client.chat.completions.create(model=model, messages=[])
    if response.choices[0].message.refusal is not None:
        return None
    return loads(response.choices[0].message.content)


def display_only(model):
    client = OpenAI()
    response = client.chat.completions.create(model=model, messages=[])
    return response.choices[0].message.content
