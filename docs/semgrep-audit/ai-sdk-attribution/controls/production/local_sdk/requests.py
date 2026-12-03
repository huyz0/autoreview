from openai import OpenAI


def local_request():
    client = OpenAI()
    return client.responses.create(input="Local renderer input")
