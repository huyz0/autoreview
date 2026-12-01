import os


def handle(payload, invocation):
    return os.system("fixed_command")


def ordinary(payload, invocation):
    return os.system(payload["operation"])
