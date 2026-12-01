import os as operating_system


def handle(payload, invocation):
    operation = payload["operation"]
    return operating_system.system(operation)
