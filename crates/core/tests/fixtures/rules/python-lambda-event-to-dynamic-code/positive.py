from builtins import eval as evaluate


def handle(payload, invocation):
    return evaluate(payload["expression"])
