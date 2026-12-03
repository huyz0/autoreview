def handle(payload, invocation):
    return eval("name", payload)


def unrelated(payload, invocation):
    return eval(payload["expression"])
