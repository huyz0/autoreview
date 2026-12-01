import builtins as python
from flask import request as current_request


def evaluate():
    value = current_request.args.get("operation")
    expression = f"({value})"
    return python.eval(expression)
