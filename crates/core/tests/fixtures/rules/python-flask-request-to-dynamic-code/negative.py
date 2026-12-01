from flask import request


def decode():
    return request.get_json()


def evaluate_constant():
    variables = request.get_json()
    return eval("count", variables)


def custom_parser(eval):
    return eval(request.args.get("name"))
