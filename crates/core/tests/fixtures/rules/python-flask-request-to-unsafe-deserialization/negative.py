from flask import request
from yaml import safe_load, unsafe_load


def parse():
    safe_load(request.data)
    return unsafe_load(stream="known_value: true")
