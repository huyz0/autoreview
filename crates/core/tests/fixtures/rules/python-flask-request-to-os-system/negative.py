from flask import request
from os import system


def fixed():
    request.args.get("name")
    return system("fixed_command")


def local(system):
    return system(request.args.get("name"))
