from flask import request as incoming
from yaml import unsafe_load as decode


def parse():
    return decode(stream=incoming.data)
