from pickle import loads as decode


def handle(event, context):
    return decode(event["data"])
