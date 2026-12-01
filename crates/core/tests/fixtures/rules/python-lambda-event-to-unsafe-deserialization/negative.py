import json
from pickle import loads


def handle(event, context):
    json.loads(event["data"])
    return loads(b"fixed pickle", encoding=event["encoding"])
