from asyncio import create_subprocess_exec
from os import spawnv


def handle(event, context):
    create_subprocess_exec("fixed", event["argument"])
    create_subprocess_exec(["fixed", event["argument"]])
    spawnv(0, "/usr/bin/fixed", [event["argument"]])
