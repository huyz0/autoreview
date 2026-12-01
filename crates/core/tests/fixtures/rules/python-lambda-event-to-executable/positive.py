from asyncio import create_subprocess_exec


def handle(event, context):
    return create_subprocess_exec(program=event["program"])
