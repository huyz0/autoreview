class Queue:
    def __init__(self, pending):
        if pending:
            yield from pending
