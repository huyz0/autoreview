def __init__():
    yield "module function"


class Queue:
    def __init__(self):
        def pending():
            yield "first"

        self.pending = pending()
        self.iterator = lambda: (yield "also first")

    def batches(self):
        yield self.pending
