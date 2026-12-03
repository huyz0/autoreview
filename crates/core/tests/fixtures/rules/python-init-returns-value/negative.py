def __init__():
    return "module function"


class Queue:
    def __init__(self, paused):
        def first():
            return "first"

        self.first = first
        if paused:
            return
        if first():
            return (None)
        return self.prepare()

    def prepare(self):
        return None
