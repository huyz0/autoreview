from collections import deque


def walk(root):
    queue = deque([root])
    while queue:
        node = queue.popleft()
        yield node
        queue.extend(node.children)


def parse(words):
    options = []
    while words:
        options.append(words.pop(0))
    return options
