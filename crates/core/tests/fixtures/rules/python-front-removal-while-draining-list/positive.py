def walk(root):
    queue = [root]
    while queue:
        node = queue.pop(0)
        yield node
        queue.extend(node.children)
