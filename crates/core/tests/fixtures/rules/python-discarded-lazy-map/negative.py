def resize(labels, size):
    for label in labels:
        label.set_size(size)
    sizes = list(map(lambda label: label.get_size(), labels))
    return sizes, map(str, labels)
