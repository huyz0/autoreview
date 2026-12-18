def resize(labels, size):
    map(lambda label: label.set_size(size), labels)
