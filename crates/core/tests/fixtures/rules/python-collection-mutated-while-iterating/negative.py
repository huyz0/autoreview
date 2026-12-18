def drop_expired(sessions, now):
    for key, session in list(sessions.items()):
        if session.expires < now:
            del sessions[key]


def drop_negative(values):
    for value in values[:]:
        if value < 0:
            values.remove(value)


def remove_first(values, target):
    for value in values:
        if value == target:
            values.remove(value)
            break


def bump(counts):
    for key in counts:
        counts[key] = counts[key] + 1


def move(source, target):
    for key in source:
        target.pop(key, None)
