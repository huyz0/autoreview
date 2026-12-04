def load():
    try:
        return read()
    finally:
        return fallback()
