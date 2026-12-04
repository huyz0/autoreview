def load():
    try:
        return read()
    finally:
        def nested():
            return fallback()
        cleanup()
