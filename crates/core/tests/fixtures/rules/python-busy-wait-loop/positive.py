import threading

started = False


def test_worker(work):
    threading.Thread(target=work).start()
    while not started:
        pass  # wait for the thread
