import threading
import time

started = threading.Event()


def test_worker(work, job, queue):
    threading.Thread(target=work).start()
    assert started.wait(timeout=5)
    while not job.done:
        time.sleep(0.01)
    while queue.pop_next():
        pass
