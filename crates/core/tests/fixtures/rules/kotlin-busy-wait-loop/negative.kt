class Worker {
    var ready = false

    fun await() {
        while (!ready) {
            Thread.sleep(10)
        }
        while (!ready) {
            Thread.onSpinWait()
        }
    }

    fun drain(queue: java.util.Queue<String>) {
        while (queue.poll() != null) {}
    }
}
