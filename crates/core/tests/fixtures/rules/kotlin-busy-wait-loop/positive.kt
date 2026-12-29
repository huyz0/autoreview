class Worker {
    var ready = false

    fun await() {
        while (!ready) {
            // wait for the other thread
        }
    }
}
