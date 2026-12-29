class Worker {
    boolean ready;

    void await() {
        while (!ready) {
            // wait for the other thread
        }
    }
}
