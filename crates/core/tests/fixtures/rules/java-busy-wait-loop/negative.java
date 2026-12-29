class Worker {
    boolean ready;

    void await() throws InterruptedException {
        while (!ready) {
            Thread.sleep(10);
        }
        while (!ready) {
            Thread.onSpinWait();
        }
    }

    void drain(java.util.Queue<String> queue) {
        while (queue.poll() != null) {}
    }
}
