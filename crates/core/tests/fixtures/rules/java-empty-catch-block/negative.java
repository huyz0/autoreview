public class Sample {
    void run() {
        try {
            doThing();
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
    void explained() {
        try {
            doThing();
        } catch (Exception e) {
            // Best effort: the cache is rebuilt on the next start.
        }
    }
    void named() {
        try {
            doThing();
        } catch (Exception ignored) {
        }
    }
    void expectsFailure() {
        try {
            doThing();
            fail("expected IllegalStateException");
        } catch (IllegalStateException e) {
        }
    }
    void closeQuietly(java.io.Closeable out) {
        try {
            out.close();
        } catch (java.io.IOException e) {
        }
    }
    void doThing() {}
    void fail(String message) {}
}
