fun run() {
    try {
        doThing()
    } catch (e: Exception) {
        println(e)
    }
}
fun doThing() {}

fun explained() {
    try {
        doThing()
    } catch (e: Exception) {
        // Best effort: the cache is rebuilt on the next start.
    }
}

fun named() {
    try {
        doThing()
    } catch (ignored: Exception) {
    }
}

fun expectsFailure() {
    try {
        doThing()
        fail("expected IllegalStateException")
    } catch (e: IllegalStateException) {
    }
}

fun closeQuietly(out: java.io.Closeable) {
    try {
        out.close()
    } catch (e: java.io.IOException) {
    }
}
