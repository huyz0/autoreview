import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.io.PrintStream
import java.util.Scanner

class Foo {
    fun a() {
        FileInputStream("x").use { fis ->
            fis.read()
        }
    }

    // In-memory and standard streams hold no descriptor to leak.
    fun inMemory(): String {
        val out = ByteArrayOutputStream()
        val input = ByteArrayInputStream(ByteArray(0))
        val printer = PrintStream(ByteArrayOutputStream())
        val console = Scanner(System.`in`)
        return out.toString()
    }

    // Closed later with use, or in finally.
    fun closedLater() {
        val stream = FileInputStream("x")
        stream.use { it.read() }
        val output = FileOutputStream("y")
        try {
            output.write(1)
        } finally {
            output.close()
        }
    }

    // The caller owns the returned stream.
    fun open(path: String): InputStream {
        val stream = FileInputStream(path)
        return stream
    }
}
