import java.io.*;
import java.util.Scanner;

public class Foo {
    void a() throws Exception {
        try (FileInputStream fis = new FileInputStream("x")) {
            fis.read();
        }
    }

    // In-memory and standard streams hold no descriptor to leak.
    String inMemory() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        InputStream in = new ByteArrayInputStream(new byte[0]);
        PrintStream printer = new PrintStream(new ByteArrayOutputStream());
        Scanner console = new Scanner(System.in);
        return out.toString();
    }

    // try/finally closes it on every path.
    void finallyClose() throws IOException {
        FileOutputStream output = new FileOutputStream("x");
        try {
            output.write(1);
        } finally {
            output.close();
        }
    }

    // The caller owns the returned stream.
    InputStream open(String path) throws IOException {
        InputStream in = new FileInputStream(path);
        return in;
    }
}
