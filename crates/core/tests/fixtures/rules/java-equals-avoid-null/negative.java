public class Foo {
    void a(String x) {
        if ("hello".equals(x)) {
        }
    }
    boolean guarded(String header) {
        return header != null && header.equals("MaxAge");
    }
    boolean returnsEarly(String name) {
        if (name == null) {
            return false;
        }
        return name.equals("java.lang");
    }
    boolean helper(String name) {
        return StringUtilities.equals(name, "java.lang");
    }
}
