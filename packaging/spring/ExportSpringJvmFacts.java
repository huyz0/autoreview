import com.sun.source.tree.ClassTree;
import com.sun.source.tree.CompilationUnitTree;
import com.sun.source.tree.IdentifierTree;
import com.sun.source.tree.MemberSelectTree;
import com.sun.source.tree.MethodInvocationTree;
import com.sun.source.tree.MethodTree;
import com.sun.source.tree.Tree;
import com.sun.source.util.JavacTask;
import com.sun.source.util.TreePath;
import com.sun.source.util.TreePathScanner;
import com.sun.source.util.Trees;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.lang.model.element.AnnotationMirror;
import javax.lang.model.element.AnnotationValue;
import javax.lang.model.element.Element;
import javax.lang.model.element.ExecutableElement;
import javax.lang.model.element.Modifier;
import javax.lang.model.element.TypeElement;
import javax.lang.model.util.Types;
import javax.lang.model.util.Elements;
import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaFileObject;
import javax.tools.ToolProvider;

/** Exports Java facts without running annotation processors or loading application classes. */
public final class ExportSpringJvmFacts {
    private ExportSpringJvmFacts() {}

    private static final Set<String> COMPONENTS = Set.of(
        "org.springframework.stereotype.Component",
        "org.springframework.stereotype.Service",
        "org.springframework.stereotype.Repository",
        "org.springframework.stereotype.Controller",
        "org.springframework.web.bind.annotation.RestController",
        "org.springframework.context.annotation.Configuration"
    );
    private static final Set<String> TRANSACTIONS = Set.of(
        "org.springframework.transaction.annotation.Transactional",
        "jakarta.transaction.Transactional",
        "javax.transaction.Transactional"
    );
    private static final Set<String> SECURITY = Set.of(
        "org.springframework.security.access.prepost.PreAuthorize",
        "org.springframework.security.access.prepost.PostAuthorize",
        "org.springframework.security.access.prepost.PreFilter",
        "org.springframework.security.access.prepost.PostFilter"
    );
    private static final String WEB = "org.springframework.web.bind.annotation.";
    private static final Set<String> CONTROLLERS = Set.of("org.springframework.stereotype.Controller");
    private static final Map<String, String> MAPPINGS = Map.of(
        WEB + "GetMapping", "GET", WEB + "PostMapping", "POST", WEB + "PutMapping", "PUT",
        WEB + "PatchMapping", "PATCH", WEB + "DeleteMapping", "DELETE", WEB + "RequestMapping", "ANY"
    );

    public static void main(String[] args) throws Exception {
        if (args.length < 6) {
            throw new IllegalArgumentException(
                "Expected: <repository> <module> <profile> <classpath> <proxy-advice> <source-list>"
                    + " [--parameter-names] [--controller-annotation=qualified.Name]"
            );
        }
        Path root = Path.of(args[0]).toRealPath();
        String module = args[1];
        Path moduleRoot = root.resolve(module).toRealPath();
        if (!moduleRoot.startsWith(root)) {
            throw new IllegalArgumentException("Module must be inside the repository");
        }
        Set<String> enabled = args[4].equals("none") ? Set.of() : new HashSet<>(List.of(args[4].split(",")));
        if (!Set.of("transaction", "method-security").containsAll(enabled)) {
            throw new IllegalArgumentException("Expected none, transaction, and/or method-security as proxy advice");
        }
        Set<String> controllers = new HashSet<>(CONTROLLERS);
        boolean parameterNames = false;
        for (int index = 6; index < args.length; index++) {
            String option = args[index];
            if ("--parameter-names".equals(option)) {
                parameterNames = true;
            } else if (option.startsWith("--controller-annotation=")) {
                String name = option.substring("--controller-annotation=".length());
                if (!name.matches("(?:[\\w$]+\\.)+[\\w$]+")) {
                    throw new IllegalArgumentException("Expected a fully qualified controller annotation");
                }
                controllers.add(name);
            } else {
                throw new IllegalArgumentException("Unknown exporter option: " + option);
            }
        }
        List<Path> sources = new ArrayList<>();
        for (String path : Files.readAllLines(Path.of(args[5]), StandardCharsets.UTF_8)) {
            if (!path.isBlank()) {
                Path source = root.resolve(path).toRealPath();
                if (!source.startsWith(moduleRoot) || !source.toString().endsWith(".java")) {
                    throw new IllegalArgumentException("Every source must be a Java file inside the module");
                }
                sources.add(source);
            }
        }
        if (sources.isEmpty()) {
            throw new IllegalArgumentException("The source list is empty");
        }
        var compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) {
            throw new IllegalStateException("A JDK is required");
        }
        var diagnostics = new DiagnosticCollector<JavaFileObject>();
        try (var manager = compiler.getStandardFileManager(diagnostics, null, StandardCharsets.UTF_8)) {
            var task = (JavacTask) compiler.getTask(null, manager, diagnostics,
                List.of("-proc:none", "-classpath", args[3]), null, manager.getJavaFileObjectsFromPaths(sources));
            List<CompilationUnitTree> units = new ArrayList<>();
            task.parse().forEach(units::add);
            task.analyze();
            if (diagnostics.getDiagnostics().stream().anyMatch(item -> item.getKind() == Diagnostic.Kind.ERROR)) {
                diagnostics.getDiagnostics().forEach(System.err::println);
                throw new IllegalStateException("Java type attribution failed. Check the classpath and source list.");
            }
            var exporter = new Exporter(root, Trees.instance(task), task.getTypes(), task.getElements(),
                enabled, controllers, parameterNames);
            units.forEach(unit -> exporter.scan(unit, null));
            var routes = Map.of("routes", exporter.routes, "chains", List.of(), "chainsComplete", false);
            var jvm = Map.of("methods", exporter.methods.values(), "invocations", exporter.calls, "routes", routes);
            System.out.println(json(Map.of("module", module, "profile", args[2], "jvm", jvm)));
        }
    }

    private static final class Exporter extends TreePathScanner<Void, Void> {
        private final Path root;
        private final Trees trees;
        private final Types types;
        private final Elements elements;
        private final Set<String> enabled;
        private final Set<String> controllers;
        private final boolean parameterNames;
        private final Map<String, Map<String, Object>> methods = new LinkedHashMap<>();
        private final Map<String, Integer> occurrences = new HashMap<>();
        private final List<Map<String, Object>> calls = new ArrayList<>();
        private final List<Map<String, Object>> routes = new ArrayList<>();

        Exporter(Path root, Trees trees, Types types, Elements elements, Set<String> enabled,
            Set<String> controllers, boolean parameterNames) {
            this.root = root;
            this.trees = trees;
            this.types = types;
            this.elements = elements;
            this.enabled = enabled;
            this.controllers = controllers;
            this.parameterNames = parameterNames;
        }

        @Override
        public Void visitMethod(MethodTree node, Void unused) {
            if (trees.getElement(getCurrentPath()) instanceof ExecutableElement method
                && method.getEnclosingElement() instanceof TypeElement owner
                && annotated(owner, controllers, new HashSet<>())) {
                recordRoutes(method, owner);
            }
            return super.visitMethod(node, unused);
        }

        private void recordRoutes(ExecutableElement method, TypeElement owner) {
            List<? extends AnnotationMirror> mappings = method.getAnnotationMirrors().stream()
                .filter(item -> MAPPINGS.containsKey(item.getAnnotationType().toString())).toList();
            if (mappings.size() != 1) {
                return;
            }
            var mapping = mappings.get(0);
            var parent = owner.getAnnotationMirrors().stream()
                .filter(item -> item.getAnnotationType().toString().equals(WEB + "RequestMapping")).findFirst();
            List<String> parents = parent.map(this::paths).orElseGet(() -> List.of(""));
            List<String> required = new ArrayList<>();
            for (var parameter : method.getParameters()) {
                for (var annotation : parameter.getAnnotationMirrors()) {
                    if (annotation.getAnnotationType().toString().equals(WEB + "PathVariable")
                        && annotationValue(annotation, "required") instanceof Boolean needed && needed
                        && !types.erasure(parameter.asType()).toString().equals("java.util.Optional")) {
                        String name = (String) annotationValue(annotation, "name");
                        if (name.isEmpty()) {
                            name = (String) annotationValue(annotation, "value");
                        }
                        if (name.isEmpty() && parameterNames
                            && !types.isAssignable(types.erasure(parameter.asType()),
                                types.erasure(elements.getTypeElement("java.util.Map").asType()))) {
                            name = parameter.getSimpleName().toString();
                        }
                        if (!name.isEmpty()) {
                            required.add(name);
                        }
                    }
                }
            }
            if (required.isEmpty()) {
                return;
            }
            List<Map<String, Object>> related = new ArrayList<>();
            addAnnotationSpan(related, method, mapping);
            parent.ifPresent(annotation -> addAnnotationSpan(related, owner, annotation));
            int index = 0;
            for (String prefix : parents) {
                for (String local : paths(mapping)) {
                    String joined = joinPath(prefix, local);
                    var site = Map.of("id", signature(method) + ":route:" + ++index,
                        "at", span(getCurrentPath().getCompilationUnit(), getCurrentPath().getLeaf()),
                        "related", related);
                    routes.add(Map.of("site", site, "path", joined, "requiredVariables", required,
                        "method", MAPPINGS.get(mapping.getAnnotationType().toString())));
                }
            }
        }

        private void addAnnotationSpan(List<Map<String, Object>> spans, Element owner, AnnotationMirror annotation) {
            TreePath path = trees.getPath(owner, annotation);
            if (path != null) {
                spans.add(span(path.getCompilationUnit(), path.getLeaf()));
            }
        }

        private List<String> paths(AnnotationMirror mirror) {
            List<String> result = stringArray(annotationValue(mirror, "path"));
            if (result.isEmpty()) {
                result = stringArray(annotationValue(mirror, "value"));
            }
            return result.isEmpty() ? List.of("") : result;
        }

        private Object annotationValue(AnnotationMirror mirror, String name) {
            for (var entry : elements.getElementValuesWithDefaults(mirror).entrySet()) {
                if (entry.getKey().getSimpleName().contentEquals(name)) {
                    return entry.getValue().getValue();
                }
            }
            return null;
        }

        private static List<String> stringArray(Object value) {
            List<String> values = new ArrayList<>();
            if (value instanceof List<?> items) {
                for (Object item : items) {
                    if (item instanceof AnnotationValue annotation && annotation.getValue() instanceof String string) {
                        values.add(string);
                    }
                }
            }
            return values;
        }

        private static String joinPath(String prefix, String local) {
            String combined = (prefix.startsWith("/") || prefix.isEmpty() ? prefix : "/" + prefix).replaceFirst("/$", "");
            return combined + (local.startsWith("/") ? local : "/" + local);
        }

        @Override
        public Void visitMethodInvocation(MethodInvocationTree node, Void unused) {
            if (isSelfCall(node.getMethodSelect())
                && trees.getElement(getCurrentPath()) instanceof ExecutableElement target
                && enclosingMethod(getCurrentPath().getParentPath()) instanceof ExecutableElement caller
                && caller.getEnclosingElement().equals(target.getEnclosingElement())
                && caller.getEnclosingElement() instanceof TypeElement owner
                && annotated(owner, COMPONENTS, new HashSet<>())) {
                record(node, caller, target, owner);
            }
            return super.visitMethodInvocation(node, unused);
        }

        private void record(MethodInvocationTree node, ExecutableElement caller, ExecutableElement target, TypeElement owner) {
            // Restrict the compiler adapter to public, overridable methods on known component types.
            Set<Modifier> modifiers = target.getModifiers();
            if (trees.getPath(target) == null || !modifiers.contains(Modifier.PUBLIC)
                || modifiers.contains(Modifier.STATIC) || modifiers.contains(Modifier.FINAL)
                || owner.getModifiers().contains(Modifier.FINAL)) {
                return;
            }
            List<String> advice = new ArrayList<>();
            if (enabled.contains("transaction") && annotated(target, TRANSACTIONS, new HashSet<>())) {
                advice.add("transaction");
            }
            if (enabled.contains("method-security") && annotated(target, SECURITY, new HashSet<>())) {
                advice.add("method-security");
            }
            if (advice.isEmpty()) {
                return;
            }
            String ownerName = owner.getQualifiedName().toString();
            String from = signature(caller);
            String to = signature(target);
            methods.putIfAbsent(from, method(caller, ownerName, List.of()));
            methods.put(to, method(target, ownerName, advice));
            String call = from + " -> " + to;
            int occurrence = occurrences.merge(call, 1, Integer::sum);
            var site = Map.of("id", call + ":" + occurrence, "at", span(getCurrentPath().getCompilationUnit(), node));
            calls.add(Map.of("site", site, "caller", from, "callee", to, "dispatch", "self-call"));
        }

        private Map<String, Object> method(ExecutableElement method, String owner, List<String> advice) {
            TreePath path = trees.getPath(method);
            return Map.of("id", signature(method), "bean", owner, "at", span(path.getCompilationUnit(), path.getLeaf()),
                "advice", advice, "interception", "proxy");
        }

        private String signature(ExecutableElement method) {
            var parameters = method.getParameters().stream().map(item -> types.erasure(item.asType()).toString()).toList();
            return method.getEnclosingElement() + "#" + method.getSimpleName() + "(" + String.join(",", parameters) + ")";
        }

        private Map<String, Object> span(CompilationUnitTree unit, Tree tree) {
            Path source = root.relativize(Path.of(unit.getSourceFile().toUri()));
            long offset = trees.getSourcePositions().getStartPosition(unit, tree);
            long line = unit.getLineMap().getLineNumber(offset);
            return Map.of("path", source.toString().replace('\\', '/'), "line", line);
        }

        private Element enclosingMethod(TreePath path) {
            for (; path != null; path = path.getParentPath()) {
                if (path.getLeaf() instanceof MethodTree) {
                    return trees.getElement(path);
                }
                if (path.getLeaf() instanceof ClassTree) {
                    return null;
                }
            }
            return null;
        }
    }

    private static boolean isSelfCall(Tree select) {
        return select instanceof IdentifierTree
            || (select instanceof MemberSelectTree member && member.getExpression() instanceof IdentifierTree receiver
                && receiver.getName().contentEquals("this"));
    }

    private static boolean annotated(Element element, Set<String> names, Set<String> visited) {
        for (var annotation : element.getAnnotationMirrors()) {
            Element type = annotation.getAnnotationType().asElement();
            if (!(type instanceof TypeElement named)) {
                continue;
            }
            String name = named.getQualifiedName().toString();
            if (names.contains(name)
                || (!name.startsWith("java.lang.annotation.") && visited.add(name) && annotated(named, names, visited))) {
                return true;
            }
        }
        return false;
    }

    private static String json(Object node) {
        if (node instanceof Map<?, ?> object) {
            var pairs = new ArrayList<String>();
            object.forEach((key, value) -> pairs.add(json(key) + ":" + json(value)));
            return "{" + String.join(",", pairs) + "}";
        }
        if (node instanceof Iterable<?> array) {
            var values = new ArrayList<String>();
            array.forEach(value -> values.add(json(value)));
            return "[" + String.join(",", values) + "]";
        }
        if (node instanceof Number number) {
            return number.toString();
        }
        if (node instanceof Boolean bool) {
            return bool.toString();
        }
        String value = (String) node;
        var quoted = new StringBuilder("\"");
        for (char character : value.toCharArray()) {
            if (character == '"' || character == '\\') {
                quoted.append('\\').append(character);
            } else if (character < 32) {
                quoted.append(String.format("\\u%04x", (int) character));
            } else {
                quoted.append(character);
            }
        }
        return quoted.append('"').toString();
    }
}
