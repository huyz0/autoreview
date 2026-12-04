"""Source fixtures for merged Servlet security-constraint method coverage."""

WEB_XML = "src/main/webapp/WEB-INF/web.xml"
NAMESPACE = "https://jakarta.ee/xml/ns/jakartaee"
RESOURCE = "/reports/export"
FRAGMENT_NAME = "reportMethods"


def constraint(methods=(), *, omissions=(), resource=RESOURCE, authorization="reporter",
               confidential=False):
    lines = ["  <security-constraint>", "    <web-resource-collection>",
             "      <web-resource-name>Report exports</web-resource-name>",
             f"      <url-pattern>{resource}</url-pattern>"]
    lines.extend(f"      <http-method>{method}</http-method>" for method in methods)
    lines.extend(f"      <http-method-omission>{method}</http-method-omission>" for method in omissions)
    lines.append("    </web-resource-collection>")
    if authorization == "":
        lines.append("    <auth-constraint/>")
    elif authorization is not None:
        lines.append(f"    <auth-constraint><role-name>{authorization}</role-name></auth-constraint>")
    if confidential:
        lines.append("    <user-data-constraint><transport-guarantee>CONFIDENTIAL</transport-guarantee>"
                     "</user-data-constraint>")
    return "\n".join(lines + ["  </security-constraint>", ""])


def project(name, *, war=True, fragment=None):
    dependencies = [
        "    <dependency><groupId>jakarta.servlet</groupId><artifactId>jakarta.servlet-api</artifactId>"
        "<version>6.0.0</version><scope>provided</scope></dependency>"
    ] if war else []
    if fragment:
        dependencies.append(f"    <dependency><groupId>audit.fixtures</groupId><artifactId>{fragment}</artifactId>"
                            "<version>1</version></dependency>")
    deps = ["  <dependencies>", *dependencies, "  </dependencies>"] if dependencies else []
    return "\n".join([
        '<project xmlns="http://maven.apache.org/POM/4.0.0">',
        "  <modelVersion>4.0.0</modelVersion>",
        "  <groupId>audit.fixtures</groupId>",
        f"  <artifactId>{name}</artifactId>",
        "  <version>1</version>",
        f"  <packaging>{'war' if war else 'jar'}</packaging>",
        *deps, "</project>", "",
    ])


def servlet(*, annotation=None):
    imports = {
        None: "",
        "all": "import jakarta.servlet.annotation.HttpConstraint;\n"
               "import jakarta.servlet.annotation.ServletSecurity;\n",
        "listed": "import jakarta.servlet.annotation.HttpMethodConstraint;\n"
                  "import jakarta.servlet.annotation.ServletSecurity;\n",
    }
    annotation_source = {
        None: "",
        "all": '@ServletSecurity(@HttpConstraint(rolesAllowed = "reporter"))\n',
        "listed": '@ServletSecurity(httpMethodConstraints = '
                  '@HttpMethodConstraint(value = "GET", rolesAllowed = "reporter"))\n',
    }
    return ("package audit.reports;\n\n"
            + imports[annotation]
            + "import jakarta.servlet.http.HttpServlet;\n\n"
            + annotation_source[annotation]
            + "public final class ReportServlet extends HttpServlet {\n"
              "    @Override\n"
              "    protected void doGet(jakarta.servlet.http.HttpServletRequest request,\n"
              "                         jakarta.servlet.http.HttpServletResponse response)"
              " throws java.io.IOException {\n"
              '        response.setContentType("text/plain");\n'
              '        response.getWriter().println("Report summary");\n'
              "    }\n"
              "}\n")


def web_xml(constraints, *, deny=False, closed=True, exclude_fragments=True, namespace=NAMESPACE):
    complete = "true" if closed else "false"
    return (f'<web-app xmlns="{namespace}" version="6.0" metadata-complete="{complete}">\n'
            + ("  <absolute-ordering/>\n" if exclude_fragments else
               f"  <absolute-ordering><name>{FRAGMENT_NAME}</name></absolute-ordering>\n")
            + "  <servlet><servlet-name>reports</servlet-name>"
              "<servlet-class>audit.reports.ReportServlet</servlet-class></servlet>\n"
            + f"  <servlet-mapping><servlet-name>reports</servlet-name>"
              f"<url-pattern>{RESOURCE}</url-pattern></servlet-mapping>\n"
            + "".join(constraints)
            + "  <login-config><auth-method>BASIC</auth-method></login-config>\n"
            + "  <security-role><role-name>reporter</role-name></security-role>\n"
            + ("  <deny-uncovered-http-methods/>\n" if deny else "")
            + "</web-app>\n")


def fixture_sources():
    base, head = {}, {}
    listed = constraint(("GET", "POST"))

    def add(case, *constraints, deny=False, annotation=None, fragment=False,
            include_fragment=False, closed=True, path=WEB_XML, namespace=NAMESPACE):
        module = f"modules/{case}"
        artifact = f"{case}-methods" if fragment else None
        if path == WEB_XML and namespace == NAMESPACE:
            base[f"{module}/pom.xml"] = project(case, fragment=artifact)
            base[f"{module}/src/main/java/audit/reports/ReportServlet.java"] = servlet(annotation=annotation)
        head[f"{module}/{path}"] = web_xml(
            constraints, deny=deny, closed=closed,
            exclude_fragments=not include_fragment, namespace=namespace,
        )
        if fragment:
            base[f"libraries/{artifact}/pom.xml"] = project(artifact, war=False)
            head[f"libraries/{artifact}/src/main/resources/META-INF/web-fragment.xml"] = (
                f'<web-fragment xmlns="{NAMESPACE}" version="6.0">\n'
                f"  <name>{FRAGMENT_NAME}</name>\n"
                + constraint(omissions=("GET", "POST"), authorization="")
                + "</web-fragment>\n"
            )

    add("listed-role", listed)
    add("omitted-method", constraint(omissions=("OPTIONS",), authorization=""))
    add("deny-uncovered", listed, deny=True)
    add("complete-listed-and-omitted", listed, constraint(omissions=("GET", "POST"), authorization=""))
    add("all-methods", constraint())
    add("documentary", listed, path="docs/examples/WEB-INF/web.xml")
    add("foreign-namespace", listed, namespace="urn:example:application")
    add("no-protection", constraint(("GET",), authorization=None))
    add("transport-only", constraint(("GET",), authorization=None, confidential=True))
    add("broader-pattern", listed, constraint(resource="/*"))
    add("intentional-public-method", constraint(omissions=("OPTIONS",)),
        constraint(("OPTIONS",), authorization=None))
    add("annotation-shadowed", listed, annotation="all", closed=False)
    add("annotation-only", annotation="listed", closed=False)
    add("included-fragment", listed, fragment=True, include_fragment=True, closed=False)
    add("excluded-fragment", listed, fragment=True, closed=False)
    add("metadata-complete", listed, fragment=True, include_fragment=True)
    add("mixed-invalid", constraint(("GET",), omissions=("OPTIONS",)))
    modules = sorted(path.removesuffix("/pom.xml") for path in base if path.endswith("/pom.xml"))
    reactor = project("servlet-method-controls").replace("<packaging>war</packaging>", "<packaging>pom</packaging>")
    reactor = reactor.replace("</project>", "  <modules>\n"
                              + "".join(f"    <module>{path}</module>\n" for path in modules)
                              + "  </modules>\n</project>")
    base["pom.xml"] = reactor

    return base, head
