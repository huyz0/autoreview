"""Source-only JSP/JSPX scripting and authoring policy probes."""

from textwrap import dedent


def source(text):
    return dedent(text).strip() + "\n"


VIEWS = "app/src/main/webapp/WEB-INF/views"
DESCRIPTOR = "app/src/main/webapp/WEB-INF/web.xml"
ADJACENT = VIEWS + "/narrow/adjacent.jsp"

CLASSIC = source(r'''
    <%@ page contentType="text/html; charset=UTF-8" %> <!-- control: classic-page-directive -->
    <%@ taglib prefix="c" uri="jakarta.tags.core" %> <!-- control: classic-tag-library-directive -->
    <% %> <!-- control: classic-empty-scriptlet -->
    <%! private static final String TITLE = "Catalog"; %> <!-- control: classic-declaration -->
    <% String heading = TITLE; %> <!-- control: classic-statement-scriptlet -->
    <h1><%= heading %></h1> <!-- control: classic-script-expression -->
    <%-- <% String example = "Only a JSP comment"; %> --%> <!-- control: jsp-comment-suppresses-delimiters -->
    <!-- <% String note = "Ordinary HTML comment text"; %> --> <!-- control: html-comment-does-not-disable-jsp-scripting -->
    <pre>&lt;% String example = "HTML entity text"; %&gt;</pre> <!-- control: escaped-entity-render-text -->
    <pre><\% String example = "JSP-quoted opener"; %></pre> <!-- control: jsp-escaped-opening-delimiter -->
    <% String closing = "%\>"; %> <!-- control: escaped-closing-delimiter-inside-scriptlet -->
    <c:out value="${pageScope.catalogTitle}" /> <!-- control: jstl-action-is-not-scriptlet -->
    <p>${pageScope.catalogSize}</p> <!-- control: ordinary-el-is-not-scriptlet -->
''')

XML = source(r'''
    <?xml version="1.0" encoding="UTF-8"?>
    <pages:root xmlns:pages="http://java.sun.com/JSP/Page" xmlns:sample="urn:fixture:sample" version="3.1">
      <pages:directive.page contentType="text/html" /> <!-- control: jspx-directive -->
      <pages:declaration>private static final String TITLE = "Catalog";</pages:declaration> <!-- control: jspx-declaration-bound-uri -->
      <pages:scriptlet>String title = TITLE;</pages:scriptlet> <!-- control: jspx-scriptlet-bound-uri -->
      <h1><pages:expression>title</pages:expression></h1> <!-- control: jspx-expression-bound-uri -->
      <!-- <pages:scriptlet>String ignored = "example";</pages:scriptlet> --> <!-- control: jspx-xml-comment-is-inert -->
      <pages:text><![CDATA[<pages:scriptlet>String example = "CDATA";</pages:scriptlet>]]></pages:text> <!-- control: jspx-cdata-scriptlet-text -->
      <sample:scriptlet>Ordinary namespaced element</sample:scriptlet> <!-- control: jspx-non-jsp-namespace-homonym -->
      <pages:text>&lt;% percent-delimited tutorial text %&gt;</pages:text> <!-- control: jspx-escaped-legacy-delimiters -->
      <p>${pageScope.catalogSize}</p> <!-- control: jspx-ordinary-el -->
    </pages:root>
''')

PLAIN = source('''
    <%@ page contentType="text/plain" isELIgnored="true" %> <!-- control: classic-response-and-el-directive -->
    <% int itemCount = 2; %> <!-- control: authoring-ban-independent-of-response-type -->
    Catalog count is ${ignoredAsPlainTemplateText} <!-- control: el-disabled-plain-text -->
''')

LEGACY = source('''
    <%@ page contentType="text/html" %>
    <% String status = "Available"; %> <!-- control: legacy-explicitly-allows-scripting -->
    <p><%= status %></p> <!-- control: legacy-expression-explicitly-allowed -->
''')

DEFAULT = source('''
    <%@ page contentType="text/html" %>
    <% String status = "Available"; %> <!-- control: no-matching-jsp-authoring-policy -->
''')

INCLUDE = source('''
    <%@ include file="snippet.jspf" %> <!-- control: include-directive-inherits-translation-unit-policy -->
    <p>Catalog overview</p>
''')

SNIPPET = source('''
    <% int summaryItems = 2; %> <!-- control: static-fragment-outside-direct-file-policy-model -->
''')

INVALID_CLASSIC = source('''
    <%@ page contentType="text/html" %>
    <% String caption = "Unclosed example"; <!-- control: unresolved-classic-scripting-boundary -->
''')

INVALID_XML = source('''
    <jsp:root xmlns:jsp="http://java.sun.com/JSP/Page" version="3.1">
      <jsp:scriptlet>String caption = "Unclosed example"; <!-- control: malformed-jspx-is-not-proof -->
    </jsp:root>
''')

CALIBRATION = source('''
    <%@ page contentType="text/html; charset=UTF-8" %>
    <p>${param.title}</p> <!-- control: adjacent-request-el-calibration -->
''')

XML_ADJACENT = source('''
    <jsp:root xmlns:jsp="http://java.sun.com/JSP/Page" version="3.1">
      <p>${param.title}</p> <!-- control: jspx-not-dispatched-by-archived-template-analyzer -->
    </jsp:root>
''')

AUTHORED = {
    VIEWS + "/strict/classic.jsp": CLASSIC,
    VIEWS + "/strict/document.jspx": XML,
    VIEWS + "/strict/plain.jsp": PLAIN,
    VIEWS + "/legacy/legacy.jsp": LEGACY,
    VIEWS + "/default/default.jsp": DEFAULT,
    VIEWS + "/strict/include.jsp": INCLUDE,
    VIEWS + "/strict/snippet.jspf": SNIPPET,
    VIEWS + "/strict/invalid.jsp": INVALID_CLASSIC,
    VIEWS + "/strict/invalid.jspx": INVALID_XML,
    VIEWS + "/default/literal.html": '<pre>&lt;% tutorial text %&gt;</pre> <!-- control: plain-html-not-a-jsp-translation-unit -->\n',
    ADJACENT: CALIBRATION,
    VIEWS + "/narrow/adjacent.jspx": XML_ADJACENT,
}

STRICT = (
    "/WEB-INF/views/strict/classic.jsp",
    "/WEB-INF/views/strict/document.jspx",
    "/WEB-INF/views/strict/plain.jsp",
    "/WEB-INF/views/strict/include.jsp",
    "/WEB-INF/views/strict/invalid.jsp",
    "/WEB-INF/views/strict/invalid.jspx",
)


def descriptor(deny):
    groups = (
        (STRICT, deny),
        (("/WEB-INF/views/legacy/legacy.jsp",), False),
    )
    result = ['<web-app xmlns="https://jakarta.ee/xml/ns/jakartaee" version="6.0">', '  <jsp-config>']
    for patterns, invalid in groups:
        result.append('    <jsp-property-group>')
        result.extend(f'      <url-pattern>{path}</url-pattern>' for path in patterns)
        result.append(f'      <scripting-invalid>{str(invalid).lower()}</scripting-invalid>')
        result.append('    </jsp-property-group>')
    return "\n".join(result + ['  </jsp-config>', '</web-app>', ''])


POM = source('''
    <project xmlns="http://maven.apache.org/POM/4.0.0">
      <modelVersion>4.0.0</modelVersion>
      <groupId>audit.fixtures</groupId>
      <artifactId>catalog-views</artifactId>
      <version>1</version>
      <packaging>war</packaging>
      <dependencies>
        <dependency>
          <groupId>org.glassfish.web</groupId>
          <artifactId>jakarta.servlet.jsp.jstl</artifactId>
          <version>3.0.0</version>
        </dependency>
      </dependencies>
    </project>
''')
