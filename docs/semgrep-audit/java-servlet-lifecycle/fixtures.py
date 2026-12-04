"""Benign Java source declarations for a static-only replay."""

COOKIE_FLAGS = """package audit.cookies;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

class CookieFlags {
    void stockSession(HttpServletRequest request, HttpServletResponse response) {
        Cookie cookie = new Cookie("native_session", request.getSession().getId());
        response.addCookie(cookie);  // both-missing-by-provenance
    }

    void configuredSession(HttpServletResponse response) {
        Cookie cookie = new Cookie("APP_SESSION", "fixture-session");
        response.addCookie(cookie);  // both-missing-by-configured-name
    }

    void onlyHttpOnlyMissing(HttpServletRequest request, HttpServletResponse response) {
        var cookie = new Cookie("native_session", request.getSession().getId());
        cookie.setSecure(true);
        response.addCookie(cookie);  // http-only-missing
    }

    void onlySecureMissing(HttpServletRequest request, HttpServletResponse response) {
        var cookie = new Cookie("native_session", request.getSession().getId());
        Cookie alias = cookie;
        alias.setHttpOnly(true);
        response.addCookie(alias);  // secure-missing
    }

    void secureAndHttpOnly(HttpServletRequest request, HttpServletResponse response) {
        Cookie cookie = new Cookie("native_session", request.getSession().getId());
        Cookie alias = cookie;
        alias.setSecure(true);
        cookie.setHttpOnly(true);
        response.addCookie(cookie);  // protected-emission
    }

    void secureRemoved(HttpServletRequest request, HttpServletResponse response) {
        var cookie = new Cookie("native_session", request.getSession().getId());
        cookie.setSecure(true);
        cookie.setHttpOnly(true);
        cookie.setAttribute("Secure", null);
        response.addCookie(cookie);  // removed-secure
    }

    void flagsViaAttributes(HttpServletRequest request, HttpServletResponse response) {
        var cookie = new Cookie("native_session", request.getSession().getId());
        cookie.setAttribute("HttpOnly", "");
        cookie.setAttribute("Secure", "");
        response.addCookie(cookie);  // protected-generic-attributes
    }

    void explicitFalse(HttpServletRequest request, HttpServletResponse response) {
        var cookie = new Cookie("native_session", request.getSession().getId());
        cookie.setHttpOnly(false);  // false-literal-http-only
        cookie.setSecure(false);  // false-literal-secure
        response.addCookie(cookie);  // explicit-flags-covered-by-generic
    }

    void lastWriteWins(HttpServletRequest request, HttpServletResponse response) {
        var cookie = new Cookie("native_session", request.getSession().getId());
        cookie.setSecure(false);  // generic-even-when-overwritten
        cookie.setSecure(true);
        cookie.setHttpOnly(true);
        response.addCookie(cookie);  // final-state-protected
    }

    void ordinaryPreference(HttpServletResponse response) {
        response.addCookie(new Cookie("ui_theme", "dark"));  // unrelated-cookie
    }

    void noValueOrDeleted(HttpServletResponse response) {
        Cookie expired = new Cookie("APP_SESSION", "");
        expired.setMaxAge(0);
        response.addCookie(expired);  // expired-cookie
    }

    void alreadyCommitted(HttpServletRequest request, HttpServletResponse response) throws java.io.IOException {
        var cookie = new Cookie("native_session", request.getSession().getId());
        response.flushBuffer();
        response.addCookie(cookie);  // not-effective-after-commit
    }

    void conditionalHttpOnly(HttpServletRequest request, HttpServletResponse response, boolean enabled) {
        var cookie = new Cookie("native_session", request.getSession().getId());
        cookie.setSecure(true);
        if (enabled) {
            cookie.setHttpOnly(true);
        }
        response.addCookie(cookie);  // unknown-branch-state
    }

    static class Recorder {
        void setSecure(boolean value) {}
    }

    void lookalike(Recorder recorder) {
        recorder.setSecure(false);  // unrelated-homonym
    }
}
"""

RESPONSE_HEADERS = """package audit.headers;

import jakarta.servlet.http.HttpServletResponse;

class ResponseHeaders {
    void setWildcard(HttpServletResponse response) {
        response.setHeader("Access-Control-Allow-Origin", "*");  // wildcard-set
    }

    void addWildcard(HttpServletResponse response) {
        HttpServletResponse alias = response;
        alias.addHeader("access-control-allow-origin", "*");  // wildcard-add-case-insensitive
    }

    void exactNullOrigin(HttpServletResponse response) {
        response.setHeader("Access-Control-Allow-Origin", "null");  // literal-null-origin
    }

    void invalidLiteralOrigins(HttpServletResponse response) {
        response.addHeader("Access-Control-Allow-Origin", "*.example.invalid");  // invalid-subdomain-glob
        response.setHeader("Access-Control-Allow-Origin", "Null");  // invalid-uppercase-null
    }

    void namedOrUnresolved(HttpServletResponse response, String origin) {
        response.setHeader("Access-Control-Allow-Origin", "https://portal.example.invalid");  // named-origin
        response.addHeader("Access-Control-Allow-Origin", origin);  // dynamic-origin
        response.addHeader("X-Theme", "*");  // different-header
    }

    void replacingHeader(HttpServletResponse response) {
        response.setHeader("Access-Control-Allow-Origin", "*");  // replaced-before-response
        response.setHeader("Access-Control-Allow-Origin", "https://portal.example.invalid");
    }

    void multipleFieldValues(HttpServletResponse response) {
        response.setHeader("Access-Control-Allow-Origin", "https://portal.example.invalid");
        response.addHeader("Access-Control-Allow-Origin", "*");  // duplicate-field-not-valid-origin
    }

    static class HeaderRecorder {
        void setHeader(String name, String value) {}
    }

    void recordingOnly(HeaderRecorder recorder) {
        recorder.setHeader("Access-Control-Allow-Origin", "*");  // unrelated-homonym
    }
}
"""

SESSION_URLS = """package audit.web;

import java.io.IOException;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

@WebServlet("/session")
public class SessionLinks extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        request.getSession();
        response.sendRedirect(response.encodeRedirectURL("/dashboard"));  // emitted-redirect
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        request.getSession();
        String location = response.encodeURL("/dashboard");
        response.getWriter().println(location);  // emitted-link
    }

    void resultDiscarded(HttpServletRequest request, HttpServletResponse response) {
        request.getSession();
        response.encodeURL("/dashboard");  // unused-encoding
    }

    void stateless(HttpServletRequest request, HttpServletResponse response) throws IOException {
        if (request.getSession(false) == null) {
            response.sendRedirect(response.encodeRedirectURL("/help"));  // no-session-on-branch
        }
    }

    static class LinkFormatter {
        String encodeURL(String path) { return path; }
    }

    void localFormatter(LinkFormatter formatter, HttpServletResponse response) throws IOException {
        response.getWriter().println(formatter.encodeURL("/dashboard"));  // unrelated-homonym
    }
}
"""

SESSION_DESCRIPTOR = """<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="https://jakarta.ee/xml/ns/jakartaee" version="6.0">
  <session-config>
    <tracking-mode>COOKIE</tracking-mode>
{second}  </session-config>
</web-app>
"""

EQUALITY = """package audit.numeric;

import java.util.concurrent.atomic.AtomicInteger;

class Equality {
    boolean sameInteger(int revision) {
        return revision == revision;  // primitive-self-equality
    }

    boolean unequalToItself(int revision) {
        return revision != revision;  // primitive-self-inequality
    }

    boolean sameReference(String label) {
        return label != label;  // reference-self-inequality
    }

    boolean excludedAssertion(int revision) {
        assert revision == revision : "fixture invariant";  // assertion-contract
        return true;
    }

    boolean distinctValues(int currentRevision, int requestedRevision) {
        return currentRevision == requestedRevision;  // distinct-operand
    }

    boolean nonNaN(float value) {
        return value == value;  // floating-equality-nan-test
    }

    boolean isNaN(double value) {
        return value != value;  // floating-inequality-nan-test
    }

    boolean explicitNaN(double value) {
        return Double.isNaN(value);  // explicit-nan
    }

    boolean observesDifferentValues(AtomicInteger revision) {
        return revision.incrementAndGet() == revision.incrementAndGet();  // repeated-side-effects
    }

    boolean changesPrimitive(int revision) {
        return revision++ == revision++;  // repeated-update
    }

    boolean constantSentinel() {
        return 1 == 1;  // explicit-upstream-exclusion
    }
}
"""

CONTROLS = {
    "src/main/java/audit/cookies/CookieFlags.java": COOKIE_FLAGS,
    "src/main/java/audit/headers/ResponseHeaders.java": RESPONSE_HEADERS,
    "src/main/java/audit/web/SessionLinks.java": SESSION_URLS,
    "src/main/java/audit/numeric/Equality.java": EQUALITY,
}

SPRING_CORS = {
    "src/main/java/audit/headers/SpringCors.java": """package audit.headers;

import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.servlet.config.annotation.CorsRegistration;

class SpringCors {
    void configure(CorsRegistration registration, CorsConfiguration config) {
        registration.allowedOrigins("*");  // registry-wildcard
        config.addAllowedOrigin("*");  // configuration-wildcard
    }
}
"""
}

DESCRIPTOR = "src/main/webapp/WEB-INF/web.xml"
