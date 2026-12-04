"""Static, harmless Django rendering and route-policy fixtures."""

from textwrap import dedent


SOURCES = {
    "controls/manage.py": '''
        import os
        import sys

        from django.core.management import execute_from_command_line

        def main():
            os.environ.setdefault("DJANGO_SETTINGS_MODULE", "controls.CSRF_settings")
            execute_from_command_line(sys.argv)

        if __name__ == "__main__":
            main()
    ''',
    "controls/browser_views.py": '''
        from hmac import compare_digest
        from django.conf import settings
        from django.contrib.auth.decorators import login_required
        from django.http import HttpRequest, HttpResponse
        from django.urls import path
        from django.views.decorators.csrf import csrf_exempt, csrf_protect
        from django.views.decorators.http import require_GET, require_POST

        @csrf_exempt  # contextual ambient login and session mutation
        @login_required
        @require_POST
        def update(request: HttpRequest):
            request.session["density"] = "compact"
            return HttpResponse("Preference saved")

        @login_required
        @require_POST
        def second_update(request: HttpRequest):
            request.session["density"] = "spacious"
            return HttpResponse("Preference saved")

        exempt_update = csrf_exempt(second_update)  # contextual application form

        @csrf_exempt  # quiet proved read-only
        @require_GET
        def display_status(request: HttpRequest):
            return HttpResponse("Ready")

        @csrf_protect  # quiet deliberate CSRF protection
        @login_required
        @require_POST
        def protected_update(request: HttpRequest):
            request.session["density"] = "compact"
            return HttpResponse("Preference saved")

        @csrf_exempt  # contextual exception protected by independently checked configured token
        @require_POST
        def integration_callback(request: HttpRequest):
            expected = settings.INTEGRATION_CALLBACK_TOKEN
            supplied = request.headers.get("Authorization", "")
            if not expected or not compare_digest(supplied, "Bearer " + expected):
                return HttpResponse(status=401)
            return HttpResponse("Receipt accepted")

        @csrf_exempt  # unresolved never registered by this URLConf
        def internal_only(request: HttpRequest):
            return HttpResponse("Internal")

        urlpatterns = [
            path("preferences/", update),
            path("preferences/alternate/", exempt_update),
            path("preferences/protected/", protected_update),
            path("status/", display_status),
            path("integrations/callback/", integration_callback),
        ]
    ''',
    "controls/csrf_shadow.py": '''
        from django.http import HttpRequest, HttpResponse
        from django.urls import path
        from django.views.decorators.csrf import csrf_exempt as enable_extension
        from django.views.decorators.http import require_POST

        def passthrough(view):
            return view

        enable_extension = passthrough

        @enable_extension  # quiet shadowed decorator
        @require_POST
        def update(request: HttpRequest):
            request.session["density"] = "compact"
            return HttpResponse("Preference saved")

        urlpatterns = [path("preferences/", update)]
    ''',
    "controls/csrf_class_view.py": '''
        from django.http import HttpRequest, HttpResponse
        from django.urls import path
        from django.utils.decorators import method_decorator
        from django.views import View
        from django.views.decorators.csrf import csrf_exempt

        @method_decorator(csrf_exempt, name="dispatch")  # contextual class dispatch proof
        class PreferenceView(View):
            def post(self, request: HttpRequest):
                if not request.user.is_authenticated:
                    return HttpResponse(status=401)
                request.session["density"] = "compact"
                return HttpResponse("Preference saved")

        urlpatterns = [path("preferences/", PreferenceView.as_view())]
    ''',
    "controls/CSRF_settings.py": '''
        import os
        from pathlib import Path

        ROOT_URLCONF = "controls.urls"
        SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]
        DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}}
        INTEGRATION_CALLBACK_TOKEN = os.environ.get("INTEGRATION_CALLBACK_TOKEN", "")
        INSTALLED_APPS = [
            "django.contrib.auth", "django.contrib.contenttypes", "django.contrib.sessions",
        ]
        MIDDLEWARE = [
            "django.contrib.sessions.middleware.SessionMiddleware",
            "django.middleware.csrf.CsrfViewMiddleware",
            "django.contrib.auth.middleware.AuthenticationMiddleware",
        ]
        TEMPLATES = [{
            "BACKEND": "django.template.backends.django.DjangoTemplates",
            "DIRS": [Path(__file__).parent / "templates"],
            "OPTIONS": {"libraries": {"trust_labels": "controls.templatetags.trust_labels"}},
        }]
    ''',
    "controls/urls.py": '''
        from django.urls import include, path

        urlpatterns = [
            path("", include("controls.browser_views")),
            path("class/", include("controls.csrf_class_view")),
            path("filters/", include("controls.filter_views")),
            path("labels/", include("controls.safe_subclasses")),
            path("magic/", include("controls.html_magic")),
            path("html-safe/", include("controls.html_safe")),
        ]
    ''',
    "controls/safe_subclasses.py": '''
        from django.http import HttpRequest, HttpResponse, JsonResponse
        from django.urls import path
        from django.utils.html import escape, format_html
        from django.utils.safestring import SafeData, SafeString as TrustedLabel, SafeText

        class PublishedLabel(TrustedLabel):
            pass

        class LegacyLabel(SafeText):
            pass

        class CompatibleLabel(str, SafeData):
            pass

        def render_label(request: HttpRequest):
            label = request.GET.get("label", "")
            return HttpResponse(format_html("<p>{}</p>", PublishedLabel(label)))  # contextual trusted raw subclass

        def render_legacy(request: HttpRequest):
            label = request.GET.get("label", "")
            return HttpResponse(format_html("<p>{}</p>", LegacyLabel(label)))  # contextual trusted alias subclass

        def render_compatible(request: HttpRequest):
            label = request.GET.get("label", "")
            return HttpResponse(format_html("<p>{}</p>", CompatibleLabel(label)))  # contextual SafeData protocol

        def render_fixed(request: HttpRequest):
            return HttpResponse(format_html("<p>{}</p>", PublishedLabel("Featured")))  # quiet literal

        def render_escaped(request: HttpRequest):
            label = request.GET.get("label", "")
            return HttpResponse(format_html("<p>{}</p>", PublishedLabel(escape(label))))  # quiet escaped value

        def render_api(request: HttpRequest):
            label = request.GET.get("label", "")
            return JsonResponse({"label": PublishedLabel(label)})  # quiet JSON consumer

        urlpatterns = [
            path("label/", render_label), path("legacy/", render_legacy), path("compatible/", render_compatible),
            path("fixed/", render_fixed), path("escaped/", render_escaped), path("api/", render_api),
        ]
    ''',
    "controls/html_magic.py": '''
        from django.http import HttpRequest, HttpResponse
        from django.urls import path
        from django.utils.html import escape, format_html

        class VendorLabel:
            def __init__(self, label):
                self.label = label

            def __html__(self):  # contextual returns caller data under trusted protocol
                return self.label

        class EscapedLabel(VendorLabel):
            def __html__(self):  # quiet explicit unconditional escape
                return escape(self.label)

        class LiteralLabel:
            def __html__(self):  # quiet constant boundary
                return "Featured"

        class UnusedLabel(VendorLabel):
            def __html__(self):  # unresolved no Django renderer in this fixture
                return self.label

        def preview(request: HttpRequest):
            return HttpResponse(format_html("<p>{}</p>", VendorLabel(request.GET.get("label", ""))))  # contextual HTML consumer

        def escaped_preview(request: HttpRequest):
            return HttpResponse(format_html("<p>{}</p>", EscapedLabel(request.GET.get("label", ""))))  # quiet escaped protocol

        def fixed_preview(request: HttpRequest):
            return HttpResponse(format_html("<p>{}</p>", LiteralLabel()))  # quiet literal protocol

        urlpatterns = [
            path("preview/", preview), path("preview/escaped/", escaped_preview), path("preview/fixed/", fixed_preview),
        ]
    ''',
    "controls/html_safe.py": '''
        from django.http import HttpRequest, HttpResponse
        from django.urls import path
        from django.utils.html import escape, format_html, html_safe as trusted_class

        @trusted_class  # contextual dynamic __str__ becomes trusted HTML
        class EditorialLabel:
            def __init__(self, label):
                self.label = label

            def __str__(self):
                return self.label

        class DeferredLabel(EditorialLabel):
            def __str__(self):
                return self.label

        ReadyLabel = trusted_class(DeferredLabel)  # contextual explicit callable form

        @trusted_class  # quiet constant
        class FixedLabel:
            def __str__(self):
                return "Featured"

        @trusted_class  # quiet data escaped before marking
        class EscapedLabel(EditorialLabel):
            def __str__(self):
                return escape(self.label)

        def decorate(fn):
            return fn

        def dynamic_class(decorator):
            @decorator  # unresolved factory-owned decorator
            class Generated:
                def __str__(self):
                    return "Generated"
            return Generated

        def render_editorial(request: HttpRequest):
            return HttpResponse(format_html("<p>{}</p>", EditorialLabel(request.GET.get("label", ""))))  # contextual decorator consumed

        def render_ready(request: HttpRequest):
            return HttpResponse(format_html("<p>{}</p>", ReadyLabel(request.GET.get("label", ""))))  # contextual explicit wrapper consumed

        def render_fixed(request: HttpRequest):
            return HttpResponse(format_html("<p>{}</p>", FixedLabel()))  # quiet literal class consumed

        def render_escaped(request: HttpRequest):
            return HttpResponse(format_html("<p>{}</p>", EscapedLabel(request.GET.get("label", ""))))  # quiet escaped class consumed

        urlpatterns = [
            path("editorial/", render_editorial), path("ready/", render_ready),
            path("fixed/", render_fixed), path("escaped/", render_escaped),
        ]
    ''',
    "controls/output_shadow.py": '''
        from django.http import HttpRequest, HttpResponse
        from django.urls import path
        from django.utils.html import format_html, html_safe
        from django.utils.safestring import SafeString

        def html_safe(cls):
            return cls

        class SafeString(str):
            pass

        @html_safe  # quiet local decorator
        class ShadowLabel(SafeString):  # quiet unrelated str subclass
            pass

        def preview(request: HttpRequest):
            return HttpResponse(format_html("<p>{}</p>", ShadowLabel(request.GET.get("label", ""))))  # quiet ordinary escaping

        urlpatterns = [path("preview/", preview)]
    ''',
    "controls/templatetags/trust_labels.py": '''
        from django.template import Library
        from django.utils.html import escape

        register = Library()

        @register.filter(is_safe=True)  # contextual unescaped argument mixed into safe input
        def append_caption(value, caption):
            return f"{value} {caption}"

        def project_caption(value, caption):
            return f"{value}: {caption}"

        register.filter("project_caption", project_caption, is_safe=True)  # contextual explicit registration

        @register.filter(is_safe=False)  # quiet result is not promoted
        def plain_caption(value, caption):
            return f"{value} {caption}"

        @register.filter(is_safe=True)  # quiet explicitly escaped inserted value
        def escaped_caption(value, caption):
            return f"{value} {escape(caption)}"

        @register.filter(is_safe=True)  # quiet identity-preserving filter
        def identity(value):
            return value

        def shadowed_library(register):
            @register.filter(is_safe=True)  # quiet unproved registry
            def custom(value, caption):
                return f"{value} {caption}"
            return custom
    ''',
    "controls/filter_views.py": '''
        from django.http import HttpRequest
        from django.shortcuts import render
        from django.urls import path
        from django.utils.safestring import mark_safe

        def fixture(request: HttpRequest):
            return render(request, "trust_providers.html", {
                "fixed_trust": mark_safe("<strong>Featured</strong>"),
                "plain_input": request.GET.get("label", ""),
                "caption": request.GET.get("caption", ""),
            })

        urlpatterns = [path("filters/", fixture)]
    ''',
    "controls/templates/trust_providers.html": '''
        {% load trust_labels %}
        <p>{{ fixed_trust|append_caption:caption }}</p> {# contextual safe input and raw argument #}
        <p>{{ fixed_trust|project_caption:caption }}</p> {# contextual explicit registration and safe input #}
        <p>{{ plain_input|append_caption:caption }}</p> {# quiet input not promoted #}
        <p>{{ fixed_trust|plain_caption:caption }}</p> {# quiet no promotion #}
        <p>{{ fixed_trust|escaped_caption:caption }}</p> {# quiet dynamic output escaped #}
        <p>{{ fixed_trust|identity }}</p> {# quiet preserves original content #}
    ''',
    "controls/native_mark_safe.py": '''
        from django.http import HttpRequest, HttpResponse
        from django.urls import path
        from django.utils.html import format_html
        from django.utils.safestring import mark_safe

        def display(request: HttpRequest):
            title = request.GET.get("label", "")
            return HttpResponse(mark_safe(f"<span>{title}</span>"))  # native mark_safe comparator

        def escaped(request: HttpRequest):
            return HttpResponse(format_html("<span>{}</span>", request.GET.get("label", "")))  # quiet fixed format escaping plain input

        urlpatterns = [path("unsafe/", display), path("escaped/", escaped)]
    ''',
    "controls/templates/csrf_policy.html": '''
        <form method="post" action="/preferences/protected/">
          {% csrf_token %}
          <button type="submit">Save preference</button>
        </form>
        <form method="post" action="/preferences/protected/">
          <button type="submit">Save preference</button>
        </form>
    ''',
}


def content(path):
    return dedent(SOURCES[path]).lstrip("\n")
