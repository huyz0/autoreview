"""Static controls for narrowly scoped Django API parity evidence."""

from textwrap import dedent

QUERY = "use-earliest-or-latest"
FORM = "django-using-request-post-after-is-valid"
COOKIE = "django-secure-set-cookie"

MODEL_BASE = '''from django.db import models

class Entry(models.Model):
    published_at = models.DateTimeField()
    display = models.CharField(max_length=40)

    class Meta:
        app_label = "fixture_app"

'''

FORM_BASE = '''from django import forms
from django.http import HttpRequest, JsonResponse
from django.urls import path

class DisplayForm(forms.Form):
    title = forms.CharField(max_length=40)
    count = forms.IntegerField(min_value=1)

'''

RESPONSE_BASE = '''from django.http import HttpRequest, HttpResponse

'''


def fixture(mapping, name, disposition, source, setup=""):
    return mapping, f"controls/{name}.py", disposition, setup + dedent(source).lstrip("\n")


PROBES = (
    fixture(QUERY, "query_ordered_positive", "advisory_preserve_empty_result", '''
        def pick():
            return Entry.objects.order_by("published_at", "pk")[0]  # target
    ''', MODEL_BASE),
    fixture(QUERY, "query_filtered_descending", "advisory_preserve_empty_result", '''
        def pick():
            return Entry.objects.filter(display="ready").order_by("-published_at", "-pk")[0]  # target
    ''', MODEL_BASE),
    fixture(QUERY, "query_alias", "advisory_preserve_empty_result", '''
        def pick():
            rows = Entry.objects.all().order_by("published_at", "pk")
            return rows[0]  # target
    ''', MODEL_BASE),
    fixture(QUERY, "query_explicit_earliest", "quiet", '''
        def pick():
            return Entry.objects.earliest("published_at", "pk")  # target
    ''', MODEL_BASE),
    fixture(QUERY, "query_order_cleared", "quiet", '''
        def pick():
            return Entry.objects.order_by()[0]  # target
    ''', MODEL_BASE),
    fixture(QUERY, "query_handles_index_error", "quiet_without_compatible_rewrite", '''
        def pick():
            try:
                return Entry.objects.order_by("published_at", "pk")[0]  # target
            except IndexError:
                return None
    ''', MODEL_BASE),
    fixture(QUERY, "query_second_row", "quiet", '''
        def pick():
            return Entry.objects.order_by("published_at", "pk")[1]  # target
    ''', MODEL_BASE),
    fixture(QUERY, "query_materialized", "quiet", '''
        def pick():
            rows = list(Entry.objects.order_by("published_at", "pk"))
            return rows[0]  # target
    ''', MODEL_BASE),
    fixture(QUERY, "query_local_manager", "quiet", '''
        class Queue:
            def order_by(self, field):
                return [field]

        class Entry:
            objects = Queue()

        def pick():
            return Entry.objects.order_by("published_at")[0]  # target
    '''),
    fixture(QUERY, "query_existing_orm_binding", "existing_orm_comparator", '''
        def count():
            return Entry.objects.order_by("published_at").len()  # target
    ''', MODEL_BASE),
    fixture(FORM, "form_registered_same_field", "contextual_hit", '''
        def display(request: HttpRequest):
            form = DisplayForm(data=request.POST)
            if form.is_valid():
                return JsonResponse({"count": request.POST["count"]})  # target
            return JsonResponse({"ready": False}, status=400)

        urlpatterns = [path("display/", display)]
    ''', FORM_BASE),
    fixture(FORM, "form_early_return_alias", "contextual_hit", '''
        def display(incoming: HttpRequest):
            posted = incoming.POST
            form = DisplayForm(posted)
            if not form.is_valid():
                return JsonResponse({"ready": False}, status=400)
            return JsonResponse({"title": posted.get("title")})  # target

        urlpatterns = [path("display/", display)]
    ''', FORM_BASE),
    fixture(FORM, "form_cleaned_data", "quiet", '''
        def display(request: HttpRequest):
            form = DisplayForm(data=request.POST)
            if form.is_valid():
                return JsonResponse({"count": form.cleaned_data["count"]})  # target
            return JsonResponse({"ready": False}, status=400)
        urlpatterns = [path("display/", display)]
    ''', FORM_BASE),
    fixture(FORM, "form_extra_field", "quiet_without_field_contract", '''
        def display(request: HttpRequest):
            form = DisplayForm(data=request.POST)
            if form.is_valid():
                return JsonResponse({"next_action": request.POST.get("ui_action")})  # target
            return JsonResponse({"ready": False}, status=400)
        urlpatterns = [path("display/", display)]
    ''', FORM_BASE),
    fixture(FORM, "form_different_data", "quiet", '''
        def display(request: HttpRequest):
            form = DisplayForm({"title": "ready", "count": 1})
            if form.is_valid():
                return JsonResponse({"title": request.POST.get("title")})  # target
            return JsonResponse({"ready": False}, status=400)
        urlpatterns = [path("display/", display)]
    ''', FORM_BASE),
    fixture(FORM, "form_writes_on_invalid_branch", "quiet", '''
        def display(request: HttpRequest):
            form = DisplayForm(data=request.POST)
            if not form.is_valid():
                return JsonResponse({"submitted_title": request.POST.get("title")}, status=400)  # target
            return JsonResponse(form.cleaned_data)
        urlpatterns = [path("display/", display)]
    ''', FORM_BASE),
    fixture(FORM, "form_identity_changed", "quiet", '''
        def display(request: HttpRequest, request_factory):
            form = DisplayForm(data=request.POST)
            if form.is_valid():
                request = request_factory()
                return JsonResponse({"title": request.POST.get("title")})  # target
            return JsonResponse({"ready": False}, status=400)
    ''', FORM_BASE),
    fixture(FORM, "form_unproved_class", "quiet", '''
        def display(request, make_form):
            form = make_form(request.POST)
            if form.is_valid():
                return request.POST["count"]  # target
    '''),
    fixture(FORM, "form_view_class", "contextual_hit", '''
        from django.views import View

        class DisplayView(View):
            def post(self, request: HttpRequest):
                form = DisplayForm(data=request.POST)
                if form.is_valid():
                    return JsonResponse({"count": request.POST.get("count")})  # target
                return JsonResponse({"ready": False}, status=400)

        urlpatterns = [path("display/", DisplayView.as_view())]
    ''', FORM_BASE),
    fixture(COOKIE, "cookie_django_missing_flags", "explicit_flags_advisory", '''
        def display(request: HttpRequest):
            response = HttpResponse("ready")
            response.set_cookie("display_theme", "light")  # target
            return response
    ''', RESPONSE_BASE),
    fixture(COOKIE, "cookie_django_json_response", "explicit_flags_advisory", '''
        from django.http import JsonResponse as ApiResponse
        def display():
            response = ApiResponse({"ready": True})
            target = response
            target.set_cookie("display_theme", "light", httponly=False)  # target
            return response
    '''),
    fixture(COOKIE, "cookie_django_template_response", "explicit_flags_advisory", '''
        from django.http import HttpRequest
        from django.template.response import TemplateResponse
        def display(request: HttpRequest):
            response = TemplateResponse(request, "display.html", {})
            response.set_cookie("display_theme", "light", httponly=True)  # target
            return response
    '''),
    fixture(COOKIE, "cookie_django_render", "explicit_flags_advisory", '''
        from django.http import HttpRequest
        from django.shortcuts import render as render_template
        def display(request: HttpRequest):
            response = render_template(request, "display.html", {})
            response.set_cookie("display_theme", "light", secure=True)  # target
            return response
    '''),
    fixture(COOKIE, "cookie_django_approved_flags", "quiet", '''
        def display(request: HttpRequest):
            response = HttpResponse("ready")
            response.set_cookie("display_theme", "light", secure=True, httponly=True, samesite="Lax")  # target
            return response
    ''', RESPONSE_BASE),
    fixture(COOKIE, "cookie_django_explicit_http_preference", "explicit_flags_quiet_values_policy_dependent", '''
        def display(request: HttpRequest):
            response = HttpResponse("ready")
            response.set_cookie("display_theme", "light", secure=False, httponly=False, samesite=None)  # target
            return response
    ''', RESPONSE_BASE),
    fixture(COOKIE, "cookie_django_cross_site_string_none", "explicit_flags_quiet_values_policy_dependent", '''
        def display(request: HttpRequest):
            response = HttpResponse("ready")
            response.set_cookie("display_theme", "light", secure=True, httponly=True, samesite="None")  # target
            return response
    ''', RESPONSE_BASE),
    fixture(COOKIE, "cookie_django_known_kwarg_flags", "quiet_if_unpacked_values_proved", '''
        def display(request: HttpRequest):
            response = HttpResponse("ready")
            flags = {"secure": True, "httponly": True, "samesite": "Lax"}
            response.set_cookie("display_theme", "light", **flags)  # target
            return response
    ''', RESPONSE_BASE),
    fixture(COOKIE, "cookie_django_unknown_kwarg_flags", "quiet_without_contract", '''
        def display(request: HttpRequest, flags):
            response = HttpResponse("ready")
            response.set_cookie("display_theme", "light", **flags)  # target
            return response
    ''', RESPONSE_BASE),
    fixture(COOKIE, "cookie_django_managed_cookie_name", "upstream_managed_name_exception", '''
        from django.conf import settings
        def display(request: HttpRequest):
            response = HttpResponse("ready")
            response.set_cookie(settings.LANGUAGE_COOKIE_NAME, "en")  # target
            return response
    ''', RESPONSE_BASE),
    fixture(COOKIE, "cookie_django_delete", "quiet", '''
        def display(request: HttpRequest):
            response = HttpResponse("ready")
            response.delete_cookie("display_theme")  # target
            return response
    ''', RESPONSE_BASE),
    fixture(COOKIE, "cookie_django_shadowed_constructor", "quiet", '''
        def display(request: HttpRequest, HttpResponse):
            response = HttpResponse("ready")
            response.set_cookie("display_theme", "light")  # target
            return response
    ''', RESPONSE_BASE),
    fixture(COOKIE, "cookie_unresolved_response", "quiet", '''
        def display(response):
            response.set_cookie("display_theme", "light")  # target
            return response
    '''),
    fixture(COOKIE, "cookie_pyramid_control", "other_framework_policy_only", '''
        from pyramid.response import Response
        def display():
            response = Response("ready")
            response.set_cookie("display_theme", "light")  # target
            return response
    '''),
)
