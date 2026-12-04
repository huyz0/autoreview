"""Synthetic Django URLConfs for exact static replay. Fixtures never execute."""

from textwrap import dedent


COMMON = """from django.http import HttpResponse
from django.urls import path, re_path, reverse

def first(request, **kwargs):
    return HttpResponse("first")

def second(request, **kwargs):
    return HttpResponse("second")

"""

VIEWS = """from django.http import HttpResponse

def example_view(request, **kwargs):
    return HttpResponse("example")

def other_view(request, **kwargs):
    return HttpResponse("other")
"""


def url(body, *, common=True):
    return (COMMON if common else "") + dedent(body).lstrip("\n")


CONTROLS = {
    "direct/urls.py": url("""
        urlpatterns = [
            path("detail/", first, name="detail"),
            path("detail/", first, name="detail"),  # duplicate
            path("detail/", second, name="detail"),  # conflict
            path("detail/", second, name="detail"),  # conflict with first registration
            path("archive/", first, name="archive_old"),
            path("archive/", first, name="archive_new"),  # aliases
            path("records/<int:pk>/", first, name="record"),
            path("entries/<int:pk>/", second, name="record"),  # name
        ]
    """),
    "regex/urls.py": url(r"""
        urlpatterns = [
            re_path(r"^files/(?P<id>\d+)/$", first, name="asset"),
            re_path(r"^files/(?P<id>\d+)/$", first, name="asset"),  # duplicate
            re_path(r"^files/(?P<id>\d+)/$", second, name="asset"),  # conflict
            re_path(r"^archive/(?P<id>\d+)/$", second, name="asset"),  # reverse gap
        ]
    """),
    "distinct_kwargs/urls.py": url("""
        urlpatterns = [
            path("records/<int:pk>/", first, name="record"),
            path("entries/<int:entry_id>/", second, name="record"),
        ]
        def record_url():
            return reverse("record", kwargs={"pk": 42})
    """),
    "overlapping_positionals/urls.py": url("""
        urlpatterns = [
            path("records/<int:pk>/", first, name="record"),
            path("entries/<int:entry_id>/", second, name="record"),  # future name
        ]
        def record_url():
            return reverse("record", args=[42])
    """),
    "overlapping_converters/urls.py": url("""
        urlpatterns = [
            path("records/<int:pk>/", first, name="record"),
            path("entries/<str:pk>/", second, name="record"),  # future name
        ]
        def record_url():
            return reverse("record", kwargs={"pk": 42})
    """),
    "explicit_default_selection/urls.py": url("""
        urlpatterns = [
            path("en/", first, {"locale": "en"}, name="localized"),
            path("fr/", second, {"locale": "fr"}, name="localized"),
        ]
        def record_url():
            return reverse("localized", kwargs={"locale": "en"})
    """),
    "omitted_default_overlap/urls.py": url("""
        urlpatterns = [
            path("en/", first, {"locale": "en"}, name="localized"),
            path("fr/", second, {"locale": "fr"}, name="localized"),  # future name
        ]
        def record_url():
            return reverse("localized")
    """),
    "same_handler_shared_name/urls.py": url("""
        urlpatterns = [
            path("legacy/", first, name="record"),
            path("current/", first, name="record"),
        ]
    """),
    "direct_import/urls.py": url("""
        from django.urls import path
        from . import views
        from .views import example_view as detail, other_view
        urlpatterns = [
            path("records/", views.example_view, name="record"),
            path("records/", detail, name="record"),  # duplicate
            path("records/", other_view, name="record"),  # conflict
        ]
    """, common=False),
    "direct_import/views.py": VIEWS,
    "reexport/urls.py": url("""
        from django.urls import path
        from .views import example_view as direct
        from .exports import example_view as alias
        urlpatterns = [
            path("records/", direct, name="record"),
            path("records/", alias, name="record"),  # conflict, same actual view through reexport
        ]
    """, common=False),
    "reexport/exports.py": "from .views import example_view\n",
    "reexport/views.py": VIEWS,
    "unbound_import/urls.py": url("""
        from django.urls import path
        from . import view_collection
        urlpatterns = [
            path("records/", view_collection.detail, name="record"),
            path("records/", view_collection.detail, name="record"),  # native duplicate despite absent module
        ]
    """, common=False),
    "class_view/urls.py": url("""
        from django.urls import path
        from django.views.generic import TemplateView
        urlpatterns = [
            path("records/", TemplateView.as_view(template_name="records.html"), name="records"),
            path("records/", TemplateView.as_view(template_name="records.html"), name="records"),  # future duplicate
            path("accounts/", TemplateView.as_view(template_name="accounts.html"), name="accounts"),
            path("accounts/", TemplateView.as_view(template_name="members.html"), name="accounts"),  # future conflict
            path("catalog/", TemplateView.as_view(template_name="catalog.html"), name="catalog"),
            path("catalog/", TemplateView.as_view(template_name="catalog.html"), name="browse"),  # future aliases
            path("root/<int:pk>/", TemplateView.as_view(template_name="root.html"), name="browse_detail"),
            path("branch/<int:pk>/", TemplateView.as_view(template_name="branch.html"), name="browse_detail"),  # future name
        ]
    """, common=False),
    "custom_view_factory/urls.py": url("""
        from django.urls import path
        from django.views.generic import TemplateView
        from .config import select_view

        class ConfiguredView(TemplateView):
            @classmethod
            def as_view(cls, **kwargs):
                return select_view()

        urlpatterns = [
            path("records/", ConfiguredView.as_view(template_name="records.html"), name="records"),
            path("records/", ConfiguredView.as_view(template_name="records.html"), name="records"),
        ]
    """, common=False),
    "custom_view_factory/config.py": """from django.http import HttpResponse

def select_view():
    def selected(request):
        return HttpResponse("configured")
    return selected
""",
    "dynamic_view_factory/urls.py": url("""
        from django.urls import path
        from django.views.generic import TemplateView
        from .config import choose_template

        urlpatterns = [
            path("records/", TemplateView.as_view(template_name=choose_template()), name="records"),
            path("records/", TemplateView.as_view(template_name=choose_template()), name="records"),
        ]
    """, common=False),
    "dynamic_view_factory/config.py": """from django.conf import settings

def choose_template():
    return settings.RECORDS_TEMPLATE
""",
    "list_alias/urls.py": url("""
        routes = [
            path("records/", first, name="record"),
            path("records/", first, name="record"),  # future duplicate
        ]
        urlpatterns = routes
    """),
    "literal_assembly/urls.py": url("""
        urlpatterns = [path("records/", first, name="record")]
        urlpatterns += [path("records/", second, name="record")]  # future conflict
    """),
    "later_read/urls.py": url("""
        urlpatterns = [
            path("records/", first, name="record"),
            path("records/", first, name="record"),  # future duplicate
        ]
        records_count = len(urlpatterns)
    """),
    "later_mutation/urls.py": url("""
        from .config import populate
        urlpatterns = [
            path("records/", first, name="record"),
            path("records/", first, name="record"),
        ]
        populate(urlpatterns)
    """),
    "local_route_factory/urls.py": url("""
        def path(route, view, name=None):
            return route, view, name
        def first(request):
            return "not served by Django"
        urlpatterns = [
            path("records/", first, name="record"),
            path("records/", first, name="record"),
        ]
    """, common=False),
    "namespaces/urls.py": url("""
        from django.urls import include, path
        urlpatterns = [
            path("accounts/", include("controls.namespaces.accounts", namespace="accounts")),
            path("inventory/", include("controls.namespaces.inventory", namespace="inventory")),
        ]
    """, common=False),
    "namespaces/accounts.py": COMMON + 'app_name = "accounts"\nurlpatterns = [path("detail/", first, name="record")]\n',
    "namespaces/inventory.py": COMMON + 'app_name = "inventory"\nurlpatterns = [path("detail/", second, name="record")]\n',
}
