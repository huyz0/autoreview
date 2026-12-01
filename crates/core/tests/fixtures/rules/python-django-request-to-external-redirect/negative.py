from django.http import HttpRequest, HttpResponseRedirect
from django.utils.http import url_has_allowed_host_and_scheme


def local_path(request: HttpRequest):
    return HttpResponseRedirect("/catalog/" + request.GET["item"])


def fixed_origin(request: HttpRequest):
    return HttpResponseRedirect(
        "https://portal.example.invalid/catalog/" + request.GET["item"]
    )


def same_value_host_and_scheme(request: HttpRequest):
    destination = request.GET.get("destination")
    if not url_has_allowed_host_and_scheme(destination, {"portal.example.invalid"}):
        return HttpResponseRedirect("/catalog/")
    return HttpResponseRedirect(destination)
