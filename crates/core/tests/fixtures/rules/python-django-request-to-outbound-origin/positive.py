from django.http import HttpRequest
from urllib.request import Request, urlopen


def fetch(request: HttpRequest):
    prepared = Request(url=request.GET["resource"])
    request_to_open = prepared
    return urlopen(url=request_to_open)
