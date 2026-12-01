from django.http import HttpRequest
from urllib.request import Request, urlopen
import requests


def fetch(request: HttpRequest):
    prepared = Request(
        "https://service.example.invalid/status",
        headers={"X-Label": request.GET["label"]},
    )
    return urlopen(prepared)


def report(request: HttpRequest):
    label = request.GET["label"]
    return requests.get(f"https://service.example.invalid/status/{label}")
