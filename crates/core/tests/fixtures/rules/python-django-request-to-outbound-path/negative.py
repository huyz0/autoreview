from django.http import HttpRequest
from urllib.parse import quote
import requests


def report(request: HttpRequest):
    label = quote(request.GET["label"], safe="")
    return requests.get(f"https://service.example.invalid/items/id-{label}")


def query(request: HttpRequest):
    label = request.GET["label"]
    return requests.get(f"https://service.example.invalid/status?label={label}")


def params(request: HttpRequest):
    return requests.get("https://service.example.invalid/status", params={"label": request.GET["label"]})
