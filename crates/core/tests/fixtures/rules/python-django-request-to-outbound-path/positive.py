from django.http import HttpRequest
import requests


def report(request: HttpRequest):
    label = request.GET["label"]
    return requests.get(f"https://service.example.invalid/items/{label}")
