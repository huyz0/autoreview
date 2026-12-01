from django.http import HttpRequest
from django.utils.html import escape
from django.http import HttpResponse, HttpResponseBadRequest


def view(request: HttpRequest):
    return HttpResponseBadRequest(content=request.GET['body'])
