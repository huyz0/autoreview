from django.http import HttpRequest


def view(request: HttpRequest):
    eval(request.GET['value'])
