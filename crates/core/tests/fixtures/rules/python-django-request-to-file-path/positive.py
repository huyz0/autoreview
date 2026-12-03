from django.http import HttpRequest


def view(request: HttpRequest):
    open(file=request.GET['name'])
