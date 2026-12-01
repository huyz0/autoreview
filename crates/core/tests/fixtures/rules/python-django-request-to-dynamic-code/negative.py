from django.http import HttpRequest


def view(request: HttpRequest):
    eval('fixed', {'value': request.GET['value']})
    eval(request.META['SERVER_NAME'])
    eval(request.user.username)
    eval(request.data)
