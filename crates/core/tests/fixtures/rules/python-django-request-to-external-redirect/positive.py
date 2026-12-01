from django.http import HttpRequest, HttpResponseRedirect


def continue_to(request: HttpRequest):
    destination = request.GET.get("destination")
    return HttpResponseRedirect(destination)  # ruleid: python-django-request-to-external-redirect
