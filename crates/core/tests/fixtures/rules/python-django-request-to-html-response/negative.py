from django.http import HttpRequest
from django.utils.html import escape
from django.http import HttpResponse, HttpResponseBadRequest


def view(request: HttpRequest):
    if request.GET.get('plain'):
        return HttpResponse(request.GET['body'], content_type='text/plain; charset=utf-8')
    if request.GET.get('json'):
        return HttpResponse(content=request.GET['body'], headers={'content-TYPE': 'application/json'})
    return HttpResponse(f'<p>{escape(request.GET["body"])}</p>')
