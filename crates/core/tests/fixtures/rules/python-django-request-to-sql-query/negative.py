from django.http import HttpRequest
from django.db.models.expressions import RawSQL


def view(request: HttpRequest):
    RawSQL('SELECT id FROM items WHERE id = %s', params=[request.GET['id']])
    context = request.user
    context.execute(request.GET['sql'])
