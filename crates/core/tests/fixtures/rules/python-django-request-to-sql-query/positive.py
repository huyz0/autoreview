from django.http import HttpRequest
from django.db.models.expressions import RawSQL


def view(request: HttpRequest):
    RawSQL(sql=request.GET['sql'], params=[])
