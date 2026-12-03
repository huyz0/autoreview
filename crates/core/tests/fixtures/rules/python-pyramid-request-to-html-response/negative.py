from html import escape

from pyramid.response import Response
from pyramid.view import view_config


@view_config(route_name="plain-label")
def show_plain_label(request):
    return Response(request.params["label"], content_type="text/plain")


@view_config(route_name="escaped-label")
def show_escaped_label(request):
    label = escape(request.params["label"])
    request.response.text = f"<p>{label}</p>"
    return request.response
