from pyramid.response import Response
from pyramid.view import view_config


@view_config(route_name="label")
def show_label(request):
    label = request.params["label"]
    return Response(f"<p>{label}</p>")
