from django.utils.safestring import mark_safe
from django.utils.html import format_html


def clean(request):
    literal = mark_safe("<strong>fixed</strong>")
    escaped = format_html("<p>{}</p>", request.POST.get("contents"))
    def shadowed(mark_safe, value):
        return mark_safe("<b>%s</b>" % value)

    return literal, escaped, shadowed(lambda value: value, request.POST.get("contents"))
