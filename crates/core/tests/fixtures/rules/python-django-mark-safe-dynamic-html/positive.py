from django.utils.safestring import mark_safe as trust_html
from django.utils.html import format_html


def unsafe(request):
    return trust_html("<p>%s</p>" % request.POST.get("contents"))
def safe(request):
    return format_html("<p>{}</p>", request.POST.get("contents"))
