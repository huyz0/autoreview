from django.core.mail import EmailMessage, send_mail
from django.http import HttpRequest
from django.utils.html import escape


def function_html(request: HttpRequest):
    body = request.POST["notice"]  # source: function
    return send_mail("Notice", "Plain copy", None, [], html_message=body)  # finding: function


def message_html(request: HttpRequest):
    body = request.GET.get("notice")  # source: object
    message = EmailMessage("Notice", body)
    message.content_subtype = "html"  # mode: object
    return message.send()  # finding: object


def plain_text(request: HttpRequest):
    body = request.POST.get("notice")
    return send_mail("Notice", body, None, [])


def escaped_html(request: HttpRequest):
    body = escape(request.POST["notice"])
    return send_mail("Notice", "Plain copy", None, [], html_message=body)


def body_replaced(request: HttpRequest):
    message = EmailMessage("Notice", request.POST.get("notice"))
    message.content_subtype = "html"
    message.body = "<p>Fixed notice</p>"
    return message.send()
