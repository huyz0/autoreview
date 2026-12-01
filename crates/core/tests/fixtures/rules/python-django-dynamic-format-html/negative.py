from django.utils.html import format_html, format_html_join

label = "example"
format_html("<p>{}</p>", f"<i>{label}</i>")
format_html_join(f"{label}", "<p>{}</p>", [(label,)])
format_html("<p>" + "{}</p>", label)
format_html("<p>%s</p>" % "fixed")


def not_django(format_html, label):
    return format_html(f"<p>{label}</p>")
