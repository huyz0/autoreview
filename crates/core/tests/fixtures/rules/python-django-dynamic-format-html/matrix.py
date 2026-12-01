from django.utils.html import format_html as html, format_html_join

label = "example"
html(f"<p>{label}</p>")  # report
html("<p>%s</p>" % label)  # report
format_html_join(" ", format_string="<p>{}</p>".format(label), args_generator=[(label,)])  # report


def prepare_markup(label):
    start = "<p>"
    start += label
    start += "</p>"
    html(format_string=start)  # report
    return html("<p>{}</p>", start)
