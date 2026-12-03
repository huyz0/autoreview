from django.utils.html import format_html

label = "example"
result = format_html(f"<p>{label}</p>")
