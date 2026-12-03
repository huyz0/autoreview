from flask import render_template_string


def render_title(title):
    return render_template_string(f"<p>{title}</p>")
