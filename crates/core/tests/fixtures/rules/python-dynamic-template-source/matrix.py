from flask import Flask, current_app, render_template_string, request, stream_template_string
from jinja2 import Environment, Template
from jinja2.sandbox import SandboxedEnvironment

app = Flask(__name__)
shared = Environment(autoescape=True)
PREFIX = "<p>"


@app.get("/hello/<name>")
def hello(name):
    render_template_string(source=name)  # report
    stream_template_string(request.args.get("title"))  # report
    shared.from_string(source=f"<p>{name}</p>")  # report
    app.jinja_env.from_string(request.form["title"])  # report
    current_app.jinja_env.from_string(request.get_data(as_text=True))  # report
    env = SandboxedEnvironment(autoescape=True)
    alias = env
    alias.from_string(PREFIX + name)  # report
    Template(source="<p>%s</p>" % name, autoescape=True)  # report
    text = "<p>"
    text += name
    text += "</p>"
    render_template_string(text)  # report
    render_template_string("<p>{{ name }}</p>", name=text)


def standalone(label):
    result = "<p>{title}</p>".format_map({"title": label})
    return render_template_string(result)  # report
