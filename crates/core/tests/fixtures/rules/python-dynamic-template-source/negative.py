from flask import Flask, render_template_string, request, stream_template_string
from jinja2 import Environment, Template

app = Flask(__name__)
env = Environment(autoescape=True)


@app.get("/hello/<name>")
def hello(name):
    compiled = env.from_string(source="<p>{{ name }}</p>")
    compiled.render(name=name)
    Template("<p>{{ name }}</p>", autoescape=True).render(name=request.args["name"])
    render_template_string("<p>" + "{{ name }}</p>", name=name)
    stream_template_string("<p>{{ name }}</p>", name=request.args.get("name"))
    render_template_string("<p>{}</p>".format("fixed"))
    return render_template_string(f"<p>{42}</p>")


def unrelated(render_template_string, env, label):
    render_template_string(f"<p>{label}</p>")
    env.from_string(f"<p>{label}</p>")
