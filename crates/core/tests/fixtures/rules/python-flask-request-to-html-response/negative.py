from html import escape

from flask import Flask, Response, jsonify, make_response, render_template, request

app = Flask(__name__)


@app.get("/escape/<label>")
def escaped(label):
    return f"<p>{escape(label)}</p>"


@app.get("/text")
def text_response():
    return Response(request.args.get("label"), mimetype="text/plain")


@app.get("/tuple")
def typed_tuple():
    return request.args.get("label"), 200, {"Content-Type": "text/plain"}


@app.get("/json/<label>")
def json_response(label):
    return jsonify({"label": label})


@app.get("/automatic/<label>")
def automatic_json(label):
    return {"label": label}


@app.get("/template/<label>")
def template(label):
    return render_template("greeting.html", label=label)


@app.get("/headers")
def only_header():
    return "fixed body", 200, {"X-Label": request.args.get("label")}


@app.get("/captured")
def captured_response():
    label = "defaults"
    response = make_response(label)
    label = request.args.get("label")
    return response
