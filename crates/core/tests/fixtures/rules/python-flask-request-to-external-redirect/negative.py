from flask import Flask, request
from flask.helpers import redirect

app = Flask(__name__)


@app.get("/local")
def local_path():
    return redirect("/catalog/" + request.args["item"])


@app.get("/fixed")
def fixed_origin():
    return redirect("https://portal.example.invalid/catalog/" + request.args["item"])
