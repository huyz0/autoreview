from flask import Flask, redirect, url_for

app = Flask(__name__)


@app.get("/landing")
def landing():
    return "ok"


@app.get("/continue")
def continue_to():
    destination = url_for("landing", _external=True)
    return redirect(destination)  # ruleid: python-flask-request-origin-to-generated-redirect
