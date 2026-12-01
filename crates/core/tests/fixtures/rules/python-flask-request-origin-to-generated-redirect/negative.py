from flask import Flask, redirect, url_for

app = Flask(__name__)
app.config["SERVER_NAME"] = "portal.example.invalid:8443"


@app.get("/landing")
def landing():
    return "ok"


@app.get("/local")
def local_redirect():
    return redirect(url_for("landing", _external=False))  # ok: python-flask-request-origin-to-generated-redirect


@app.get("/fixed")
def fixed_origin():
    destination = url_for("landing", _external=True, _scheme="https")
    return redirect(destination)  # ok: python-flask-request-origin-to-generated-redirect


@app.get("/discarded")
def discarded_response():
    redirect(url_for("landing", _external=True))  # ok: python-flask-request-origin-to-generated-redirect
    return "ignored"
