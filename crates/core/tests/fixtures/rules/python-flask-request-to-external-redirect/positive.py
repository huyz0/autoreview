from flask import Flask, request
from flask import redirect

app = Flask(__name__)


@app.get("/continue")
def continue_to():
    destination = request.args.get("destination")
    return redirect(destination)  # ruleid: python-flask-request-to-external-redirect
