from flask import Flask, request

app = Flask(__name__)


@app.get("/report")
def report():
    label = request.args["label"]
    with open(file=label) as handle:
        return handle.read()
