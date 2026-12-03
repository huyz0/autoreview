from flask import Flask, request

app = Flask(__name__)


@app.get("/report")
def report():
    request.args["label"]
    with open(file="reports/summary.txt") as handle:
        return handle.read()
