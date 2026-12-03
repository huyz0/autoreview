from flask import Flask, Response, make_response, request

app = Flask(__name__)


@app.get("/label/<label>")
def show_label(label):
    return label
