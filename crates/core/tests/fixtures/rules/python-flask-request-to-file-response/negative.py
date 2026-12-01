from flask import Flask, send_file, send_from_directory
from werkzeug.security import safe_join

app = Flask(__name__)


@app.get("/reports/<path:filename>")
def report(filename):
    return send_from_directory(directory="reports", path=filename)


@app.get("/archive/<path:filename>")
def archive(filename):
    return send_file("reports/index.txt", download_name=filename)


@app.get("/joined/<path:filename>")
def joined(filename):
    return send_file(safe_join("reports", filename))


def utility(filename):
    return send_file(filename)
