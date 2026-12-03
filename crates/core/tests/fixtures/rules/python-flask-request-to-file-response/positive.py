from flask import Flask, request, send_file, send_from_directory
from werkzeug.security import safe_join

app = Flask(__name__)


@app.get("/reports/<path:filename>")
def report(filename):
    return send_file(path_or_file=filename)
