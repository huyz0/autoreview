from flask import Flask, request
from requests import get

app = Flask(__name__)


@app.get("/status")
def status():
    origin = request.args.get("origin")
    return get(f"https://{origin}/status", timeout=1).status_code
