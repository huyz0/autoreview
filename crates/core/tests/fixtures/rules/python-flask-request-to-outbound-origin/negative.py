from flask import Flask, request
from requests import get, request as send

app = Flask(__name__)


@app.get("/status/<name>")
def status(name):
    return get(f"https://public.example.invalid/status/{name}", timeout=1).status_code


@app.get("/headers")
def headers():
    label = request.args.get("label")
    return send("GET", url="https://public.example.invalid/status", headers={"X-Label": label})
