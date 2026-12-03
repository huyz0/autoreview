import subprocess

from flask import Flask

app = Flask(__name__)


@app.get("/operation/<label>")
def operation(label):
    return subprocess.run(["approved-report", label], shell=False)


@app.get("/inline/<label>")
def inline(label):
    return subprocess.run(["approved-report", label], shell=True)


@app.get("/assigned/<label>")
def assigned(label):
    arguments = ["approved-report", label]
    return subprocess.run(shell=True, args=arguments)
