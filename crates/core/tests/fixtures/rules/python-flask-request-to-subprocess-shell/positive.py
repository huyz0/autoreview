import subprocess

from flask import Flask

app = Flask(__name__)


@app.get("/operation/<label>")
def operation(label):
    return subprocess.run(args=label, shell=True)
