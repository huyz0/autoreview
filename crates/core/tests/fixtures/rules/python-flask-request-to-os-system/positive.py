from flask import Flask as make_app
from os import system as execute


app = make_app(__name__)


@app.route("/task/<operation>")
def handle_task(operation):
    return execute(operation)
