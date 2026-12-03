from flask import Flask, request
from flask_mail import Mail, Message

app = Flask(__name__)
mail = Mail(app)


@app.post("/recover/overwritten")
def send_overwritten_body():
    message = Message("Account recovery", recipients=["reader@example.invalid"])
    message.body = "https://" + request.host + "/recover/SESSION_PLACEHOLDER"
    message.body = "Recovery instructions are available."  # ok: python-flask-request-origin-to-mail-link
    mail.send(message)
    return "queued"


@app.post("/status")
def send_host_as_prose():
    message = Message(
        "Status notice",
        recipients=["reader@example.invalid"],
        body="Request host: " + request.host,  # ok: python-flask-request-origin-to-mail-link
    )
    mail.send(message)
    return "queued"


@app.post("/recover/fixed-origin/<token>")
def send_fixed_origin_link(token):
    message = Message(
        "Account recovery",
        recipients=["reader@example.invalid"],
        body="https://accounts.example.invalid/recover/" + token,  # ok: python-flask-request-origin-to-mail-link
    )
    mail.send(message)
    return "queued"
