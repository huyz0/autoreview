from flask import Flask, request
from flask_mail import Mail, Message

app = Flask(__name__)
mail = Mail(app)


@app.post("/recover")
def send_recovery_link():
    message = Message("Account recovery", recipients=["reader@example.invalid"])
    message.body = "https://" + request.host + "/recover/SESSION_PLACEHOLDER"
    mail.send(message)  # ruleid: python-flask-request-origin-to-mail-link
    return "queued"
