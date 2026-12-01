import html as markup


def unregistered(event, context):
    return {"statusCode": 200, "headers": {"Content-Type": "text/html"}, "body": event["title"]}


def handle(event, context):
    discarded = {"statusCode": 200, "headers": {"Content-Type": "text/html"}, "body": event["title"]}
    if context.metadata:
        return {
            "statusCode": 200,
            "headers": {"Content-Type": "text/html", "X-Title": event["title"]},
            "body": "<p>fixed</p>",
            "other": event["title"],
        }
    if context.data:
        return {"statusCode": 200, "headers": {"Content-Type": "application/json"}, "body": event["title"]}
    if context.escape:
        escaped = markup.escape(event["title"])
        return {"statusCode": 200, "headers": {"Content-Type": "text/html"}, "body": escaped}
    if context.template:
        escaped_title = markup.escape(event["title"], quote=False)
        return {
            "statusCode": 200,
            "headers": {"Content-Type": "text/html"},
            "body": f"<div>{escaped_title}</div>" + "<span>more</span>",
        }
    if context.saved:
        body = "<p>fixed</p>"
        response = {"statusCode": 200, "headers": {"Content-Type": "text/html"}, "body": body}
        body = event["title"]
        return response
    fallback = (
        {"statusCode": 200, "headers": {"Content-Type": "text/html"}, "body": event["title"]}
        if False
        else {"statusCode": 200, "headers": {"Content-Type": "text/html"}, "body": "<p>fixed</p>"}
    )
    return fallback
