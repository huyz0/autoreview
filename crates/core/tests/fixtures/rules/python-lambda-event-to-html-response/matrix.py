from html import escape as escape_text

HTML = "TEXT/HTML; charset=utf-8"


def handle(event, context):
    if context.cached:
        body = f"<p>{event['title']}</p>"
        headers = {"content-TYPE": HTML}
        response = {
            "statusCode": 200,
            "headers": headers,
            "body": body,  # report
        }
        body = "different value"
        alias = response
        return alias
    if context.script:
        return {
            "statusCode": 200,
            "headers": {"content-type": HTML},
            "body": f"<script>let title = {escape_text(event['title'])};</script>",  # report
        }
    if context.link:
        return {
            "statusCode": 200,
            "multiValueHeaders": {"content-type": ["text/html"]},
            "body": f'<a href="{escape_text(event["link"])}">View</a>',  # report
        }
    if context.construct:
        return dict(
            statusCode=200,
            headers={"Content-Type": "text/html"},
            body=(event["body"]),  # report
        )
    return (
        {
            "statusCode": 200,
            "headers": {"Content-Type": "application/xhtml+xml"},
            "body": event["live"],  # report
        }
        if context.live
        else {
            "statusCode": 200,
            "headers": {"Content-Type": "text/plain"},
            "body": event["data"],
        }
    )
