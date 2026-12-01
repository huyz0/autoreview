from boto3 import resource

table = resource("dynamodb").Table("items")


def handle(event, context):
    table.query(QueryFilter=event["filter"])
