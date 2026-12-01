import boto3
from boto3.dynamodb.conditions import Attr, Key

client = boto3.client("dynamodb")
table = boto3.resource("dynamodb").Table("items")


def helper(event, context):
    table.scan(FilterExpression=event["filter"])


def handle(event, context):
    value = event["value"]
    table.scan(FilterExpression="id = :value", ExpressionAttributeValues={":value": value})
    client.query(
        KeyConditionExpression="id = :key",
        ExpressionAttributeNames={"#key": "id"},
        ExpressionAttributeValues={":key": {"S": value}},
    )
    table.query(KeyConditionExpression=Key("id").eq(value))
    table.scan(FilterExpression=Attr("id").begins_with(value) & Attr("other").ne(event["other"]))
    condition = {"ComparisonOperator": "EQ", "AttributeValueList": [value]}
    fixed = {"name": condition}
    client.query(QueryFilter=fixed)
    client.query(KeyConditions={"id": {"ComparisonOperator": "EQ", "AttributeValueList": [{"S": value}]}})
    table.scan(ScanFilter={"name": {"ComparisonOperator": "EQ", "AttributeValueList": [value]}})
    context.database.scan(FilterExpression=event["filter"])
    boto3.client("s3").scan(FilterExpression=event["filter"])
