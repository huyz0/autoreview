import boto3 as aws
from boto3.dynamodb.conditions import Attr, Key
from boto3.session import Session

client = aws.client(service_name="dynamodb")
table = Session().resource("dynamodb").Table("items")


def handle(event, context):
    client.query(QueryFilter=event["filter"])  # report
    table.scan(ScanFilter=event["filter"])  # report
    table.scan(FilterExpression=f"id = {event['value']}")  # report
    table.query(KeyConditionExpression=event["condition"])  # report
    table.query(KeyConditions={event["field"]: {"ComparisonOperator": "EQ"}})  # report
    table.scan(ExpressionAttributeNames={"#f": event["field"]}, FilterExpression="#f = :v")  # report
    table.scan(ScanFilter={"id": {"ComparisonOperator": event["op"], "AttributeValueList": ["x"]}})  # report
    table.scan(ScanFilter={**event["filter"]})  # report
    table.scan(FilterExpression=Attr(event["field"]).eq(event["value"]))  # report
    table.query(KeyConditionExpression=Key("id").eq(Attr(event["other_field"])))  # report
    selected = {"id": {"ComparisonOperator": "EQ", "AttributeValueList": ["x"]}}
    selected[event["field"]] = {"ComparisonOperator": "NULL"}
    table.scan(ScanFilter=selected)  # report
