import mysql.connector


cursor = mysql.connector.connect().cursor()


def handle(event, context):
    name = event["name"]
    cursor.execute(f"SELECT id FROM items WHERE name = '{name}'")
