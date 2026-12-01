import MySQLdb
import mysql.connector
import psycopg2
import pymysql
from sqlalchemy import create_engine, select, table, column, text


mysql_cursor = mysql.connector.connect().cursor()
engine = create_engine("sqlite://")
items = table("items", column("id"))


def helper(event, context):
    mysql_cursor.execute(event["sql"])


def handle(event, context):
    value = event["value"]
    sql = "SELECT name FROM items WHERE id = %s"
    mysql_cursor.execute(params=(value,), operation=sql)
    MySQLdb.connect().cursor().execute(query=sql, args=(value,))
    with pymysql.connect().cursor() as cursor:
        cursor.execute(args=(value,), query=sql)
    with psycopg2.connect().cursor() as postgres:
        postgres.executemany(sql, [(value,)])
    with engine.begin() as transaction:
        fixed = text("SELECT name FROM items WHERE id = :id")
        transaction.execute(fixed.bindparams(id=value))
        transaction.execute(parameters={"id": value}, statement=fixed)
        transaction.execute(select(items).where(items.c.id == value))
    executor = context.executor
    executor.execute(event["sql"])
    replaced = mysql.connector.connect().cursor()
    replaced = context.executor
    replaced.execute(event["sql"])
