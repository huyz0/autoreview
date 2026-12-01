import mysql.connector as mysql
import psycopg2 as pg
import pymssql
from psycopg import connect as connect_postgres
from pymysql import connect as connect_mysql
from sqlalchemy import create_engine, text


connection = mysql.connect()
mysql_cursor = connection.cursor()
engine = create_engine("sqlite://")


def handle(event, context):
    value = event["value"]
    sql = f"SELECT name FROM items WHERE id = {value}"
    mysql_cursor.execute(operation=sql)  # report
    with pg.connect() as postgres:
        with postgres.cursor() as cursor:
            cursor.executemany(sql, [])  # report
    connect_postgres().execute(query=sql)  # report
    sql_server = pymssql.connect().cursor()
    sql_server.execute(operation=sql)  # report
    try:
        with connect_mysql().cursor() as py_mysql:
            py_mysql.execute(query=sql)  # report
    except Exception:
        return None
    else:
        with engine.begin() as transaction:
            transaction.exec_driver_sql(statement=sql)  # report
    with engine.connect() as connected:
        statement = text(sql + " AND item = :item").bindparams(item=value)
        connected.execute(statement)  # report
        connected.execute(parameters={}, statement=f"SELECT {value}")  # report
    candidate = sql
    try:
        context.prepare()
        candidate = "SELECT name FROM items"
    except LookupError as error:
        mysql_cursor.execute(candidate)  # report
        return str(error)
    else:
        mysql_cursor.execute(candidate)
    mysql_cursor.execute(candidate)
