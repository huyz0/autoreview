import pymongo as pm
from pymongo import MongoClient

pm.MongoClient("example.com", authMechanism="SCRAM-SHA-256")
MongoClient("example.com", authMechanism="SCRAM-SHA-1")
MongoClient("example.com", authMechanism=selected_mechanism)
MongoClient("mongodb://example.com/?authMechanism=MONGODB-CR")
MongoClient("example.com", **options)
other.MongoClient("example.com", authMechanism="MONGODB-CR")

def MongoClient(*args, **kwargs):
    return object()

MongoClient("example.com", authMechanism="MONGODB-CR")
