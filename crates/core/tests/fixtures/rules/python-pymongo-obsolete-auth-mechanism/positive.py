import pymongo as pm
from pymongo import MongoClient
from pymongo import MongoClient as Client

stable_client = Client

pm.MongoClient("example.com", authMechanism="MONGODB-CR")
MongoClient("example.com", authMechanism='MONGODB-CR')
Client("example.com", authMechanism="MONGODB-CR")
stable_client("example.com", authMechanism="MONGODB-CR")
