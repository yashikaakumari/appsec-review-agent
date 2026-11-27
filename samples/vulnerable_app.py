"""Intentionally insecure code used to demo the scanner. Do not deploy."""
import hashlib
import os
import pickle
import sqlite3

import requests

API_KEY = "demo-not-a-real-key-12345"


def find_user(name):
    cursor = sqlite3.connect("demo.db").cursor()
    cursor.execute("SELECT * FROM users WHERE name = '" + name + "'")
    return cursor.fetchall()


def ping(host):
    os.system("ping -c 1 " + host)


def load_session(data):
    return pickle.loads(data)


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def fetch(url):
    return requests.get(url, verify=False)


def calculate(expression):
    return eval(expression)
