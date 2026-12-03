
import sys
from importlib.metadata import version

import flask
import requests
import cryptography
import pydantic
import pytest

print("\nSENTINELLS ENVIRONMENT CHECK")
print("----------------------------")

print("Python:", sys.version.split()[0])
print("Flask:", version("flask"))
print("Requests:", version("requests"))
print("Cryptography:", version("cryptography"))
print("Pydantic:", version("pydantic"))
print("Pytest:", version("pytest"))

print("----------------------------")
print("All essential dependencies imported successfully!")
