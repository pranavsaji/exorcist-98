import os

# Read configuration from the environment. Never log secret values.
DATABASE_URL = os.environ["DATABASE_URL"]
SECRET_KEY = os.environ["SECRET_KEY"]
DEBUG = os.environ.get("DEBUG", "0") == "1"


def masked(v: str) -> str:
    return v[:3] + "***" if v else ""
