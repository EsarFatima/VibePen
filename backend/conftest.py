import os

os.environ["DATABASE_URL"] = "sqlite://"
os.environ.setdefault("VIBEPEN_ALLOW_LOCAL_SANDBOX", "true")
