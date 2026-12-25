"""The library needs ENVIRONMENT; tests that care set their own."""

import os

os.environ.setdefault("ENVIRONMENT", "development")
