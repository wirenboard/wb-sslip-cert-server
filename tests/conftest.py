import os
import sys
import tempfile

# main.py reads its settings and opens the database at import time.
os.environ.setdefault("EMAIL", "test@example.com")
os.environ.setdefault("DOMAIN_SUFFIX", "ip.example.com")
os.environ.setdefault("CA_ORDER", "letsencrypt")
os.environ.setdefault("LOG_LEVEL", "INFO")
os.environ.setdefault("DB_FILE_NAME", os.path.join(tempfile.mkdtemp(), "test.db"))

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
