import os
import tempfile
os.environ["LOG_DB_PATH"] = os.path.join(tempfile.mkdtemp(prefix="lad_test_"), "test.db")
