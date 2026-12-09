import os
import tempfile
from pathlib import Path
os.environ["LOG_DB_PATH"] = os.path.join(tempfile.mkdtemp(prefix="lad_test_"), "test.db")
os.environ.setdefault("API_KEY", "testkey123")
def _clear_saved_models():
    models_dir = Path(__file__).resolve().parent.parent / "models"
    if models_dir.exists():
        for path in list(models_dir.glob("model_*.joblib")) + list(models_dir.glob("model_*.json")):
            try:
                path.unlink()
            except OSError:
                pass
_clear_saved_models()
