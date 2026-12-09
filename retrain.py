import json
import os
from datetime import datetime
from pathlib import Path
import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.model_selection import train_test_split
from config import BASE_DIR, CONTAMINATION
from detector import MODEL_FEATURES, parse_log
from features import add_features
from parsers import detect_format
def _contamination():
    try:
        import database
        return database.get_model_settings()["contamination"]
    except Exception:
        return CONTAMINATION
def training_sources():
    sources = []
    for folder in ["sample_logs", "data"]:
        for path in sorted((BASE_DIR / folder).glob("*.log*")):
            sources.append(path)
    return sources
def _verify_model_file(path):
    models_dir = BASE_DIR / "models"
    try:
        resolved = Path(path).resolve()
    except Exception:
        return False
    if models_dir.resolve() not in resolved.parents and resolved.parent != models_dir.resolve():
        return False
    try:
        owner = resolved.stat().st_uid
        if hasattr(os, "getuid") and owner != os.getuid():
            return False
        size = resolved.stat().st_size
        if size < 100 or size > 200 * 1024 * 1024:
            resolved.unlink(missing_ok=True)
            return False
        joblib.load(resolved)
        return True
    except Exception:
        try:
            resolved.unlink(missing_ok=True)
        except Exception:
            pass
        return False
def _next_version(models_dir, fmt):
    versions = []
    for path in models_dir.glob(f"model_{fmt}_v*.joblib"):
        try:
            versions.append(int(path.stem.split("_v")[1]))
        except (IndexError, ValueError):
            continue
    return max(versions, default=0) + 1
def retrain_model(source=None):
    if source:
        sources = [Path(source)]
    else:
        sources = training_sources()
    models_dir = BASE_DIR / "models"
    models_dir.mkdir(exist_ok=True)
    metas = []
    for path in sources:
        try:
            df = parse_log(path)
        except Exception:
            continue
        if len(df) == 0:
            continue
        fmt, _ = detect_format(path)
        df = add_features(df)
        from detector import rule_flags
        df = rule_flags(df)
        df = df[~df["rule_flag"]].copy()
        if len(df) < 20:
            continue
        feats = df[MODEL_FEATURES]
        train, test = train_test_split(feats, test_size=0.2, random_state=42)
        model = IsolationForest(contamination=_contamination(), random_state=42)
        model.fit(train)
        test_preds = model.predict(test)
        test_flag_rate = float((test_preds == -1).mean())
        if test_flag_rate > 0.5 or test_flag_rate < 0.001:
            continue
        version = _next_version(models_dir, fmt)
        out = models_dir / f"model_{fmt}_v{version}.joblib"
        joblib.dump(model, out)
        if not _verify_model_file(out):
            continue
        meta = {"version": version, "format": fmt, "file": str(out), "trained_on": str(path), "lines": int(len(df)), "train_lines": int(len(train)), "test_lines": int(len(test)), "test_flag_rate": test_flag_rate, "features": MODEL_FEATURES, "trained_at": datetime.now().isoformat()}
        with open(models_dir / f"model_{fmt}_v{version}.json", "w", encoding="utf-8") as f:
            json.dump(meta, f, indent=2)
        print(f"Saved {out} trained on {len(df)} lines.")
        metas.append(meta)
    if not metas:
        raise ValueError("No log data found to train on.")
    return {"models": metas}
if __name__ == "__main__":
    retrain_model()
