import logging
import warnings
import numpy as np
from sklearn.neural_network import MLPRegressor
from sklearn.preprocessing import StandardScaler
try:
    from threadpoolctl import threadpool_limits
except Exception:
    import contextlib
    def threadpool_limits(n):
        return contextlib.nullcontext()
AUTO_FEATURES = ["hour", "status", "size_log", "path_len", "is_admin", "ip_fails", "msg_len", "has_error_word"]
def auto_result(df, contamination=0.05):
    n = len(df)
    if n < 20:
        logging.warning("autoencoder skipped, only %s rows, need at least 20", n)
        return [False] * n, [0.0] * n
    feats = df[AUTO_FEATURES].to_numpy(dtype=float)
    feats = np.nan_to_num(feats, nan=0.0, posinf=0.0, neginf=0.0)
    scaler = StandardScaler()
    scaled = scaler.fit_transform(feats)
    model = MLPRegressor(hidden_layer_sizes=(4, 2, 4), max_iter=200, random_state=42, early_stopping=False)
    with threadpool_limits(1):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            model.fit(scaled, scaled)
        rebuilt = model.predict(scaled)
    errors = np.mean((scaled - rebuilt) ** 2, axis=1)
    threshold = float(np.percentile(errors, 100 * (1 - contamination)))
    flags = [bool(x) for x in errors >= threshold]
    return flags, [float(e) for e in errors]
def auto_flags(df, contamination=0.05):
    flags, _ = auto_result(df, contamination)
    return flags
def auto_scores(df, contamination=0.05):
    _, errors = auto_result(df, contamination)
    return errors
