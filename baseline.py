import math
import pandas as pd
def _to_naive(series):
    try:
        series = series.dt.tz_localize(None)
    except (TypeError, ValueError, AttributeError):
        pass
    try:
        return series.astype("datetime64[us]")
    except (TypeError, ValueError):
        return series
def ewma_flags(df, alpha=0.3, z=3.0):
    key = "baseline_template" if "baseline_template" in df.columns else "template"
    if key not in df.columns or len(df) == 0:
        return pd.Series([False] * len(df), index=df.index)
    if "time" in df.columns:
        apache_time = _to_naive(pd.to_datetime(df["time"], format="%d/%b/%Y:%H:%M:%S %z", errors="coerce"))
        hdfs_time = _to_naive(pd.to_datetime(df["time"], format="%y%m%d %H%M%S", errors="coerce"))
        bgl_time = _to_naive(pd.to_datetime(df["time"], format="%Y-%m-%d-%H.%M.%S.%f", errors="coerce"))
        iso_time = _to_naive(pd.to_datetime(df["time"], format="%Y-%m-%d %H:%M:%S", errors="coerce"))
        iso_t_time = _to_naive(pd.to_datetime(df["time"], format="%Y-%m-%dT%H:%M:%S", errors="coerce"))
        fallback_time = _to_naive(pd.to_datetime(df["time"], errors="coerce", format="mixed", utc=True))
        parsed = apache_time.fillna(hdfs_time).fillna(bgl_time).fillna(iso_time).fillna(iso_t_time).fillna(fallback_time)
        period = [int(h) if pd.notna(h) else 12 for h in parsed.dt.hour.fillna(df["hour"] if "hour" in df.columns else 12)]
    elif "hour" in df.columns:
        period = list(df["hour"])
    else:
        period = [0] * len(df)
    counts = {}
    for template, when in zip(df[key], period):
        counts[(template, when)] = counts.get((template, when), 0) + 1
    by_template = {}
    for (template, when), n in counts.items():
        by_template.setdefault(template, []).append((when, n))
    flag_map = {}
    for template, hours in by_template.items():
        mean = None
        var = 0.0
        seen = 0
        for when, n in sorted(hours):
            if seen >= 3 and mean is not None:
                std = math.sqrt(var) if var > 0 else 0.0
                flag_map[(template, when)] = n > mean + z * std and n >= 5 * mean and n >= 10
            else:
                flag_map[(template, when)] = False
            if mean is None:
                mean = float(n)
                var = 0.0
            else:
                delta = float(n) - mean
                mean = mean + alpha * delta
                var = (1 - alpha) * (var + alpha * delta * delta)
            seen += 1
    flags = [flag_map.get((t, when), False) for t, when in zip(df[key], period)]
    return pd.Series(flags, index=df.index)
