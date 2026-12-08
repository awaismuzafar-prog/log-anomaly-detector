import math
import pandas as pd
def ewma_flags(df, alpha=0.3, z=3.0):
    if "template" not in df.columns or len(df) == 0:
        return pd.Series([False] * len(df), index=df.index)
    counts = df.groupby(["template", "hour"]).size().to_dict()
    by_template = {}
    for (template, hour), n in sorted(counts.items()):
        by_template.setdefault(template, []).append((hour, int(n)))
    flag_map = {}
    for template, hours in by_template.items():
        previous = []
        for hour, n in hours:
            if len(previous) >= 3:
                mean = sum(previous) / len(previous)
                var = sum((x - mean) ** 2 for x in previous) / len(previous)
                limit = max(mean + z * math.sqrt(var), 5 * mean, 5)
                flag_map[(template, hour)] = n > limit and n >= 5
            else:
                flag_map[(template, hour)] = False
            previous.append(n)
    flags = [flag_map.get((t, h), False) for t, h in zip(df["template"], df["hour"])]
    return pd.Series(flags, index=df.index)
