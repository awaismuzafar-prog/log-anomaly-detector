from features import BIG_SIZE
def _add_rule(df, mask, rule, severity):
    df.loc[mask, "sec_rules"] = df.loc[mask, "sec_rules"].apply(lambda old: old + ", " + rule if old else rule)
    first = mask & (df["sec_rule"] == "")
    df.loc[first, "sec_rule"] = rule
    df.loc[first, "sec_severity"] = severity
    rank = {"": 0, "medium": 1, "high": 2, "critical": 3}
    stronger = mask & (df["sec_severity"].map(rank) < rank[severity])
    df.loc[stronger, "sec_severity"] = severity
    return df
def security_flags(df, big_size=BIG_SIZE):
    df = df.copy()
    df["sec_rule"] = ""
    df["sec_severity"] = ""
    df["sec_rules"] = ""
    fails = df[df["is_fail"] == 1]
    brute_pairs = set(fails[fails["ip_3h_fails"] >= 5].set_index(["ip", "hour"]).index.tolist())
    mask = df.apply(lambda r: (r["ip"], r["hour"]) in brute_pairs and r["is_fail"] == 1, axis=1)
    df = _add_rule(df, mask, "brute-force T1110.001", "high")
    stuffing = fails.groupby(["ip", "hour"]).agg(fails=("is_fail", "size"), paths=("path", "nunique"))
    stuffing_pairs = set(stuffing[(stuffing["fails"] >= 10) & (stuffing["paths"] >= 3)].index.tolist())
    mask = df.apply(lambda r: (r["ip"], r["hour"]) in stuffing_pairs and r["is_fail"] == 1, axis=1)
    df = _add_rule(df, mask, "credential-stuffing T1110.004", "high")
    spray = fails.groupby(["hour", "path"])["ip"].nunique()
    spray_pairs = set(spray[spray >= 5].index.tolist())
    mask = df.apply(lambda r: (r["hour"], r["path"]) in spray_pairs and r["is_fail"] == 1, axis=1)
    df = _add_rule(df, mask, "password-spray T1110.003", "high")
    success = df[(df["status"] == 200) & df.apply(lambda r: (r["ip"], r["hour"]) in brute_pairs, axis=1)]
    df = _add_rule(df, df.index.isin(success.index), "success-after-burst T1078", "critical")
    rare = df["hour"].isin([0, 1, 2, 3, 4]) & (df["status"] >= 400)
    df = _add_rule(df, rare, "rare-hour-error", "medium")
    big = df["size"] > big_size
    df = _add_rule(df, big, "big-download T1048", "high")
    df["sec_flag"] = df["sec_rule"] != ""
    return df
