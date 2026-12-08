from features import BIG_SIZE
def security_flags(df, big_size=BIG_SIZE):
    df = df.copy()
    df["sec_rule"] = ""
    df["sec_severity"] = ""
    fails = df[df["is_fail"] == 1]
    brute_pairs = set(fails[fails["ip_3h_fails"] >= 5].set_index(["ip", "hour"]).index.tolist())
    mask = df.apply(lambda r: (r["ip"], r["hour"]) in brute_pairs and r["is_fail"] == 1, axis=1)
    df.loc[mask, "sec_rule"] = "brute-force T1110.001"
    df.loc[mask, "sec_severity"] = "high"
    stuffing = fails.groupby(["ip", "hour"]).agg(fails=("is_fail", "size"), paths=("path", "nunique"))
    stuffing_pairs = set(stuffing[(stuffing["fails"] >= 10) & (stuffing["paths"] >= 3)].index.tolist())
    mask = df.apply(lambda r: (r["ip"], r["hour"]) in stuffing_pairs and r["is_fail"] == 1, axis=1)
    df.loc[mask, "sec_rule"] = "credential-stuffing T1110.004"
    df.loc[mask, "sec_severity"] = "high"
    spray = fails.groupby(["hour", "path"])["ip"].nunique()
    spray_pairs = set(spray[spray >= 5].index.tolist())
    mask = df.apply(lambda r: (r["hour"], r["path"]) in spray_pairs and r["is_fail"] == 1 and r["sec_rule"] == "", axis=1)
    df.loc[mask, "sec_rule"] = "password-spray T1110.003"
    df.loc[mask, "sec_severity"] = "high"
    success = df[(df["status"] == 200) & df.apply(lambda r: (r["ip"], r["hour"]) in brute_pairs, axis=1)]
    df.loc[success.index, "sec_rule"] = "success-after-burst T1078"
    df.loc[success.index, "sec_severity"] = "critical"
    rare = df["hour"].isin([0, 1, 2, 3, 4]) & (df["status"] >= 400)
    df.loc[rare & (df["sec_rule"] == ""), "sec_rule"] = "rare-hour-error"
    df.loc[rare & (df["sec_severity"] == ""), "sec_severity"] = "medium"
    big = df["size"] > big_size
    df.loc[big & (df["sec_rule"] == ""), "sec_rule"] = "big-download T1048"
    df.loc[big & (df["sec_severity"] == ""), "sec_severity"] = "high"
    df["sec_flag"] = df["sec_rule"] != ""
    return df
