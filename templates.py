import re
IP_RE = re.compile(r"\d+\.\d+\.\d+\.\d+")
NUM_RE = re.compile(r"\d+")
HEX_RE = re.compile(r"\b[0-9a-f]{8,}\b")
BLOCK_RE = re.compile(r"blk_-?\d+")
def mask(text):
    text = IP_RE.sub("<IP>", text)
    text = BLOCK_RE.sub("<BLOCK>", text)
    text = HEX_RE.sub("<HEX>", text)
    text = NUM_RE.sub("<NUM>", text)
    return text
def get_template(text):
    return mask(text)
def template_counts(df):
    df = df.copy()
    sources = df["source"].tolist() if "source" in df.columns else [""] * len(df)
    messages = df["message"].fillna("").tolist() if "message" in df.columns else df["path"].fillna("").tolist()
    paths = df["path"].fillna("").tolist() if "path" in df.columns else messages
    statuses = df["status"].astype(str).tolist() if "status" in df.columns else [""] * len(df)
    templates = []
    for source, message, path, status in zip(sources, messages, paths, statuses):
        if source in ("hdfs", "bgl"):
            templates.append(get_template(str(message)))
        else:
            templates.append(get_template(str(path)) + " " + str(status))
    df["template"] = templates
    df["baseline_template"] = [get_template(str(message)) if source == "hdfs" else get_template(str(path)) + " " + str(status) for source, message, path, status in zip(sources, messages, paths, statuses)]
    counts = df["template"].value_counts()
    df["template_count"] = df["template"].map(counts)
    rare = max(5, len(df) // 200)
    df["template_rare"] = df["template_count"] <= rare
    return df
