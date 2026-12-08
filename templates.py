import re
IP_RE = re.compile(r"\d+\.\d+\.\d+\.\d+")
NUM_RE = re.compile(r"\b\d+\b")
HEX_RE = re.compile(r"\b[0-9a-f]{8,}\b")
BLOCK_RE = re.compile(r"blk_-?\d+")
def mask(text):
    text = IP_RE.sub("<IP>", text)
    text = BLOCK_RE.sub("<BLOCK>", text)
    text = HEX_RE.sub("<HEX>", text)
    text = re.sub(r"\S*\d\S*", "<ID>", text)
    text = NUM_RE.sub("<NUM>", text)
    return text
def get_template(text):
    return mask(text)
def template_counts(df):
    df = df.copy()
    texts = df["message"].fillna("") if "message" in df.columns else df["path"]
    if "source" in df.columns and (df["source"] == "hdfs").any():
        df["template"] = texts.apply(get_template)
    else:
        df["template"] = df["path"].apply(get_template) + " " + df["status"].astype(str)
    counts = df["template"].value_counts()
    df["template_count"] = df["template"].map(counts)
    df["template_rare"] = df["template_count"] <= 5
    return df
