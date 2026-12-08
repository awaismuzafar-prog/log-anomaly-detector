from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer
try:
    from threadpoolctl import threadpool_limits
except Exception:
    import contextlib
    def threadpool_limits(n):
        return contextlib.nullcontext()
def text_flags(df, contamination=0.05):
    texts = df["message"].fillna("").astype(str).tolist()
    vectorizer = TfidfVectorizer(max_features=200, stop_words="english")
    try:
        X = vectorizer.fit_transform(texts)
    except ValueError:
        return [False] * len(df)
    if X.shape[1] == 0:
        return [False] * len(df)
    model = IsolationForest(contamination=contamination, random_state=42)
    with threadpool_limits(1):
        preds = model.fit_predict(X.toarray())
    return list(preds == -1)
