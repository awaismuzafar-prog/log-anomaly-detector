from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer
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
    preds = model.fit_predict(X.toarray())
    return list(preds == -1)
