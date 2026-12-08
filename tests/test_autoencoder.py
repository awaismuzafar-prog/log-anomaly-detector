from autoencoder import auto_flags, auto_result, auto_scores
from detector import check_df, parse_log
from features import add_features
def test_auto_flags_length_and_type():
    df = add_features(parse_log("sample_logs/access.log"))
    flags, errors = auto_result(df)
    assert len(flags) == 1000
    assert len(errors) == 1000
    assert all(isinstance(f, bool) for f in flags)
    assert sum(flags) == 50
    assert all(e >= 0 for e in errors)
def test_auto_scores_flag_top_errors():
    df = add_features(parse_log("sample_logs/access.log"))
    errors = auto_scores(df)
    flags = auto_flags(df)
    top = sorted(range(len(errors)), key=lambda i: errors[i], reverse=True)[:50]
    assert all(flags[i] for i in top)
def test_check_df_has_auto_flag_and_models():
    df = check_df(parse_log("sample_logs/access.log"))
    assert "auto_flag" in df.columns
    assert "models" in df.columns
    assert int(df["auto_flag"].sum()) == 50
    auto_rows = df[df["auto_flag"]]
    assert all("Autoencoder" in str(m) for m in auto_rows["models"])
    assert int(df["anomaly"].sum()) >= int(df["auto_flag"].sum())
def test_auto_small_input_returns_no_flags():
    df = add_features(parse_log("sample_logs/access.log")).head(5)
    assert auto_flags(df) == [False] * 5
