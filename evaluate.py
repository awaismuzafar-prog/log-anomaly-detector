import sys
import pandas as pd
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score
from detector import check_df, parse_log
def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "data/HDFS_2k.log"
    df = parse_log(path)
    df = check_df(df)
    pred = df["anomaly"].astype(int)
    print(f"Total lines: {len(df)}")
    print(f"Flagged lines: {int(pred.sum())}")
    for name in ["rule_flag", "model_flag", "text_flag", "sec_flag", "baseline_flag", "auto_flag"]:
        print(f"{name}: {int(df[name].sum())}")
    if "level" not in df.columns:
        print("No true labels in this file, so precision and recall are not shown.")
        return
    source = df["source"].iloc[0] if "source" in df.columns and len(df) else ""
    if source == "bgl":
        true = df["level"].isin(["WARNING", "ERROR", "FATAL", "SEVERE"]).astype(int)
    elif source == "hdfs":
        true = df["level"].isin(["WARN", "ERROR", "FATAL"]).astype(int)
    else:
        true = (df["level"] == "WARN").astype(int)
    print(f"True anomaly lines: {int(true.sum())}")
    print(f"Precision: {precision_score(true, pred, zero_division=0):.3f}")
    print(f"Recall: {recall_score(true, pred, zero_division=0):.3f}")
    print(f"F1: {f1_score(true, pred, zero_division=0):.3f}")
    print("Confusion matrix, rows true, cols predicted:")
    print(confusion_matrix(true, pred))
    for name in ["rule_flag", "model_flag", "text_flag", "sec_flag", "baseline_flag", "auto_flag"]:
        p = df[name].astype(int)
        print(f"{name}: precision {precision_score(true, p, zero_division=0):.3f}, recall {recall_score(true, p, zero_division=0):.3f}, f1 {f1_score(true, p, zero_division=0):.3f}")
if __name__ == "__main__":
    main()
