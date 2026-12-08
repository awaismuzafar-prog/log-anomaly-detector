import pandas as pd
\
from baseline import ewma_flags
\
\
def test_ewma_returns_series():
    df = pd.DataFrame(\
        {"template": ["a", "a", "a", "b"], "hour": [10, 10, 10, 10]}\
    )
    out = ewma_flags(df)
    assert len(out) == 4
    assert out.dtype == bool
