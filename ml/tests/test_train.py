import json

import numpy as np
import pandas as pd

from tkv_ml.train import FEATURE_NAMES, score_exported, train


def _fake_csv(path, n=600, seed=0):
    rng = np.random.default_rng(seed)
    data = {name: rng.normal(5, 1, n) for name in FEATURE_NAMES}
    df = pd.DataFrame(data)
    df.insert(0, "sha256", [f"{i:064x}" for i in range(n)])
    df.insert(0, "path", [f"C:\\x\\{i}.exe" for i in range(n)])
    df.to_csv(path, index=False)


def test_export_matches_sklearn_exactly(tmp_path):
    csv = tmp_path / "f.csv"
    out = tmp_path / "m.json"
    _fake_csv(csv)
    report = train([csv], out, n_estimators=20)

    model = json.loads(out.read_text(encoding="utf-8"))
    assert model["format"] == "tkv-isolation-forest"
    assert model["feature_names"] == FEATURE_NAMES
    assert len(model["trees"]) == 20
    assert model["parity"], "deve conter amostras de paridade"
    for p in model["parity"]:
        assert abs(score_exported(model, np.array(p["x"])) - p["score"]) < 1e-9
    # Taxa de falsos positivos no teste deve ficar perto do alvo (0,5%).
    assert report["fp_teste"] <= 0.03


def test_outlier_scores_higher(tmp_path):
    csv = tmp_path / "f.csv"
    out = tmp_path / "m.json"
    _fake_csv(csv)
    train([csv], out, n_estimators=50)
    model = json.loads(out.read_text(encoding="utf-8"))
    normal = np.full(len(FEATURE_NAMES), 5.0)
    outlier = np.full(len(FEATURE_NAMES), 50.0)
    assert score_exported(model, outlier) > model["threshold"] > score_exported(model, normal)
