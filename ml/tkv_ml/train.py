"""Treino do modelo de anomalias (Isolation Forest) do TKV.

Fluxo:
    1. Rust gera os atributos:   tkv features C:\\Windows\\System32 -o data\\limpos.csv
    2. Este script treina e exporta:
           python -m tkv_ml.train data\\limpos.csv ..\\models\\anomaly_v1.json
    3. O scanner em Rust carrega o JSON e confere as amostras de paridade.

O modelo aprende como são executáveis LEGÍTIMOS e aponta o que foge do
padrão. Não precisa de amostras de malware (que não devem ficar no PC).
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.model_selection import train_test_split

FORMAT = "tkv-isolation-forest"
FEATURE_VERSION = 1
FEATURE_NAMES = [
    "size_log",
    "entropy",
    "num_sections",
    "max_section_entropy",
    "min_section_entropy",
    "mean_section_entropy",
    "num_exec_sections",
    "num_wx_sections",
    "max_exec_virtual_raw_ratio",
    "num_imported_dlls",
    "num_imported_functions",
    "num_suspicious_imports",
    "is_dll",
    "is_64",
    "is_dotnet",
    "has_certificate",
    "entry_in_exec_section",
    "entry_in_last_section",
    "has_packer_section",
    "timestamp_zero",
]
EULER_GAMMA = 0.5772156649015329


def load_dataset(paths: list[Path]) -> pd.DataFrame:
    frames = [pd.read_csv(p) for p in paths]
    df = pd.concat(frames, ignore_index=True).drop_duplicates(subset="sha256")
    missing = [c for c in FEATURE_NAMES if c not in df.columns]
    if missing:
        raise SystemExit(f"colunas ausentes no CSV: {missing} (gere de novo com 'tkv features')")
    return df


def export_model(model: IsolationForest, threshold: float, trained_on: int) -> dict:
    """Converte o modelo do sklearn para o formato lido pelo Rust.

    Detalhe importante: cada árvore pode receber as colunas em ordem própria
    (estimators_features_). Os índices são traduzidos para a ordem global.
    """
    trees = []
    for est, feats in zip(model.estimators_, model.estimators_features_):
        t = est.tree_
        leaf = t.children_left == -1
        global_feature = np.where(leaf, -2, np.asarray(feats)[np.maximum(t.feature, 0)])
        trees.append(
            {
                "left": t.children_left.astype(int).tolist(),
                "right": t.children_right.astype(int).tolist(),
                "feature": global_feature.astype(int).tolist(),
                "threshold": t.threshold.astype(float).tolist(),
                "n_samples": t.n_node_samples.astype(float).tolist(),
            }
        )
    return {
        "format": FORMAT,
        "feature_version": FEATURE_VERSION,
        "feature_names": FEATURE_NAMES,
        "max_samples": float(model.max_samples_),
        "threshold": float(threshold),
        "trained_on": int(trained_on),
        "trees": trees,
    }


def _c(n: float) -> float:
    if n <= 1:
        return 0.0
    if n <= 2:
        return 1.0
    return 2.0 * (math.log(n - 1.0) + EULER_GAMMA) - 2.0 * (n - 1.0) / n


def score_exported(exported: dict, x: np.ndarray) -> float:
    """Reimplementação independente (igual à do Rust) para validar a exportação."""
    total = 0.0
    for t in exported["trees"]:
        node, depth = 0, 0
        while t["left"][node] >= 0:
            v = float(np.float32(x[t["feature"][node]]))
            node = t["left"][node] if v <= t["threshold"][node] else t["right"][node]
            depth += 1
        total += depth + _c(t["n_samples"][node])
    normalizer = len(exported["trees"]) * _c(exported["max_samples"])
    return 2.0 ** (-total / normalizer)


def train(
    csv_paths: list[Path],
    out_path: Path,
    target_fp: float = 0.005,
    n_estimators: int = 100,
    seed: int = 42,
) -> dict:
    df = load_dataset(csv_paths)
    X = df[FEATURE_NAMES].to_numpy(dtype=np.float64)
    X_train, X_test = train_test_split(X, test_size=0.2, random_state=seed)

    model = IsolationForest(
        n_estimators=n_estimators, max_samples=256, contamination="auto", random_state=seed
    )
    model.fit(X_train)

    # Pontuação de anomalia (maior = mais anômalo) = -score_samples.
    s_train = -model.score_samples(X_train)
    s_test = -model.score_samples(X_test)
    threshold = float(np.quantile(s_train, 1.0 - target_fp))
    fp_test = float(np.mean(s_test > threshold))

    exported = export_model(model, threshold, len(X_train))

    # Paridade: amostras variadas, incluindo as mais anômalas do teste.
    idx = np.unique(np.concatenate([np.argsort(-s_test)[:10], np.arange(min(40, len(X_test)))]))
    parity = []
    for i in idx:
        ours = score_exported(exported, X_test[i])
        if abs(ours - s_test[i]) > 1e-9:
            raise SystemExit(f"exportação divergente na amostra {i}: sklearn {s_test[i]}, export {ours}")
        parity.append({"x": X_test[i].tolist(), "score": float(s_test[i])})
    exported["parity"] = parity

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(exported, separators=(",", ":")), encoding="utf-8")

    report = {
        "amostras_unicas": len(df),
        "treino": len(X_train),
        "teste": len(X_test),
        "limiar": round(threshold, 6),
        "fp_alvo": target_fp,
        "fp_teste": round(fp_test, 5),
        "arquivo": str(out_path),
        "tamanho_kb": round(out_path.stat().st_size / 1024, 1),
    }
    return report


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("csv", nargs="+", type=Path, help="CSV(s) gerados por 'tkv features'")
    p.add_argument("output", type=Path, help="arquivo JSON do modelo")
    p.add_argument("--fp", type=float, default=0.005, help="taxa de falsos positivos alvo (padrão 0.5%%)")
    p.add_argument("--trees", type=int, default=100)
    args = p.parse_args(argv)
    report = train(args.csv, args.output, target_fp=args.fp, n_estimators=args.trees)
    for k, v in report.items():
        print(f"{k:>15}: {v}")


if __name__ == "__main__":
    sys.exit(main())
