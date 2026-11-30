//! Execução de um modelo Isolation Forest treinado no scikit-learn.
//!
//! O treino acontece em Python (`ml/tkv_ml/train.py`), que exporta as árvores
//! em JSON. Aqui o cálculo é reproduzido fielmente:
//!
//! - cada árvore percorre o vetor até uma folha; o comprimento do caminho é
//!   `arestas + c(amostras na folha)`;
//! - pontuação = 2^(−média dos caminhos / c(max_samples)), entre 0 e 1;
//!   quanto MAIOR, mais anômalo (é o oposto de `score_samples` do sklearn);
//! - como no sklearn, os valores são convertidos para `float32` antes da
//!   comparação com os limiares.
//!
//! O arquivo traz amostras de paridade (vetor + pontuação calculada pelo
//! sklearn). Ao carregar, todas são conferidas: se o cálculo aqui divergir,
//! o modelo é recusado.

use std::path::Path;

use serde::Deserialize;

use crate::error::{Error, Result};
use crate::features::{FEATURE_NAMES, FEATURE_VERSION};

const FORMAT: &str = "tkv-isolation-forest";
const PARITY_TOLERANCE: f64 = 1e-9;
use std::f64::consts::EULER_GAMMA;

#[derive(Debug, Deserialize)]
struct Tree {
    left: Vec<i64>,
    right: Vec<i64>,
    feature: Vec<i64>,
    threshold: Vec<f64>,
    n_samples: Vec<f64>,
}

#[derive(Debug, Deserialize)]
struct ParitySample {
    x: Vec<f64>,
    score: f64,
}

#[derive(Debug, Deserialize)]
struct ModelFile {
    format: String,
    feature_version: u32,
    feature_names: Vec<String>,
    max_samples: f64,
    threshold: f64,
    #[serde(default)]
    trained_on: u64,
    trees: Vec<Tree>,
    #[serde(default)]
    parity: Vec<ParitySample>,
}

#[derive(Debug)]
pub struct AnomalyModel {
    trees: Vec<Tree>,
    normalizer: f64,
    /// Pontuações acima deste valor são consideradas anômalas.
    pub threshold: f64,
    pub trained_on: u64,
}

/// Comprimento médio de caminho de uma busca malsucedida em uma árvore
/// binária com `n` elementos (mesma fórmula do sklearn).
fn average_path_length(n: f64) -> f64 {
    if n <= 1.0 {
        0.0
    } else if n <= 2.0 {
        1.0
    } else {
        2.0 * ((n - 1.0).ln() + EULER_GAMMA) - 2.0 * (n - 1.0) / n
    }
}

impl AnomalyModel {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).map_err(|e| Error::io(path, e))?;
        Self::from_json(&text)
    }

    pub fn from_json(text: &str) -> Result<Self> {
        let file: ModelFile = serde_json::from_str(text)?;
        let bad = |msg: String| Err(Error::Model(msg));

        if file.format != FORMAT {
            return bad(format!("formato desconhecido '{}'", file.format));
        }
        if file.feature_version != FEATURE_VERSION {
            return bad(format!(
                "modelo treinado com atributos v{}, este programa usa v{FEATURE_VERSION}",
                file.feature_version
            ));
        }
        if file.feature_names != FEATURE_NAMES {
            return bad("lista de atributos diferente da esperada".into());
        }
        if file.trees.is_empty() || file.max_samples < 2.0 {
            return bad("modelo vazio".into());
        }
        // O arquivo é dado externo: valida índices para nunca entrar em pânico.
        for (t, tree) in file.trees.iter().enumerate() {
            let n = tree.left.len();
            let same_len = [
                tree.right.len(),
                tree.feature.len(),
                tree.threshold.len(),
                tree.n_samples.len(),
            ]
            .iter()
            .all(|&l| l == n);
            if n == 0 || !same_len {
                return bad(format!("árvore {t} malformada"));
            }
            for i in 0..n {
                let (l, r) = (tree.left[i], tree.right[i]);
                let is_leaf = l < 0;
                if !is_leaf {
                    let child_ok = |c: i64| c > i as i64 && (c as usize) < n;
                    let feat_ok =
                        tree.feature[i] >= 0 && (tree.feature[i] as usize) < FEATURE_NAMES.len();
                    if !child_ok(l) || !child_ok(r) || !feat_ok {
                        return bad(format!("árvore {t}, nó {i}: índice inválido"));
                    }
                }
            }
        }

        let model = Self {
            normalizer: file.trees.len() as f64 * average_path_length(file.max_samples),
            trees: file.trees,
            threshold: file.threshold,
            trained_on: file.trained_on,
        };

        if file.parity.is_empty() {
            return bad("arquivo sem amostras de paridade".into());
        }
        for (i, p) in file.parity.iter().enumerate() {
            if p.x.len() != FEATURE_NAMES.len() {
                return bad(format!("amostra de paridade {i} com tamanho errado"));
            }
            let got = model.score(&p.x);
            if (got - p.score).abs() > PARITY_TOLERANCE {
                return bad(format!(
                    "paridade {i}: sklearn {:.12}, Rust {got:.12}",
                    p.score
                ));
            }
        }
        Ok(model)
    }

    pub fn tree_count(&self) -> usize {
        self.trees.len()
    }

    /// Pontuação de anomalia entre 0 e 1 (maior = mais anômalo).
    pub fn score(&self, x: &[f64]) -> f64 {
        let mut total = 0.0;
        for tree in &self.trees {
            let mut node = 0usize;
            let mut depth = 0.0;
            // Índices validados no carregamento: filhos sempre > nó atual,
            // então o laço termina em no máximo `n` passos.
            while tree.left[node] >= 0 {
                let f = tree.feature[node] as usize;
                let v = x[f] as f32 as f64;
                node = if v <= tree.threshold[node] {
                    tree.left[node] as usize
                } else {
                    tree.right[node] as usize
                };
                depth += 1.0;
            }
            total += depth + average_path_length(tree.n_samples[node]);
        }
        2f64.powf(-total / self.normalizer)
    }

    pub fn is_anomalous(&self, x: &[f64]) -> (bool, f64) {
        let s = self.score(x);
        (s > self.threshold, s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Modelo mínimo escrito à mão: 1 árvore, divide no atributo 0 em 0.5.
    fn tiny_model(parity_score: f64) -> String {
        let names: Vec<String> = FEATURE_NAMES.iter().map(|s| format!("\"{s}\"")).collect();
        let x = vec!["0.0"; FEATURE_NAMES.len()].join(",");
        format!(
            r#"{{"format":"{FORMAT}","feature_version":{FEATURE_VERSION},
                "feature_names":[{}],"max_samples":4,"threshold":0.6,"trained_on":4,
                "trees":[{{"left":[1,-1,-1],"right":[2,-1,-1],"feature":[0,-2,-2],
                           "threshold":[0.5,-2,-2],"n_samples":[4,3,1]}}],
                "parity":[{{"x":[{x}],"score":{parity_score}}}]}}"#,
            names.join(",")
        )
    }

    fn expected_left() -> f64 {
        // caminho = 1 aresta + c(3); normalizador = c(4)
        2f64.powf(-(1.0 + average_path_length(3.0)) / average_path_length(4.0))
    }

    #[test]
    fn scores_hand_built_tree() {
        let m = AnomalyModel::from_json(&tiny_model(expected_left())).unwrap();
        let mut x = vec![0.0; FEATURE_NAMES.len()];
        assert!((m.score(&x) - expected_left()).abs() < 1e-15);
        x[0] = 1.0; // vai para a folha com 1 amostra: caminho curto = mais anômalo
        assert!(m.score(&x) > expected_left());
    }

    #[test]
    fn rejects_parity_mismatch() {
        assert!(AnomalyModel::from_json(&tiny_model(0.123)).is_err());
    }

    #[test]
    fn rejects_malformed_trees() {
        let json = tiny_model(expected_left()).replace(r#""left":[1,-1,-1]"#, r#""left":[7,-1,-1]"#);
        assert!(AnomalyModel::from_json(&json).is_err());
        let json = tiny_model(expected_left()).replace(r#""feature":[0,"#, r#""feature":[99,"#);
        assert!(AnomalyModel::from_json(&json).is_err());
    }

    #[test]
    fn path_length_matches_sklearn_formula() {
        assert_eq!(average_path_length(1.0), 0.0);
        assert_eq!(average_path_length(2.0), 1.0);
        // valor de referência: sklearn _average_path_length([256])
        assert!((average_path_length(256.0) - 10.244_770_920_116_851).abs() < 1e-9);
    }
}
