use std::sync::OnceLock;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// 加点専用の検知スパン（正規表現や辞書の検知を解除する権限を一切持たない）
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetectedSpan {
    pub start: usize,
    pub end: usize,
    pub category: &'static str,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DetectorConfig {
    pub timeout_ms: u64,
    pub caution_threshold: f64,
    pub max_input_bytes: usize,
}

impl Default for DetectorConfig {
    fn default() -> Self {
        Self {
            timeout_ms: 500,
            caution_threshold: 0.65,
            max_input_bytes: 2_000_000,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DetectorError {
    InputTooLarge { bytes: usize, limit: usize },
    TimeoutFailClosed { elapsed_ms: u128, limit_ms: u64 },
    NumericalFailClosed(&'static str),
}

impl std::fmt::Display for DetectorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InputTooLarge { bytes, limit } => {
                write!(f, "入力サイズ({bytes} bytes)が上限({limit} bytes)を超過したためフェイルクローズしました")
            }
            Self::TimeoutFailClosed { elapsed_ms, limit_ms } => {
                write!(f, "判定AIの処理時間({elapsed_ms}ms)が上限({limit_ms}ms)を超過したためフェイルクローズしました")
            }
            Self::NumericalFailClosed(msg) => {
                write!(f, "判定AIの数値演算異常によりフェイルクローズしました: {msg}")
            }
        }
    }
}

impl std::error::Error for DetectorError {}

/// 非言語・自己構築の判定AIトレイト（加点専用：Result<Vec<DetectedSpan>, DetectorError> のみ返す）
pub trait AdditiveSpanDetector {
    fn detect_spans(
        &self,
        normalized_text: &str,
        config: &DetectorConfig,
    ) -> Result<Vec<DetectedSpan>, DetectorError>;
}

// ---------------------------------------------------------------------------
// 純 Rust 決定論的 Isolation Forest（-AI- リポジトリ設計準拠）
// ---------------------------------------------------------------------------

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        let bound = bound as u64;
        let threshold = bound.wrapping_neg() % bound;
        loop {
            let v = self.next_u64();
            if v >= threshold {
                return (v % bound) as usize;
            }
        }
    }

    fn fraction(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 * (1.0 / 9_007_199_254_740_992.0)
    }
}

#[derive(Clone, Debug)]
enum ForestNode {
    Leaf { size: usize },
    Branch {
        feature: usize,
        split: f64,
        left: usize,
        right: usize,
    },
}

struct BuiltinIsolationForest {
    sample_size: usize,
    trees: Vec<Vec<ForestNode>>,
    path_corrections: Vec<f64>,
}

impl BuiltinIsolationForest {
    fn fit(rows: &[[f64; 8]], trees_count: usize, sample_size: usize, seed: u64) -> Result<Self, DetectorError> {
        if rows.len() < 2 || sample_size < 2 || sample_size > rows.len() {
            return Err(DetectorError::NumericalFailClosed("IsolationForest 初期化パラメータ不正"));
        }
        let mut path_corrections = Vec::with_capacity(sample_size + 1);
        path_corrections.push(0.0);
        path_corrections.push(0.0);
        let mut harmonic = 0.0;
        for n in 2..=sample_size {
            harmonic += 1.0 / (n - 1) as f64;
            path_corrections.push(2.0 * harmonic - 2.0 * (n - 1) as f64 / n as f64);
        }
        let height_limit = (usize::BITS - (sample_size - 1).leading_zeros()) as usize;
        let mut rng = SplitMix64(seed);
        let mut trees = Vec::with_capacity(trees_count);
        for _ in 0..trees_count {
            let mut indices = Vec::with_capacity(sample_size);
            let mut used = vec![false; rows.len()];
            for upper in (rows.len() - sample_size)..rows.len() {
                let c = rng.below(upper + 1);
                let idx = if !used[c] {
                    used[c] = true;
                    c
                } else {
                    used[upper] = true;
                    upper
                };
                indices.push(idx);
            }
            let mut nodes = Vec::with_capacity(sample_size * 2);
            build_iforest_node(rows, &mut indices, 0, height_limit, &mut nodes, &mut rng)?;
            trees.push(nodes);
        }
        Ok(Self {
            sample_size,
            trees,
            path_corrections,
        })
    }

    fn score(&self, row: &[f64; 8]) -> Result<(f64, f64), DetectorError> {
        for v in row {
            if !v.is_finite() {
                return Err(DetectorError::NumericalFailClosed("IsolationForest 入力が非有限"));
            }
        }
        let mut total = 0.0;
        for nodes in &self.trees {
            let mut idx = 0;
            let mut depth = 0;
            loop {
                match nodes[idx] {
                    ForestNode::Leaf { size } => {
                        total += depth as f64 + self.path_corrections[size];
                        break;
                    }
                    ForestNode::Branch {
                        feature,
                        split,
                        left,
                        right,
                    } => {
                        idx = if row[feature] < split { left } else { right };
                        depth += 1;
                    }
                }
            }
        }
        let mean_path = total / self.trees.len() as f64;
        let denom = self.path_corrections[self.sample_size];
        if !mean_path.is_finite() || denom <= 0.0 {
            return Err(DetectorError::NumericalFailClosed("IsolationForest スコア計算異常"));
        }
        let score = (-mean_path / denom).exp2();
        let norm_path = (mean_path / self.sample_size as f64).clamp(0.0, 10.0);
        if !score.is_finite() || !norm_path.is_finite() {
            return Err(DetectorError::NumericalFailClosed("IsolationForest 出力が非有限"));
        }
        Ok((score, norm_path))
    }
}

fn build_iforest_node(
    rows: &[[f64; 8]],
    indices: &mut [usize],
    depth: usize,
    height_limit: usize,
    nodes: &mut Vec<ForestNode>,
    rng: &mut SplitMix64,
) -> Result<usize, DetectorError> {
    let idx = nodes.len();
    nodes.push(ForestNode::Leaf { size: indices.len() });
    if depth >= height_limit || indices.len() <= 1 {
        return Ok(idx);
    }
    let mut selected = None;
    let mut varying = 0usize;
    for feature in 0..8 {
        let mut low = f64::INFINITY;
        let mut high = f64::NEG_INFINITY;
        for &r in indices.iter() {
            low = low.min(rows[r][feature]);
            high = high.max(rows[r][feature]);
        }
        if low < high {
            varying += 1;
            if rng.below(varying) == 0 {
                selected = Some((feature, low, high));
            }
        }
    }
    let Some((feature, low, high)) = selected else {
        return Ok(idx);
    };
    let frac = rng.fraction();
    let mut split = low + (high - low) * frac;
    if split <= low {
        split = low.next_up();
    } else if !split.is_finite() || split > high {
        split = high;
    }
    let mut middle = 0;
    for cursor in 0..indices.len() {
        if rows[indices[cursor]][feature] < split {
            indices.swap(middle, cursor);
            middle += 1;
        }
    }
    if middle == 0 || middle == indices.len() {
        return Ok(idx);
    }
    let (left_slice, right_slice) = indices.split_at_mut(middle);
    let left = build_iforest_node(rows, left_slice, depth + 1, height_limit, nodes, rng)?;
    let right = build_iforest_node(rows, right_slice, depth + 1, height_limit, nodes, rng)?;
    nodes[idx] = ForestNode::Branch {
        feature,
        split,
        left,
        right,
    };
    Ok(idx)
}

// ---------------------------------------------------------------------------
// 純 Rust 決定論的 小規模 MLP（Jev 型 3値ジャッジ：Safe / Caution / Secret）
// ---------------------------------------------------------------------------

const MLP_IN: usize = 10;
const MLP_HIDDEN: usize = 16;
const MLP_CLASSES: usize = 3;

struct BuiltinMlp {
    w1: [f64; MLP_HIDDEN * MLP_IN],
    b1: [f64; MLP_HIDDEN],
    w2: [f64; MLP_CLASSES * MLP_HIDDEN],
    b2: [f64; MLP_CLASSES],
}

impl BuiltinMlp {
    fn fit(rows: &[[f64; MLP_IN]], labels: &[usize], epochs: usize, lr: f64, seed: u64) -> Result<Self, DetectorError> {
        let mut rng = SplitMix64(seed);
        let b_in = (6.0 / (MLP_IN + MLP_HIDDEN) as f64).sqrt();
        let b_out = (6.0 / (MLP_HIDDEN + MLP_CLASSES) as f64).sqrt();
        let mut mlp = Self {
            w1: [0.0; MLP_HIDDEN * MLP_IN],
            b1: [0.0; MLP_HIDDEN],
            w2: [0.0; MLP_CLASSES * MLP_HIDDEN],
            b2: [0.0; MLP_CLASSES],
        };
        for w in &mut mlp.w1 {
            *w = (2.0 * rng.fraction() - 1.0) * b_in;
        }
        for w in &mut mlp.w2 {
            *w = (2.0 * rng.fraction() - 1.0) * b_out;
        }
        let mut hidden = [0.0; MLP_HIDDEN];
        let mut logits = [0.0; MLP_CLASSES];
        let mut probs = [0.0; MLP_CLASSES];
        let mut d_out = [0.0; MLP_CLASSES];
        let mut d_hid = [0.0; MLP_HIDDEN];

        for _ in 0..epochs {
            for (row, &label) in rows.iter().zip(labels) {
                mlp.forward_into(row, &mut hidden, &mut logits, &mut probs)?;
                for c in 0..MLP_CLASSES {
                    d_out[c] = probs[c] - if c == label { 1.0 } else { 0.0 };
                }
                for h in 0..MLP_HIDDEN {
                    let mut acc = 0.0;
                    for c in 0..MLP_CLASSES {
                        acc += mlp.w2[c * MLP_HIDDEN + h] * d_out[c];
                    }
                    d_hid[h] = if hidden[h] > 0.0 { acc } else { 0.0 };
                }
                for c in 0..MLP_CLASSES {
                    for h in 0..MLP_HIDDEN {
                        let v = mlp.w2[c * MLP_HIDDEN + h] - lr * d_out[c] * hidden[h];
                        if !v.is_finite() {
                            return Err(DetectorError::NumericalFailClosed("MLP w2 更新が非有限"));
                        }
                        mlp.w2[c * MLP_HIDDEN + h] = v;
                    }
                    let vb = mlp.b2[c] - lr * d_out[c];
                    if !vb.is_finite() {
                        return Err(DetectorError::NumericalFailClosed("MLP b2 更新が非有限"));
                    }
                    mlp.b2[c] = vb;
                }
                for h in 0..MLP_HIDDEN {
                    for i in 0..MLP_IN {
                        let v = mlp.w1[h * MLP_IN + i] - lr * d_hid[h] * row[i];
                        if !v.is_finite() {
                            return Err(DetectorError::NumericalFailClosed("MLP w1 更新が非有限"));
                        }
                        mlp.w1[h * MLP_IN + i] = v;
                    }
                    let vb = mlp.b1[h] - lr * d_hid[h];
                    if !vb.is_finite() {
                        return Err(DetectorError::NumericalFailClosed("MLP b1 更新が非有限"));
                    }
                    mlp.b1[h] = vb;
                }
            }
        }
        Ok(mlp)
    }

    fn forward_into(
        &self,
        row: &[f64; MLP_IN],
        hidden: &mut [f64; MLP_HIDDEN],
        logits: &mut [f64; MLP_CLASSES],
        probs: &mut [f64; MLP_CLASSES],
    ) -> Result<(), DetectorError> {
        for v in row {
            if !v.is_finite() {
                return Err(DetectorError::NumericalFailClosed("MLP 入力が非有限"));
            }
        }
        for h in 0..MLP_HIDDEN {
            let mut v = self.b1[h];
            for i in 0..MLP_IN {
                v += self.w1[h * MLP_IN + i] * row[i];
            }
            if !v.is_finite() {
                return Err(DetectorError::NumericalFailClosed("MLP 隠れ層が非有限"));
            }
            hidden[h] = if v > 0.0 { v } else { 0.0 };
        }
        let mut max_logit = f64::NEG_INFINITY;
        for c in 0..MLP_CLASSES {
            let mut v = self.b2[c];
            for h in 0..MLP_HIDDEN {
                v += self.w2[c * MLP_HIDDEN + h] * hidden[h];
            }
            if !v.is_finite() {
                return Err(DetectorError::NumericalFailClosed("MLP ロジットが非有限"));
            }
            logits[c] = v;
            if v > max_logit {
                max_logit = v;
            }
        }
        let mut sum = 0.0;
        for c in 0..MLP_CLASSES {
            let e = (logits[c] - max_logit).exp();
            if !e.is_finite() {
                return Err(DetectorError::NumericalFailClosed("MLP exp が非有限"));
            }
            probs[c] = e;
            sum += e;
        }
        if sum <= 0.0 || !sum.is_finite() {
            return Err(DetectorError::NumericalFailClosed("MLP softmax 分母異常"));
        }
        for c in 0..MLP_CLASSES {
            probs[c] /= sum;
        }
        Ok(())
    }

    fn predict(&self, row: &[f64; MLP_IN]) -> Result<(usize, [f64; MLP_CLASSES]), DetectorError> {
        let mut hidden = [0.0; MLP_HIDDEN];
        let mut logits = [0.0; MLP_CLASSES];
        let mut probs = [0.0; MLP_CLASSES];
        self.forward_into(row, &mut hidden, &mut logits, &mut probs)?;
        let mut best_idx = 0;
        for c in 1..MLP_CLASSES {
            if probs[c] > probs[best_idx] {
                best_idx = c;
            }
        }
        Ok((best_idx, probs))
    }
}

// ---------------------------------------------------------------------------
// バイナリ内蔵アンカープロトタイプ（8次元数値特徴 + ラベル）
// [len_norm, entropy_norm, diversity, digit_ratio, symbol_density, label_prox, struct_sig, transition]
// ---------------------------------------------------------------------------

const ANCHOR_PROTOTYPES: [([f64; 8], usize); 18] = [
    // Class 0: Safe（通常語彙・技術識別子・短文・一般日本語）
    ([0.12, 0.30, 0.25, 0.00, 0.00, 0.00, 0.00, 0.05], 0),
    ([0.20, 0.42, 0.25, 0.00, 0.05, 0.00, 0.00, 0.12], 0),
    ([0.28, 0.48, 0.50, 0.05, 0.10, 0.00, 0.00, 0.20], 0),
    ([0.18, 0.38, 0.25, 0.10, 0.00, 0.00, 0.00, 0.08], 0),
    ([0.35, 0.52, 0.50, 0.00, 0.10, 0.00, 0.00, 0.30], 0),
    ([0.10, 0.25, 0.25, 0.25, 0.00, 0.00, 0.00, 0.05], 0),
    // Class 1: Caution（レビュー対象：やや高エントロピー・軽微ラベル近接・長めトークン）
    ([0.42, 0.68, 0.75, 0.20, 0.12, 0.40, 0.00, 0.45], 1),
    ([0.50, 0.72, 0.75, 0.25, 0.10, 0.30, 0.20, 0.50], 1),
    ([0.32, 0.62, 0.50, 0.30, 0.15, 0.55, 0.00, 0.35], 1),
    ([0.55, 0.70, 0.75, 0.15, 0.15, 0.20, 0.30, 0.55], 1),
    // Class 2: Secret（高エントロピーランダム文字列・機密ラベル直後・認証URI・資格情報）
    ([0.60, 0.85, 1.00, 0.25, 0.18, 0.90, 0.40, 0.65], 2),
    ([0.75, 0.90, 0.75, 0.30, 0.12, 0.00, 0.50, 0.72], 2),
    ([0.45, 0.76, 0.75, 0.20, 0.20, 1.00, 0.80, 0.55], 2),
    ([0.30, 0.55, 0.50, 0.60, 0.10, 1.00, 0.60, 0.30], 2),
    ([0.65, 0.84, 1.00, 0.20, 0.25, 0.50, 1.00, 0.60], 2),
    ([0.25, 0.48, 0.50, 0.80, 0.10, 0.95, 0.80, 0.20], 2),
    ([0.85, 0.94, 0.75, 0.28, 0.15, 0.00, 0.30, 0.78], 2),
    ([0.38, 0.62, 0.50, 0.00, 0.05, 1.00, 0.70, 0.25], 2),
];

struct BuiltinJudgeEngine {
    forest: BuiltinIsolationForest,
    mlp: BuiltinMlp,
}

static BUILTIN_ENGINE: OnceLock<Result<BuiltinJudgeEngine, DetectorError>> = OnceLock::new();

fn get_engine() -> Result<&'static BuiltinJudgeEngine, DetectorError> {
    let res = BUILTIN_ENGINE.get_or_init(|| {
        let feat_rows: Vec<[f64; 8]> = ANCHOR_PROTOTYPES.iter().map(|(f, _)| *f).collect();
        let forest = BuiltinIsolationForest::fit(&feat_rows, 32, feat_rows.len(), 0x4B55_524F_4E55_5249)?;
        let mut mlp_rows = Vec::with_capacity(ANCHOR_PROTOTYPES.len());
        let mut labels = Vec::with_capacity(ANCHOR_PROTOTYPES.len());
        for (f, label) in ANCHOR_PROTOTYPES {
            let (anom, norm_path) = forest.score(&f)?;
            let mut row10 = [0.0; MLP_IN];
            row10[..8].copy_from_slice(&f);
            row10[8] = anom;
            row10[9] = norm_path;
            mlp_rows.push(row10);
            labels.push(label);
        }
        let mlp = BuiltinMlp::fit(&mlp_rows, &labels, 120, 0.06, 0x3630_4451_484D)?;
        Ok(BuiltinJudgeEngine { forest, mlp })
    });
    res.as_ref().map_err(|e| e.clone())
}

// ---------------------------------------------------------------------------
// 公開判定AI構造体
// ---------------------------------------------------------------------------

#[derive(Default, Clone, Copy, Debug)]
pub struct BuiltinAiDetector;

impl BuiltinAiDetector {
    pub fn new() -> Self {
        Self
    }
}

impl AdditiveSpanDetector for BuiltinAiDetector {
    fn detect_spans(
        &self,
        normalized_text: &str,
        config: &DetectorConfig,
    ) -> Result<Vec<DetectedSpan>, DetectorError> {
        if normalized_text.len() > config.max_input_bytes {
            return Err(DetectorError::InputTooLarge {
                bytes: normalized_text.len(),
                limit: config.max_input_bytes,
            });
        }
        if !config.caution_threshold.is_finite()
            || config.caution_threshold <= 0.0
            || config.caution_threshold > 1.0
        {
            return Err(DetectorError::NumericalFailClosed("caution_threshold が不正"));
        }

        let start_time = Instant::now();
        let timeout = Duration::from_millis(config.timeout_ms);
        let engine = get_engine()?;

        let mut results = Vec::new();
        let candidates = extract_candidates_linear(normalized_text, start_time, timeout)?;

        for (step, cand) in candidates.into_iter().enumerate() {
            if step & 63 == 0 {
                check_timeout(start_time, timeout)?;
            }
            let slice = &normalized_text[cand.start..cand.end];
            let feat = compute_numeric_features(
                slice,
                cand.label_proximity,
                cand.structured_signal,
                start_time,
                timeout,
            )?;
            let (anom, norm_path) = engine.forest.score(&feat)?;
            let mut row10 = [0.0; MLP_IN];
            row10[..8].copy_from_slice(&feat);
            row10[8] = anom;
            row10[9] = norm_path;

            let (class_idx, probs) = engine.mlp.predict(&row10)?;
            let is_secret = class_idx == 2;
            let is_caution_above = class_idx == 1 && probs[1] >= config.caution_threshold;
            // ラベル直後または高エントロピーかつ構造的シグナルがある場合は安全側に計上
            let high_entropy_secret = feat[0] >= 0.45 && feat[1] >= 0.80 && feat[2] >= 0.75;
            let char_len = slice.chars().count();
            let labeled_value = cand.label_proximity >= 0.90
                && (char_len >= 4
                    || (cand.is_personal_info && char_len >= 1)
                    || (char_len >= 2 && slice.chars().all(|c| !c.is_ascii())));

            if is_secret || is_caution_above || high_entropy_secret || labeled_value {
                results.push(DetectedSpan {
                    start: cand.start,
                    end: cand.end,
                    category: if is_secret || high_entropy_secret || labeled_value {
                        "ai_secret"
                    } else {
                        "ai_caution"
                    },
                });
            }
        }

        check_timeout(start_time, timeout)?;
        Ok(results)
    }
}

fn check_timeout(start: Instant, timeout: Duration) -> Result<(), DetectorError> {
    let elapsed = start.elapsed();
    if timeout.is_zero() || elapsed > timeout {
        Err(DetectorError::TimeoutFailClosed {
            elapsed_ms: elapsed.as_millis(),
            limit_ms: timeout.as_millis() as u64,
        })
    } else {
        Ok(())
    }
}

struct CandidateSpan {
    start: usize,
    end: usize,
    label_proximity: f64,
    structured_signal: f64,
    is_personal_info: bool,
}

const SENSITIVE_LABELS: &[&str] = &[
    "password",
    "passwd",
    "passcode",
    "secret",
    "api_key",
    "apikey",
    "access_token",
    "accesstoken",
    "auth_token",
    "authtoken",
    "refresh_token",
    "refreshtoken",
    "client_secret",
    "clientsecret",
    "private_key",
    "privatekey",
    "dbpassword",
    "secretkey",
    "sessionid",
    "bearertoken",
    "token",
    "pin",
    "パスワード",
    "暗証番号",
    "秘密鍵",
    "シークレット",
    "トークン",
    "口座番号",
    "口座",
    "社員番号",
    "顧客id",
    "会員番号",
    "マイナンバー",
    "生年月日",
    "住所",
    "氏名",
    "本名",
];

fn label_proximity_ok(text: &str, anchor_end: usize, span_start: usize) -> bool {
    span_start >= anchor_end
        && span_start.saturating_sub(anchor_end) <= 128
        && text[anchor_end..span_start]
            .chars()
            .all(|c| matches!(c, ' ' | '\t' | '\u{3000}' | ':' | '：' | '='))
}

fn personal_followup_limit(label: &str) -> u8 {
    if label.ends_with("住所") {
        5
    } else {
        4
    }
}

fn matching_close_quote(open_q: char) -> Option<char> {
    match open_q {
        '"' => Some('"'),
        '\'' => Some('\''),
        '`' => Some('`'),
        '「' => Some('」'),
        '『' => Some('』'),
        _ => None,
    }
}

fn is_empty_quote_pair(s: &str) -> bool {
    matches!(s, "\"\"" | "''" | "``" | "「」" | "『』")
}

fn scan_closing_quote(
    text: &str,
    inner_start: usize,
    close_q: char,
    start_time: Instant,
    timeout: Duration,
) -> Result<Option<usize>, DetectorError> {
    let limit_end = inner_start.saturating_add(256).min(text.len());
    let supports_backslash_escape = matches!(close_q, '"' | '\'' | '`');
    let mut scan = inner_start;
    let mut steps = 0usize;
    while scan < limit_end {
        steps += 1;
        if steps & 1023 == 0 {
            check_timeout(start_time, timeout)?;
        }
        let Some(sc) = text[scan..].chars().next() else {
            break;
        };
        if matches!(sc, '\n' | '\r') {
            break;
        }
        if supports_backslash_escape && sc == '\\' {
            scan += sc.len_utf8();
            if scan < limit_end {
                if let Some(escaped) = text[scan..].chars().next() {
                    if !matches!(escaped, '\n' | '\r') {
                        scan += escaped.len_utf8();
                    }
                }
            }
            continue;
        }
        if sc == close_q {
            return Ok(Some(scan));
        }
        scan += sc.len_utf8();
    }
    Ok(None)
}

fn is_empty_quoted_rhs(
    token: &str,
    start_time: Instant,
    timeout: Duration,
) -> Result<bool, DetectorError> {
    if token.contains("://")
        || !matches!(
            token.chars().next_back(),
            Some('"' | '\'' | '`' | '」' | '』')
        )
    {
        return Ok(false);
    }
    let mut steps = 0usize;
    for (idx, c) in token.char_indices() {
        steps += 1;
        if steps & 1023 == 0 {
            check_timeout(start_time, timeout)?;
        }
        if matches!(c, '=' | ':' | '：') {
            let rhs_raw = token[idx + c.len_utf8()..].trim();
            return Ok(is_empty_quote_pair(rhs_raw));
        }
    }
    Ok(false)
}

fn strip_polite_suffix(s: &str) -> Option<&str> {
    s.strip_suffix("でした")
        .or_else(|| s.strip_suffix("です"))
        .or_else(|| s.strip_suffix("ます"))
        .or_else(|| s.strip_suffix("である"))
}

fn is_unclosed_symmetric_quote_at(prefix: &str, quote_char: char) -> bool {
    if !matches!(quote_char, '"' | '\'' | '`') {
        return false;
    }
    let mut open = false;
    let mut escaped = false;
    for ch in prefix.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == quote_char {
            open = !open;
        }
    }
    open
}

fn try_extract_quoted_assignment(
    text: &str,
    span_start: usize,
    span_end: usize,
    start_time: Instant,
    timeout: Duration,
) -> Result<Option<(CandidateSpan, Option<(usize, bool, u8, bool)>, usize)>, DetectorError> {
    let token = &text[span_start..span_end];
    if token.contains("://") {
        return Ok(None);
    }
    let mut prev_sep_end = 0usize;
    let mut steps = 0usize;
    for (idx, c) in token.char_indices() {
        steps += 1;
        if steps & 1023 == 0 {
            check_timeout(start_time, timeout)?;
        }
        let sep_len = if matches!(c, '=' | ':' | '：') {
            c.len_utf8()
        } else if matches!(c, 'は' | 'を') {
            c.len_utf8()
        } else {
            continue;
        };
        let lhs_raw = token[prev_sep_end..idx]
            .trim_end_matches(|ch| matches!(ch, ':' | '：' | '='))
            .trim();
        let clean_lhs = trim_outer_quotes(lhs_raw);
        let q_offset_in_text = span_start + idx + sep_len;
        if is_sensitive_label(clean_lhs) && q_offset_in_text < span_end {
            if let Some(open_q) = text[q_offset_in_text..].chars().next() {
                if !is_unclosed_symmetric_quote_at(&token[..q_offset_in_text - span_start], open_q) {
                    if let Some(close_q) = matching_close_quote(open_q) {
                    let inner_start = q_offset_in_text + open_q.len_utf8();
                    if let Some(c_pos) =
                        scan_closing_quote(text, inner_start, close_q, start_time, timeout)?
                    {
                        let close_end = c_pos + close_q.len_utf8();
                        let inner_raw = &text[inner_start..c_pos];
                        let trimmed_inner = inner_raw.trim();
                        if trimmed_inner.is_empty() {
                            if prev_sep_end == 0 {
                                // `password=""` 等: 後続に影響させないダミーヒットとして消費するため caller で空スパン処理
                                return Ok(Some((
                                    CandidateSpan {
                                        start: 0,
                                        end: 0,
                                        label_proximity: 0.0,
                                        structured_signal: 0.0,
                                        is_personal_info: false,
                                    },
                                    None,
                                    close_end,
                                )));
                            }
                            return Ok(None);
                        }
                        let personal = is_personal_info_label(clean_lhs);
                        let min_chars = if personal { 1 } else { 3 };
                        if trimmed_inner.chars().count() >= min_chars
                            && !trimmed_inner.chars().all(|ch| ch.is_ascii_punctuation())
                        {
                            let s_off = trimmed_inner.as_ptr() as usize - text.as_ptr() as usize;
                            let cand = CandidateSpan {
                                start: s_off,
                                end: s_off + trimmed_inner.len(),
                                label_proximity: 1.0,
                                structured_signal: 0.85,
                                is_personal_info: personal,
                            };
                            let next_state = if personal {
                                let rem_more = personal_followup_limit(clean_lhs).saturating_sub(1);
                                if rem_more > 0 {
                                    Some((close_end, true, rem_more, true))
                                } else {
                                    None
                                }
                            } else {
                                None
                            };
                            return Ok(Some((cand, next_state, close_end)));
                        }
                    }
                }
                }
            }
        }
        prev_sep_end = idx + sep_len;
    }
    Ok(None)
}

/// Stage 1: 単一パス O(n) 候補スパン抽出（バックトラッキング無し）
fn extract_candidates_linear(
    text: &str,
    start_time: Instant,
    timeout: Duration,
) -> Result<Vec<CandidateSpan>, DetectorError> {
    let mut candidates = Vec::new();
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut step_count = 0usize;

    // `(アンカー終端バイト位置, 個人情報ラベルか, 許可する残りパート数, 先行個人情報取得済みか)`
    let mut recent_label_state: Option<(usize, bool, u8, bool)> = None;

    while i < len {
        step_count += 1;
        if step_count & 1023 == 0 {
            check_timeout(start_time, timeout)?;
        }

        let rest = &text[i..];
        let ch = match rest.chars().next() {
            Some(c) => c,
            None => break,
        };

        // ラベル近接窓内でクォート開始なら同一行内の対応閉じクォートまで1スパン抽出 (AUD-22)
        // ※ `'「'` 等の区切り記号スキップより先に判定する必要がある
        if let Some((anchor_end, personal, rem, _prior_taken)) = recent_label_state {
            if label_proximity_ok(text, anchor_end, i) {
                if let Some(close_q) = matching_close_quote(ch) {
                    let inner_start = i + ch.len_utf8();
                    if let Some(c_pos) =
                        scan_closing_quote(text, inner_start, close_q, start_time, timeout)?
                    {
                        let close_end = c_pos + close_q.len_utf8();
                        let inner_raw = &text[inner_start..c_pos];
                        let trimmed_inner = inner_raw.trim();
                        if !trimmed_inner.is_empty()
                            && trimmed_inner.chars().count() >= if personal { 1 } else { 3 }
                        {
                            let s_off = trimmed_inner.as_ptr() as usize - text.as_ptr() as usize;
                            candidates.push(CandidateSpan {
                                start: s_off,
                                end: s_off + trimmed_inner.len(),
                                label_proximity: 1.0,
                                structured_signal: 0.75,
                                is_personal_info: personal,
                            });
                            recent_label_state = if personal && rem > 1 {
                                Some((close_end, true, rem - 1, true))
                            } else {
                                None
                            };
                        } else {
                            recent_label_state = None;
                        }
                        i = close_end;
                        continue;
                    }
                }
            }
        }

        if is_token_delimiter(ch) {
            if is_clause_boundary(ch) {
                recent_label_state = None;
            }
            i += ch.len_utf8();
            continue;
        }

        // 非区切り連続スパンを最後まで進める（内側ループもタイムアウト監視）
        let span_start = i;
        let mut span_end = i + ch.len_utf8();
        let mut inner_steps = 0usize;
        while span_end < len {
            inner_steps += 1;
            if inner_steps & 1023 == 0 {
                check_timeout(start_time, timeout)?;
            }
            let next_ch = text[span_end..].chars().next().unwrap();
            if is_token_delimiter(next_ch) {
                break;
            }
            span_end += next_ch.len_utf8();
        }
        i = span_end;

        if let Some((cand, next_state, next_cursor)) =
            try_extract_quoted_assignment(text, span_start, span_end, start_time, timeout)?
        {
            if cand.end > cand.start {
                candidates.push(cand);
            }
            recent_label_state = next_state;
            i = next_cursor;
            continue;
        }

        let token = &text[span_start..span_end];
        if is_empty_quoted_rhs(token, start_time, timeout)? {
            recent_label_state = None;
            continue;
        }
        let trimmed = trim_outer_quotes(token);
        if trimmed.is_empty() {
            recent_label_state = None;
            continue;
        }
        let t_offset = trimmed.as_ptr() as usize - text.as_ptr() as usize;
        let t_end = t_offset + trimmed.len();

        // `key=value` / `key:value` 形式の内部区切りチェック
        if let Some((lhs, rhs, rhs_start)) =
            split_inline_assignment(trimmed, t_offset, start_time, timeout)?
        {
            if is_sensitive_label(lhs) && !rhs.is_empty() {
                let personal = is_personal_info_label(lhs);
                let (emit_end, had_polite) = if personal {
                    if let Some(stripped) = strip_polite_suffix(rhs) {
                        let clean_prefix = trim_outer_quotes(stripped);
                        if !clean_prefix.is_empty()
                            && !clean_prefix.chars().all(|c| c.is_ascii_punctuation())
                        {
                            let p_off = clean_prefix.as_ptr() as usize - text.as_ptr() as usize;
                            (Some((p_off, p_off + clean_prefix.len())), true)
                        } else {
                            (None, true)
                        }
                    } else {
                        (Some((rhs_start, t_end)), false)
                    }
                } else {
                    (Some((rhs_start, t_end)), false)
                };
                if let Some((es, ee)) = emit_end {
                    candidates.push(CandidateSpan {
                        start: es,
                        end: ee,
                        label_proximity: 1.0,
                        structured_signal: 0.85,
                        is_personal_info: personal,
                    });
                }
                if personal && !had_polite {
                    let rem_more = personal_followup_limit(lhs).saturating_sub(1);
                    recent_label_state = Some((span_end, true, rem_more, true));
                } else {
                    recent_label_state = None;
                }
                continue;
            }
        }

        // 無空白の日本語助詞連結（例: "パスワードはSecret123", "本日はパスワードはSecret123です"）の抽出
        if let Some((rhs_start, rhs_end, personal, had_polite_suffix, follow_rem)) =
            split_japanese_particle_assignment(trimmed, t_offset, start_time, timeout)?
        {
            candidates.push(CandidateSpan {
                start: rhs_start,
                end: rhs_end,
                label_proximity: 0.95,
                structured_signal: 0.75,
                is_personal_info: personal,
            });
            if personal && !had_polite_suffix && follow_rem > 0 {
                recent_label_state = Some((span_end, true, follow_rem, true));
            } else {
                recent_label_state = None;
            }
            continue;
        }

        // URI認証情報 `scheme://user:pass@host` および URL クエリ/フラグメント機密パラメータチェック
        let mut matched_uri = false;
        if let Some((cred_start, cred_end)) = find_uri_credentials(trimmed, t_offset) {
            candidates.push(CandidateSpan {
                start: cred_start,
                end: cred_end,
                label_proximity: 0.6,
                structured_signal: 1.0,
                is_personal_info: false,
            });
            matched_uri = true;
        }
        if extract_url_param_assignments(trimmed, t_offset, &mut candidates, start_time, timeout)? {
            matched_uri = true;
        }
        if matched_uri {
            if let Some((anchor_end, personal, rem, _prior_taken)) = recent_label_state {
                if rem > 0 && label_proximity_ok(text, anchor_end, span_start) {
                    candidates.push(CandidateSpan {
                        start: t_offset,
                        end: t_end,
                        label_proximity: 1.0,
                        structured_signal: 0.75,
                        is_personal_info: personal,
                    });
                }
            }
            recent_label_state = None;
            continue;
        }

        // ラベル自体であれば直後トークンへの近接窓を設定
        let clean_label = trim_outer_quotes(
            trimmed
                .trim_end_matches(|c| matches!(c, ':' | '：' | '=' | 'は' | 'を'))
                .trim(),
        );
        if is_sensitive_label(clean_label) {
            let personal = is_personal_info_label(clean_label);
            let rem = if personal {
                personal_followup_limit(clean_label)
            } else {
                1
            };
            recent_label_state = Some((span_end, personal, rem, false));
            continue;
        }

        // ラベル直後の単独区切り記号トークン (`:`, `：`, `=`) は近接窓を維持・延長する
        if let Some((anchor_end, personal, rem, prior_taken)) = recent_label_state {
            if label_proximity_ok(text, anchor_end, span_start)
                && trimmed.chars().all(|c| matches!(c, ':' | '：' | '='))
            {
                recent_label_state = Some((span_end, personal, rem, prior_taken));
                continue;
            }
        }

        if let Some((anchor_end, personal, rem, prior_taken)) = recent_label_state.take() {
            let min_chars = if personal { 1 } else { 3 };
            if label_proximity_ok(text, anchor_end, span_start) && rem > 0 {
                if personal {
                    if let Some(stripped) = strip_polite_suffix(trimmed) {
                        let clean_prefix = trim_outer_quotes(stripped);
                        if clean_prefix.chars().count() >= min_chars
                            && !clean_prefix.chars().all(|c| c.is_ascii_punctuation())
                            && !is_personal_clause_break_token(clean_prefix, prior_taken)
                        {
                            let p_off = clean_prefix.as_ptr() as usize - text.as_ptr() as usize;
                            candidates.push(CandidateSpan {
                                start: p_off,
                                end: p_off + clean_prefix.len(),
                                label_proximity: 1.0,
                                structured_signal: if clean_prefix
                                    .chars()
                                    .all(|c| c.is_ascii_digit() || c == '-')
                                {
                                    0.75
                                } else {
                                    0.65
                                },
                                is_personal_info: true,
                            });
                        }
                        // 丁寧語サフィックスで文が完結するため追従窓を閉じる
                        recent_label_state = None;
                        continue;
                    }
                }
                let excluded_personal_word = personal
                    && (trimmed.chars().all(|c| c.is_ascii_punctuation())
                        || is_personal_clause_break_token(trimmed, prior_taken));
                if trimmed.chars().count() >= min_chars && !excluded_personal_word {
                    candidates.push(CandidateSpan {
                        start: t_offset,
                        end: t_end,
                        label_proximity: 1.0,
                        structured_signal: if trimmed.chars().all(|c| c.is_ascii_digit() || c == '-') {
                            0.75
                        } else {
                            0.65
                        },
                        is_personal_info: personal,
                    });
                    if personal && rem > 1 {
                        recent_label_state = Some((span_end, true, rem - 1, true));
                    }
                    continue;
                }
            }
        }

        // ラベル近傍でない通常トークンは、連続する ASCII 非空白セグメント（長さ >= 12 bytes）を抽出して数値判定へ渡す
        let mut ascii_start: Option<usize> = None;
        let mut ascii_steps = 0usize;
        for (rel_idx, c) in token.char_indices() {
            ascii_steps += 1;
            if ascii_steps & 1023 == 0 {
                check_timeout(start_time, timeout)?;
            }
            let is_ascii_tok_char = c.is_ascii_graphic() && !is_token_delimiter(c);
            if is_ascii_tok_char {
                if ascii_start.is_none() {
                    ascii_start = Some(span_start + rel_idx);
                }
            } else if let Some(a_start) = ascii_start.take() {
                let a_end = span_start + rel_idx;
                let sub = trim_outer_quotes(&text[a_start..a_end]);
                if sub.len() >= 12 {
                    let s_off = sub.as_ptr() as usize - text.as_ptr() as usize;
                    candidates.push(CandidateSpan {
                        start: s_off,
                        end: s_off + sub.len(),
                        label_proximity: 0.0,
                        structured_signal: if sub.contains("://") { 0.4 } else { 0.0 },
                        is_personal_info: false,
                    });
                }
            }
        }
        if let Some(a_start) = ascii_start {
            let sub = trim_outer_quotes(&text[a_start..span_end]);
            if sub.len() >= 12 {
                let s_off = sub.as_ptr() as usize - text.as_ptr() as usize;
                candidates.push(CandidateSpan {
                    start: s_off,
                    end: s_off + sub.len(),
                    label_proximity: 0.0,
                    structured_signal: if sub.contains("://") { 0.4 } else { 0.0 },
                    is_personal_info: false,
                });
            }
        }
    }

    Ok(candidates)
}

fn is_token_delimiter(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            ',' | '、'
                | '。'
                | ';'
                | '；'
                | '('
                | ')'
                | '（'
                | '）'
                | '['
                | ']'
                | '{'
                | '}'
                | '<'
                | '>'
                | '「'
                | '」'
                | '『'
                | '』'
        )
}

fn is_clause_boundary(c: char) -> bool {
    matches!(c, ',' | '、' | '。' | ';' | '；' | '\n' | '\r')
}

fn is_personal_info_label(label: &str) -> bool {
    ["氏名", "本名", "住所"]
        .iter()
        .any(|lbl| label.ends_with(lbl))
}

fn split_japanese_particle_assignment(
    token: &str,
    base_offset: usize,
    start_time: Instant,
    timeout: Duration,
) -> Result<Option<(usize, usize, bool, bool, u8)>, DetectorError> {
    let mut steps = 0usize;
    for pat in ["は", "を"] {
        for (pat_idx, _) in token.match_indices(pat) {
            steps += 1;
            if steps & 255 == 0 {
                check_timeout(start_time, timeout)?;
            }
            let lhs = &token[..pat_idx];
            let rhs_raw = &token[pat_idx + pat.len()..];
            let clean_lhs = trim_outer_quotes(
                lhs.trim_end_matches(|c| matches!(c, ':' | '：' | '='))
                    .trim(),
            );
            if is_sensitive_label(clean_lhs) {
                let unquoted = trim_outer_quotes(rhs_raw);
                let stripped = strip_polite_suffix(unquoted).unwrap_or(unquoted);
                let had_polite_suffix = stripped.len() < unquoted.len();
                let clean_rhs = trim_outer_quotes(stripped);
                let allow_non_ascii = is_personal_info_label(clean_lhs);
                let valid_rhs = if allow_non_ascii {
                    clean_rhs.chars().count() >= 1
                        && !clean_rhs.chars().all(|c| c.is_ascii_punctuation())
                } else {
                    clean_rhs.chars().count() >= 3
                        && clean_rhs.chars().any(|c| c.is_ascii_alphanumeric())
                };
                if valid_rhs {
                    let start = base_offset + (clean_rhs.as_ptr() as usize - token.as_ptr() as usize);
                    let end = start + clean_rhs.len();
                    let follow_rem = personal_followup_limit(clean_lhs).saturating_sub(1);
                    return Ok(Some((start, end, allow_non_ascii, had_polite_suffix, follow_rem)));
                }
            }
        }
    }
    Ok(None)
}

fn trim_outer_quotes(s: &str) -> &str {
    s.trim_matches(|c| matches!(c, '"' | '\'' | '`' | '「' | '」' | '『' | '』'))
}

fn split_inline_assignment(
    token: &str,
    base_offset: usize,
    start_time: Instant,
    timeout: Duration,
) -> Result<Option<(&str, &str, usize)>, DetectorError> {
    let scheme_pos = token.find("://");
    let mut prev_sep_end = 0usize;
    let mut steps = 0usize;
    for (idx, c) in token.char_indices() {
        steps += 1;
        if steps & 1023 == 0 {
            check_timeout(start_time, timeout)?;
        }
        if matches!(c, '=' | ':' | '：') {
            // URL (`scheme://...`) 本体の `:` 以降に差し掛かったら URI/クエリ専用抽出へ委譲する
            if scheme_pos.is_some_and(|sp| idx >= sp) {
                break;
            }
            let after_sep = &token[idx + c.len_utf8()..];
            if after_sep.trim_start().starts_with("//") {
                break;
            }
            let seg_lhs = trim_outer_quotes(token[prev_sep_end..idx].trim());
            if seg_lhs.len() >= 3 && is_sensitive_label(seg_lhs) {
                let rhs = trim_outer_quotes(after_sep.trim());
                if !rhs.is_empty() {
                    let rhs_offset = base_offset + (rhs.as_ptr() as usize - token.as_ptr() as usize);
                    return Ok(Some((seg_lhs, rhs, rhs_offset)));
                }
            }
            prev_sep_end = idx + c.len_utf8();
        }
    }
    Ok(None)
}

fn find_uri_credentials(token: &str, base_offset: usize) -> Option<(usize, usize)> {
    let scheme_pos = token.find("://")?;
    let after_scheme = scheme_pos + 3;
    let rest = &token[after_scheme..];
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let at_pos = authority.rfind('@')?;
    let userinfo = &authority[..at_pos];
    if userinfo.contains(':') && !userinfo.is_empty() {
        let start = base_offset + after_scheme;
        let end = base_offset + after_scheme + at_pos;
        Some((start, end))
    } else {
        None
    }
}

fn extract_url_param_assignments(
    token: &str,
    base_offset: usize,
    out: &mut Vec<CandidateSpan>,
    start_time: Instant,
    timeout: Duration,
) -> Result<bool, DetectorError> {
    let Some(scheme_pos) = token.find("://") else {
        return Ok(false);
    };
    let after_scheme = &token[scheme_pos + 3..];
    let Some(tail_rel) = after_scheme.find(['?', '#']) else {
        return Ok(false);
    };
    let tail = &after_scheme[tail_rel + 1..];
    let mut found = false;
    for (idx, seg) in tail.split(['&', '?', '#']).enumerate() {
        if idx & 1023 == 0 {
            check_timeout(start_time, timeout)?;
        }
        let Some((k_raw, v_raw)) = seg.split_once('=') else {
            continue;
        };
        let k = trim_outer_quotes(k_raw.trim());
        let v = trim_outer_quotes(v_raw.trim());
        if is_sensitive_label(k) && !v.is_empty() {
            let v_start = base_offset + (v.as_ptr() as usize - token.as_ptr() as usize);
            out.push(CandidateSpan {
                start: v_start,
                end: v_start + v.len(),
                label_proximity: 1.0,
                structured_signal: 0.85,
                is_personal_info: is_personal_info_label(k),
            });
            found = true;
        }
    }
    Ok(found)
}

fn is_personal_clause_break_token(trimmed: &str, prior_taken: bool) -> bool {
    if matches!(
        trimmed,
        "です"
            | "ます"
            | "でした"
            | "である"
            | "さん"
            | "様"
            | "殿"
            | "は"
            | "が"
            | "を"
            | "に"
            | "で"
            | "と"
            | "の"
            | "も"
    ) {
        return true;
    }
    if strip_polite_suffix(trimmed).is_some() {
        return true;
    }
    if !prior_taken {
        return false;
    }
    let mut chars = trimmed.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    let Some(second) = chars.next() else {
        return false;
    };
    let second_is_kanji_or_katakana =
        ('\u{4E00}'..='\u{9FFF}').contains(&second) || ('ァ'..='ヶ').contains(&second);
    if matches!(first, 'が' | 'は' | 'を' | 'に' | 'で' | 'と' | 'も' | 'へ')
        && second_is_kanji_or_katakana
    {
        return true;
    }
    false
}

fn is_sensitive_label(s: &str) -> bool {
    let trimmed = trim_outer_quotes(s.trim());
    let b = trimmed.as_bytes();
    SENSITIVE_LABELS.iter().any(|lbl| {
        let lb = lbl.as_bytes();
        if b.len() < lb.len() {
            return false;
        }
        let split_at = b.len() - lb.len();
        if !trimmed.is_char_boundary(split_at) || !b[split_at..].eq_ignore_ascii_case(lb) {
            return false;
        }
        if lbl.is_ascii()
            && split_at > 0
            && b[split_at - 1].is_ascii_alphabetic()
            && !(b[split_at - 1].is_ascii_lowercase() && b[split_at].is_ascii_uppercase())
        {
            let is_all_upper_env = lbl.len() >= 5
                && b.len() <= 128
                && b.iter()
                    .all(|&c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_');
            if !is_all_upper_env {
                return false;
            }
        }
        true
    })
}

fn insert_char_count_zeroizing(buf: &mut Zeroizing<Vec<(u32, u32)>>, pos: usize, key: u32) {
    if buf.len() == buf.capacity() {
        let new_cap = (buf.capacity().saturating_mul(2)).max(buf.len() + 1).max(32);
        let mut next = Zeroizing::new(Vec::with_capacity(new_cap));
        next.extend_from_slice(&buf[..pos]);
        next.push((key, 1));
        next.extend_from_slice(&buf[pos..]);
        // 旧バッファは Zeroizing の Drop により解放前にゼロ化される
        *buf = next;
    } else {
        buf.insert(pos, (key, 1));
    }
}

fn compute_numeric_features(
    slice: &str,
    label_proximity: f64,
    structured_signal: f64,
    start_time: Instant,
    timeout: Duration,
) -> Result<[f64; 8], DetectorError> {
    // 文字単位のシャノンエントロピー計算（O(span_len)・ヒープ上の頻度表も Zeroizing で自動ゼロ化）
    let mut ascii_counts = Zeroizing::new([0u32; 128]);
    let mut non_ascii_counts: Zeroizing<Vec<(u32, u32)>> = Zeroizing::new(Vec::with_capacity(32));
    let mut raw_char_count = 0usize;
    for (idx, ch) in slice.chars().enumerate() {
        if idx & 1023 == 0 {
            check_timeout(start_time, timeout)?;
        }
        raw_char_count += 1;
        let code = ch as u32;
        if code < 128 {
            ascii_counts[code as usize] += 1;
        } else {
            match non_ascii_counts.binary_search_by_key(&code, |&(k, _)| k) {
                Ok(pos) => non_ascii_counts[pos].1 += 1,
                Err(pos) => insert_char_count_zeroizing(&mut non_ascii_counts, pos, code),
            }
        }
    }
    let char_count = raw_char_count.max(1);
    let len_norm = (char_count as f64 / 40.0).clamp(0.0, 1.0);
    let total = char_count as f64;
    let mut entropy = 0.0;
    for &count in ascii_counts.iter() {
        if count > 0 {
            let p = (count as f64) / total;
            entropy -= p * p.log2();
        }
    }
    for &(_, count) in non_ascii_counts.iter() {
        let p = (count as f64) / total;
        entropy -= p * p.log2();
    }
    let entropy_norm = (entropy / 6.0).clamp(0.0, 1.0);

    let mut has_upper = false;
    let mut has_lower = false;
    let mut has_digit = false;
    let mut has_symbol = false;
    let mut digits = 0usize;
    let mut symbols = 0usize;
    let mut transitions = 0usize;
    let mut prev_kind: Option<u8> = None;

    for (idx, ch) in slice.chars().enumerate() {
        if idx & 1023 == 0 {
            check_timeout(start_time, timeout)?;
        }
        let kind = if ch.is_ascii_uppercase() {
            has_upper = true;
            1
        } else if ch.is_ascii_lowercase() {
            has_lower = true;
            2
        } else if ch.is_ascii_digit() {
            has_digit = true;
            digits += 1;
            3
        } else if ch.is_ascii_punctuation() || matches!(ch, '_' | '-' | '+' | '/' | '=') {
            has_symbol = true;
            symbols += 1;
            4
        } else {
            5
        };
        if let Some(pk) = prev_kind {
            if pk != kind {
                transitions += 1;
            }
        }
        prev_kind = Some(kind);
    }

    let diversity = ([has_upper, has_lower, has_digit, has_symbol]
        .iter()
        .filter(|&&b| b)
        .count() as f64)
        / 4.0;
    let digit_ratio = (digits as f64 / char_count as f64).clamp(0.0, 1.0);
    let symbol_density = (symbols as f64 / char_count as f64).clamp(0.0, 1.0);
    let transition_rate = if char_count > 1 {
        (transitions as f64 / (char_count - 1) as f64).clamp(0.0, 1.0)
    } else {
        0.0
    };

    Ok([
        len_norm,
        entropy_norm,
        diversity,
        digit_ratio,
        symbol_density,
        label_proximity.clamp(0.0, 1.0),
        structured_signal.clamp(0.0, 1.0),
        transition_rate,
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detector_ai_flags_labeled_and_high_entropy_secrets() {
        let detector = BuiltinAiDetector::new();
        let text = "通常の会話文です。パスワード: Xy9#mK2pLq8!vR そして パスワード ： Ab3$zQ9!xL また パスワード\u{3000}：\u{3000}W7#pN2qR さらに パスワードは「Secret123」です と パスワードはAbc9876 かつ接続先は postgres://admin:Sup3rSecr3t!@db.local:5432/prod です。";
        let spans = detector
            .detect_spans(text, &DetectorConfig::default())
            .expect("ai detect");
        assert!(
            spans.iter().any(|s| &text[s.start..s.end] == "Xy9#mK2pLq8!vR"),
            "パスワード直後の値スパンが検知されていません: {spans:?}"
        );
        assert!(
            spans.iter().any(|s| &text[s.start..s.end] == "Ab3$zQ9!xL"),
            "単独コロン挟みラベル直後の値スパンが検知されていません: {spans:?}"
        );
        assert!(
            spans.iter().any(|s| &text[s.start..s.end] == "W7#pN2qR"),
            "全角スペース＋全角コロン挟みラベル直後の値スパンが検知されていません: {spans:?}"
        );
        assert!(
            spans.iter().any(|s| &text[s.start..s.end] == "Secret123"),
            "カギ括弧付き日本語ラベル値が検知されていません: {spans:?}"
        );
        assert!(
            spans.iter().any(|s| &text[s.start..s.end] == "Abc9876"),
            "無空白日本語助詞連結の値が検知されていません: {spans:?}"
        );
        assert!(
            spans.iter().any(|s| &text[s.start..s.end] == "admin:Sup3rSecr3t!"),
            "URI認証情報が検知されていません: {spans:?}"
        );
    }

    #[test]
    fn detector_ai_mlp_judge_accuracy_without_heuristic_shortcut() {
        let engine = get_engine().expect("builtin engine");
        let eval_samples: [([f64; 8], usize); 10] = [
            ([0.12, 0.30, 0.25, 0.0, 0.0, 0.0, 0.0, 0.05], 0),
            ([0.22, 0.40, 0.25, 0.05, 0.05, 0.0, 0.0, 0.12], 0),
            ([0.30, 0.45, 0.50, 0.0, 0.10, 0.0, 0.0, 0.18], 0),
            ([0.45, 0.70, 0.75, 0.20, 0.12, 0.35, 0.10, 0.48], 1),
            ([0.52, 0.71, 0.75, 0.20, 0.12, 0.25, 0.25, 0.52], 1),
            ([0.65, 0.86, 1.00, 0.25, 0.18, 0.90, 0.40, 0.65], 2),
            ([0.78, 0.92, 0.75, 0.30, 0.12, 0.00, 0.50, 0.72], 2),
            ([0.44, 0.75, 0.75, 0.20, 0.20, 1.00, 0.80, 0.55], 2),
            ([0.32, 0.56, 0.50, 0.60, 0.10, 1.00, 0.60, 0.30], 2),
            ([0.68, 0.85, 1.00, 0.20, 0.25, 0.50, 1.00, 0.60], 2),
        ];
        let mut correct = 0usize;
        for (feat, expected) in eval_samples {
            let (anom, norm_path) = engine.forest.score(&feat).expect("iforest");
            let mut row10 = [0.0; MLP_IN];
            row10[..8].copy_from_slice(&feat);
            row10[8] = anom;
            row10[9] = norm_path;
            let (pred, _) = engine.mlp.predict(&row10).expect("mlp");
            if pred == expected {
                correct += 1;
            }
        }
        assert!(
            correct >= 9,
            "内蔵 IsolationForest+MLP 単体分類精度が不足しています: {correct}/10"
        );
    }

    #[test]
    fn detector_ai_fails_closed_on_huge_input_or_timeout() {
        let detector = BuiltinAiDetector::new();
        let huge = "a".repeat(3000);
        let cfg = DetectorConfig {
            timeout_ms: 500,
            caution_threshold: 0.65,
            max_input_bytes: 1024,
        };
        assert!(matches!(
            detector.detect_spans(&huge, &cfg),
            Err(DetectorError::InputTooLarge { .. })
        ));

        // 区切り文字無しの 2MB 単一トークン＋0msタイムアウトでも内側ループで安全にフェイルクローズ
        let single_giant_token = "A9z!".repeat(500_000);
        let fast_timeout_cfg = DetectorConfig {
            timeout_ms: 0,
            caution_threshold: 0.65,
            max_input_bytes: 5_000_000,
        };
        let started = Instant::now();
        let res = detector.detect_spans(&single_giant_token, &fast_timeout_cfg);
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(matches!(res, Err(DetectorError::TimeoutFailClosed { .. })));
    }

    #[test]
    fn r10_detects_json_quoted_labels_uri_at_passwords_and_japanese_names() {
        let detector = BuiltinAiDetector::new();
        let cfg = DetectorConfig::default();

        // JSON / クォート付きキー形式
        let json_sample = r#"{"password": "Secret123", "pin":"1234"} 'token': 'abcXYZ987'"#;
        let spans = detector.detect_spans(json_sample, &cfg).expect("json spans");
        let covered = |needle: &str| {
            let pos = json_sample.find(needle).unwrap();
            spans
                .iter()
                .any(|s| s.start <= pos && s.end >= pos + needle.len())
        };
        assert!(covered("Secret123"), "JSON password missed: {spans:?}");
        assert!(covered("1234"), "JSON compact pin missed: {spans:?}");
        assert!(covered("abcXYZ987"), "Single-quoted token missed: {spans:?}");

        // URI パスワード内 `@` を含む全資格情報保護、およびパス部 `@` 非誤爆
        let uri_sample = "postgres://admin:P@ssw0rd!@localhost:5432/prod https://example.com:8443/@username";
        let uri_spans = detector.detect_spans(uri_sample, &cfg).expect("uri spans");
        let cred_pos = uri_sample.find("admin:P@ssw0rd!").unwrap();
        assert!(
            uri_spans
                .iter()
                .any(|s| s.start <= cred_pos && s.end >= cred_pos + "admin:P@ssw0rd!".len()),
            "URI credentials with '@' missed: {uri_spans:?}"
        );
        assert_eq!(
            find_uri_credentials("https://example.com:8443/@username", 0),
            None,
            "Public handle URI must not be misidentified as credentials"
        );
        let handle_pos = uri_sample.find("example.com:8443/").unwrap();
        assert!(
            !uri_spans
                .iter()
                .any(|s| s.category == "ai_secret" && s.start == handle_pos && s.end == handle_pos + "example.com:8443/".len()),
            "Public handle URI falsely flagged as ai_secret credentials: {uri_spans:?}"
        );

        // 純日本語の氏名・住所
        let jp_sample = "氏名は山田太郎です 住所は東京都港区";
        let jp_spans = detector.detect_spans(jp_sample, &cfg).expect("jp spans");
        assert!(
            jp_spans
                .iter()
                .any(|s| &jp_sample[s.start..s.end] == "山田太郎"),
            "Japanese name missed: {jp_spans:?}"
        );
        assert!(
            jp_spans
                .iter()
                .any(|s| &jp_sample[s.start..s.end] == "東京都港区"),
            "Japanese address missed: {jp_spans:?}"
        );
    }

    #[test]
    fn r14_detects_url_query_secrets_space_separated_names_and_clears_across_clauses() {
        let detector = BuiltinAiDetector::new();
        let cfg = DetectorConfig::default();

        // URL クエリ内の api_key / token
        let url_sample = "https://example.com/callback?api_key=AbcDef123456&token=XyZ987654321";
        let url_spans = detector.detect_spans(url_sample, &cfg).expect("url spans");
        assert!(
            url_spans.iter().any(|s| &url_sample[s.start..s.end] == "AbcDef123456"),
            "URL query api_key missed: {url_spans:?}"
        );
        assert!(
            url_spans.iter().any(|s| &url_sample[s.start..s.end] == "XyZ987654321"),
            "URL query token missed: {url_spans:?}"
        );

        // スペース区切りの日本語氏名 (`氏名: 山田 太郎`)
        let spaced_name = "氏名: 山田 太郎 が担当です。住所: 大阪府 大阪市";
        let name_spans = detector.detect_spans(spaced_name, &cfg).expect("spaced name");
        assert!(
            name_spans.iter().any(|s| &spaced_name[s.start..s.end] == "山田"),
            "Surname missed: {name_spans:?}"
        );
        assert!(
            name_spans.iter().any(|s| &spaced_name[s.start..s.end] == "太郎"),
            "Given name missed: {name_spans:?}"
        );
        assert!(
            name_spans.iter().any(|s| &spaced_name[s.start..s.end] == "大阪府"),
            "Prefecture missed: {name_spans:?}"
        );
        assert!(
            name_spans.iter().any(|s| &spaced_name[s.start..s.end] == "大阪市"),
            "City missed: {name_spans:?}"
        );

        // 節境界 (`,`, `、`, `。`) 越えでラベル窓がクリアされること
        let clause_sample = "パスワード: 、通常単語";
        let clause_spans = detector.detect_spans(clause_sample, &cfg).expect("clause");
        assert!(
            !clause_spans.iter().any(|s| &clause_sample[s.start..s.end] == "通常単語"),
            "Label window leaked across clause boundary: {clause_spans:?}"
        );
    }

    #[test]
    fn r16_01_preserves_ampersand_question_passwords_and_uri_credentials_while_detecting_url_params() {
        let detector = BuiltinAiDetector::new();
        let cfg = DetectorConfig::default();

        let amp_pw = "パスワード: Ab&zQ9!xL";
        let amp_spans = detector.detect_spans(amp_pw, &cfg).expect("amp pw");
        assert!(
            amp_spans.iter().any(|s| &amp_pw[s.start..s.end] == "Ab&zQ9!xL"),
            "Ampersand password split: {amp_spans:?}"
        );

        let q_pw = "password: a?Xy9kLm";
        let q_spans = detector.detect_spans(q_pw, &cfg).expect("q pw");
        assert!(
            q_spans.iter().any(|s| &q_pw[s.start..s.end] == "a?Xy9kLm"),
            "Question password split: {q_spans:?}"
        );

        let uri = "postgres://admin:P&ssw0rd!@db.local:5432/prod";
        let uri_spans = detector.detect_spans(uri, &cfg).expect("uri");
        assert!(
            uri_spans.iter().any(|s| &uri[s.start..s.end] == "admin:P&ssw0rd!"),
            "URI credentials with '&' missed: {uri_spans:?}"
        );

        let url = "https://example.com/cb?api_key=AbcDef123456&token=XyZ987654321";
        let url_spans = detector.detect_spans(url, &cfg).expect("url");
        assert!(
            url_spans.iter().any(|s| &url[s.start..s.end] == "AbcDef123456"),
            "URL query api_key missed: {url_spans:?}"
        );
        assert!(
            url_spans.iter().any(|s| &url[s.start..s.end] == "XyZ987654321"),
            "URL query token missed: {url_spans:?}"
        );
    }

    #[test]
    fn r16_07_detects_single_char_japanese_names_and_mixed_script_names() {
        let detector = BuiltinAiDetector::new();
        let cfg = DetectorConfig::default();

        let s1 = "氏名: 林 太郎 / 氏名: 山田 誠 / 氏名: A子";
        let spans1 = detector.detect_spans(s1, &cfg).expect("r16_07");
        for target in ["林", "太郎", "山田", "誠", "A子"] {
            assert!(
                spans1.iter().any(|s| &s1[s.start..s.end] == target),
                "Personal info missed '{target}': {spans1:?}"
            );
        }

        let s2 = "氏名: 山田 太郎 が担当";
        let spans2 = detector.detect_spans(s2, &cfg).expect("s2");
        assert!(
            !spans2.iter().any(|s| &s2[s.start..s.end] == "が担当"),
            "Trailing predicate leaked: {spans2:?}"
        );
    }

    #[test]
    fn r16_12_particle_assignment_preserves_su_de_names_and_spaced_given_name() {
        let detector = BuiltinAiDetector::new();
        let cfg = DetectorConfig::default();

        let n1 = "氏名はやす";
        let sp1 = detector.detect_spans(n1, &cfg).expect("n1");
        assert!(
            sp1.iter().any(|s| &n1[s.start..s.end] == "やす"),
            "Name ending in 'す' truncated/missed: {sp1:?}"
        );

        let n2 = "氏名はかえで";
        let sp2 = detector.detect_spans(n2, &cfg).expect("n2");
        assert!(
            sp2.iter().any(|s| &n2[s.start..s.end] == "かえで"),
            "Name ending in 'で' truncated: {sp2:?}"
        );

        let n3 = "氏名は山田 太郎";
        let sp3 = detector.detect_spans(n3, &cfg).expect("n3");
        assert!(
            sp3.iter().any(|s| &n3[s.start..s.end] == "山田"),
            "Surname missed: {sp3:?}"
        );
        assert!(
            sp3.iter().any(|s| &n3[s.start..s.end] == "太郎"),
            "Spaced given name after particle missed: {sp3:?}"
        );
    }

    #[test]
    fn r16_13_detects_prefixed_keys_and_url_fragment_tokens() {
        let detector = BuiltinAiDetector::new();
        let cfg = DetectorConfig::default();

        let p1 = "db:pin=1234 / app:password=abc12345";
        let sp1 = detector.detect_spans(p1, &cfg).expect("prefixed keys");
        assert!(
            sp1.iter().any(|s| &p1[s.start..s.end] == "1234"),
            "Prefixed pin missed: {sp1:?}"
        );
        assert!(
            sp1.iter().any(|s| &p1[s.start..s.end] == "abc12345"),
            "Prefixed password missed: {sp1:?}"
        );

        let frag = "https://example.com/app#access_token=AbcDef12345";
        let sp2 = detector.detect_spans(frag, &cfg).expect("fragment token");
        assert!(
            sp2.iter().any(|s| &frag[s.start..s.end] == "AbcDef12345"),
            "URL fragment access_token missed: {sp2:?}"
        );
    }

    #[test]
    fn r16_19_empty_quoted_value_clears_label_window() {
        let detector = BuiltinAiDetector::new();
        let cfg = DetectorConfig::default();

        let text = r#"password: "" normalword"#;
        let spans = detector.detect_spans(text, &cfg).expect("empty quote case");
        assert!(
            !spans.iter().any(|s| &text[s.start..s.end] == "normalword"),
            "Empty quoted value should clear label window and not flag normalword: {spans:?}"
        );
    }

    #[test]
    fn r16_14_preserves_camelcase_sensitive_keys_while_blocking_spin() {
        let detector = BuiltinAiDetector::new();
        let cfg = DetectorConfig::default();

        let camel = "userPassword=Secret12345 accessToken=Tok987654 clientSecret=ClSec999 userPin=9876";
        let sp = detector.detect_spans(camel, &cfg).expect("camelCase keys");
        for expected in ["Secret12345", "Tok987654", "ClSec999", "9876"] {
            assert!(
                sp.iter().any(|s| &camel[s.start..s.end] == expected),
                "camelCase key value missed ({expected}): {sp:?}"
            );
        }

        let safe = "spin: 12345 Chopin: Nocturne";
        let sp_safe = detector.detect_spans(safe, &cfg).expect("safe words");
        assert!(
            sp_safe.is_empty(),
            "False positive on spin/Chopin: {sp_safe:?}"
        );
    }

    #[test]
    fn r16_12_polite_suffix_closes_personal_info_followup_window() {
        let detector = BuiltinAiDetector::new();
        let cfg = DetectorConfig::default();

        let sentence = "氏名は山田です 担当";
        let sp = detector.detect_spans(sentence, &cfg).expect("polite suffix");
        assert!(
            sp.iter().any(|s| &sentence[s.start..s.end] == "山田"),
            "Surname missed: {sp:?}"
        );
        assert!(
            !sp.iter().any(|s| &sentence[s.start..s.end] == "担当"),
            "Follow-up window stayed open after polite suffix: {sp:?}"
        );

        let full = "氏名は山田 太郎";
        let sp2 = detector.detect_spans(full, &cfg).expect("full name");
        assert!(sp2.iter().any(|s| &full[s.start..s.end] == "山田"));
        assert!(sp2.iter().any(|s| &full[s.start..s.end] == "太郎"));
    }

    #[test]
    fn r16_13_preserves_secret_url_inline_assignment() {
        let detector = BuiltinAiDetector::new();
        let cfg = DetectorConfig::default();

        let hook = "webhook_secret=https://internal.corp/hook";
        let sp_hook = detector.detect_spans(hook, &cfg).expect("webhook_secret");
        assert!(
            sp_hook
                .iter()
                .any(|s| &hook[s.start..s.end] == "https://internal.corp/hook"),
            "Secret URL inline assignment missed: {sp_hook:?}"
        );

        let redir = "redirect_url=https://example.com?token=Secret12345";
        let sp_redir = detector.detect_spans(redir, &cfg).expect("redirect_url");
        assert!(
            sp_redir
                .iter()
                .any(|s| &redir[s.start..s.end] == "Secret12345"),
            "Query token in redirect URL missed: {sp_redir:?}"
        );
        assert!(
            !sp_redir
                .iter()
                .any(|s| &redir[s.start..s.end] == "https://example.com?token=Secret12345"),
            "Non-secret redirect URL itself should not be matched wholesale: {sp_redir:?}"
        );

        let frag = "https://example.com/app#access_token=AbcDef12345";
        let sp_frag = detector.detect_spans(frag, &cfg).expect("fragment");
        assert!(
            sp_frag
                .iter()
                .any(|s| &frag[s.start..s.end] == "AbcDef12345"),
            "Fragment access_token missed: {sp_frag:?}"
        );
    }

    #[test]
    fn r24_aud_detector_ai_linear_time_particles_env_address_quotes_and_urls() {
        let detector = BuiltinAiDetector::new();
        let cfg = DetectorConfig::default();

        // AUD-06: split_inline_assignment O(N^2) 回帰なし（200KBを1秒未満）
        let long_colons = "a:b:".repeat(50_000);
        let t0 = Instant::now();
        let _ = detector.detect_spans(&long_colons, &cfg).expect("linear inline");
        assert!(t0.elapsed() < Duration::from_secs(1), "O(N^2) regression");

        // AUD-82: timeout_ms = 0 は短文でもフェイルクローズ
        let zero_cfg = DetectorConfig {
            timeout_ms: 0,
            ..DetectorConfig::default()
        };
        assert!(matches!(
            detector.detect_spans("abc", &zero_cfg),
            Err(DetectorError::TimeoutFailClosed { .. })
        ));

        // AUD-18: 文頭に助詞がある日本語助詞連結
        let ja_cases = [
            ("本日はパスワードはSecret123です", "Secret123"),
            ("私は氏名は山田太郎です", "山田太郎"),
            ("今回は暗証番号は9876です", "9876"),
        ];
        for (input, secret) in ja_cases {
            let sp = detector.detect_spans(input, &cfg).expect("ja particle");
            assert!(
                sp.iter().any(|s| input[s.start..s.end].contains(secret)),
                "Particle missed ({input}): {sp:?}"
            );
        }

        // AUD-19: 全大文字環境変数・連結小文字キー
        let env = "DBPASSWORD=Secret1234 ACCESSTOKEN=Tok987654 CLIENTSECRET=ClSec999 accesstoken=TokLow12";
        let sp_env = detector.detect_spans(env, &cfg).expect("env keys");
        for expected in ["Secret1234", "Tok987654", "ClSec999", "TokLow12"] {
            assert!(
                sp_env.iter().any(|s| &env[s.start..s.end] == expected),
                "Env key value missed ({expected}): {sp_env:?}"
            );
        }

        // AUD-20 / AUD-21 / AUD-22: 多語住所・広い空白桁揃え・クォート内空白パスフレーズ
        let multi = "住所: 東京都 港区 六本木1-2-3 テストビル501 / 氏名　　　　　　山田太郎 / password: \"My Secret Pass\"";
        let sp_multi = detector.detect_spans(multi, &cfg).expect("multi span");
        for expected in ["東京都", "港区", "六本木1-2-3", "テストビル501", "山田太郎", "My Secret Pass"] {
            assert!(
                sp_multi.iter().any(|s| &multi[s.start..s.end] == expected),
                "Multi/space/quote missed ({expected}): {sp_multi:?}"
            );
        }

        // AUD-56 / AUD-57: ラベル+空白+URL本体保護、インライン空クォート抑制
        let url_label = "webhook_secret: https://internal.corp/hook?token=12345";
        let sp_ul = detector.detect_spans(url_label, &cfg).expect("url label");
        assert!(
            sp_ul.iter().any(|s| &url_label[s.start..s.end] == "https://internal.corp/hook?token=12345"),
            "Webhook URL body missed: {sp_ul:?}"
        );

        let empty_q = r#"password="" normalword"#;
        let sp_eq = detector.detect_spans(empty_q, &cfg).expect("empty inline quote");
        assert!(
            !sp_eq.iter().any(|s| &empty_q[s.start..s.end] == "normalword"),
            "Empty inline quote leaked to normalword: {sp_eq:?}"
        );
    }

    #[test]
    fn r29_aud2_detector_ai_fixes_empty_quotes_personal_suffix_hiragana_inline_and_escaped_quotes() {
        let detector = BuiltinAiDetector::new();
        let cfg = DetectorConfig::default();

        // [A-H5]: 末尾空クォートによるトークン丸ごとスキップ回避
        for (input, secret) in [
            ("?api_key=AbcDef123456&note=\"\"", "AbcDef123456"),
            ("https://admin:Sup3rSecr3t!@db.local/?empty=\"\"", "admin:Sup3rSecr3t!"),
            ("password=MySecret1234:tag=\"\"", "MySecret1234"),
        ] {
            let sp = detector.detect_spans(input, &cfg).expect("non-empty composite");
            assert!(
                sp.iter().any(|s| input[s.start..s.end].contains(secret)),
                "Secret skipped ({input}): {sp:?}"
            );
        }

        // [A-H6]: 丁寧語付き個人情報・ひらがな名前保護
        let s1 = "氏名: 山田太郎です 担当";
        let sp1 = detector.detect_spans(s1, &cfg).expect("polite personal name");
        assert!(sp1.iter().any(|s| &s1[s.start..s.end] == "山田太郎"), "{sp1:?}");
        assert!(!sp1.iter().any(|s| &s1[s.start..s.end] == "担当"), "{sp1:?}");

        let s2 = "住所: 東京都港区です 本社";
        let sp2 = detector.detect_spans(s2, &cfg).expect("polite address");
        assert!(sp2.iter().any(|s| &s2[s.start..s.end] == "東京都港区"), "{sp2:?}");
        assert!(!sp2.iter().any(|s| &s2[s.start..s.end] == "本社"), "{sp2:?}");

        let s3 = "氏名: 佐藤 ともこ";
        let sp3 = detector.detect_spans(s3, &cfg).expect("hiragana given name");
        assert!(sp3.iter().any(|s| &s3[s.start..s.end] == "佐藤"), "{sp3:?}");
        assert!(sp3.iter().any(|s| &s3[s.start..s.end] == "ともこ"), "{sp3:?}");

        // [A-H7] & [A-M10]: インラインクォート空白・エスケープ quote・クォート後続個人情報
        let s4 = r#"password="My Secret Pass" normal"#;
        let sp4 = detector.detect_spans(s4, &cfg).expect("inline quoted passphrase");
        assert!(sp4.iter().any(|s| &s4[s.start..s.end] == "My Secret Pass"), "{sp4:?}");
        assert!(!sp4.iter().any(|s| &s4[s.start..s.end] == "normal"), "{sp4:?}");

        let s5 = r#"{"password": "My \"Secret\" Pass"}"#;
        let sp5 = detector.detect_spans(s5, &cfg).expect("escaped quote json");
        assert!(
            sp5.iter().any(|s| &s5[s.start..s.end] == r#"My \"Secret\" Pass"#),
            "{sp5:?}"
        );

        for s6 in ["氏名:\"山田\" 太郎", "氏名は\"山田\" 太郎"] {
            let sp6 = detector.detect_spans(s6, &cfg).expect("quoted personal followup");
            assert!(sp6.iter().any(|s| &s6[s.start..s.end] == "山田"), "{sp6:?}");
            assert!(sp6.iter().any(|s| &s6[s.start..s.end] == "太郎"), "{sp6:?}");
        }
    }

    #[test]
    fn r35_aud3_detector_ai_preceding_particle_and_spaced_quoted_followup() {
        let detector = BuiltinAiDetector::new();
        let cfg = DetectorConfig::default();

        // [A-H3]: 先行助詞がある文でのクォート付き機密値抽出
        let s_part = "本日はパスワードは\"My Secret Pass\"です";
        let sp_part = detector.detect_spans(s_part, &cfg).expect("preceding particle quote");
        assert!(
            sp_part.iter().any(|s| &s_part[s.start..s.end] == "My Secret Pass"),
            "Preceding particle suppressed quoted secret: {sp_part:?}"
        );

        // [A-M1]: 空白ありラベル＋クォート付き個人情報で後続トークンが漏れないこと
        for (input, first, second) in [
            ("氏名: \"山田\" 太郎", "山田", "太郎"),
            ("氏名: 「山田」 太郎", "山田", "太郎"),
            ("住所: \"東京都\" 港区", "東京都", "港区"),
        ] {
            let sp = detector.detect_spans(input, &cfg).expect("spaced quoted personal followup");
            assert!(sp.iter().any(|s| &input[s.start..s.end] == first), "First missing ({input}): {sp:?}");
            assert!(sp.iter().any(|s| &input[s.start..s.end] == second), "Followup leaked ({input}): {sp:?}");
        }
    }

    #[test]
    fn r40_diff_audit_closing_quote_does_not_swallow_following_secret() {
        let detector = BuiltinAiDetector::new();
        let cfg = DetectorConfig::default();

        // [A-3]: 引用文内の「パスワードは"」を閉じクォートではなく開きクォートと誤認し後続の MyPass99 等を漏らさないこと
        let s1 = "msg=\"パスワードは\" password=\"MyPass99\"";
        let sp1 = detector.detect_spans(s1, &cfg).expect("closing quote before secret");
        assert!(
            sp1.iter().any(|s| &s1[s.start..s.end] == "MyPass99"),
            "Secret leaked: {sp1:?}"
        );

        let s2 = "label=\"氏名は\" 氏名=\"山田太郎\"";
        let sp2 = detector.detect_spans(s2, &cfg).expect("closing quote before personal info");
        assert!(
            sp2.iter().any(|s| &s2[s.start..s.end] == "山田太郎"),
            "Personal info leaked: {sp2:?}"
        );

        let s3 = "パスワードは\"SecretValue99\"";
        let sp3 = detector.detect_spans(s3, &cfg).expect("direct particle quote remains detected");
        assert!(
            sp3.iter().any(|s| &s3[s.start..s.end] == "SecretValue99"),
            "Direct particle secret missing: {sp3:?}"
        );
    }
}
