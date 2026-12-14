//! Streaming, zero-upload CSV data-forensics kernel matching SilentDrift `spec/detectors_v1.json`.

use serde::{Deserialize, Serialize};

pub const MAX_LINE_BYTES: usize = 1_048_576; // 1 MiB per CSV record safety ceiling

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DetectorSummary {
    pub detector: String,
    pub category: String,
    pub triggered: bool,
    pub affected_rows: u64,
    pub metric_value: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ScanSummary {
    pub schema_version: String,
    pub row_count: u64,
    pub adjudication_tier: String,
    pub authenticity_score: f64,
    pub structural_hard_hits: u32,
    pub precision_hits: u32,
    pub findings: Vec<DetectorSummary>,
}

pub struct CsvScanner {
    delimiter: u8,
    header: Option<Vec<String>>,
    id_idx: Option<usize>,
    price_idx: Option<usize>,
    pending: Vec<u8>,
    row_count: u64,
    inline_header_or_null_rows: u64,
    pk_null_or_empty: u64,
    pk_date_like: u64,
    price_valid: u64,
    price_f32_noisy: u64,
}

impl CsvScanner {
    pub fn new(delimiter: u8) -> Self {
        Self {
            delimiter,
            header: None,
            id_idx: None,
            price_idx: None,
            pending: Vec::new(),
            row_count: 0,
            inline_header_or_null_rows: 0,
            pk_null_or_empty: 0,
            pk_date_like: 0,
            price_valid: 0,
            price_f32_noisy: 0,
        }
    }

    pub fn push_chunk(&mut self, chunk: &[u8]) -> Result<(), String> {
        self.pending.extend_from_slice(chunk);
        while let Some(pos) = self.pending.iter().position(|&b| b == b'\n') {
            if pos > MAX_LINE_BYTES {
                return Err(format!(
                    "CSV line ({pos} bytes) exceeded MAX_LINE_BYTES ({MAX_LINE_BYTES})."
                ));
            }
            let line_bytes: Vec<u8> = self.pending.drain(..=pos).collect();
            self.process_line(&line_bytes);
        }
        if self.pending.len() > MAX_LINE_BYTES {
            return Err(format!(
                "Unterminated CSV line ({} bytes) exceeded MAX_LINE_BYTES ({MAX_LINE_BYTES}).",
                self.pending.len()
            ));
        }
        Ok(())
    }

    pub fn finish(mut self) -> ScanSummary {
        if !self.pending.is_empty() {
            let tail = std::mem::take(&mut self.pending);
            self.process_line(&tail);
        }

        let total = self.row_count.max(1) as f64;
        let inline_trig = self.inline_header_or_null_rows > 0;
        let pk_rate = (self.pk_null_or_empty + self.pk_date_like) as f64 / total;
        let pk_trig = (self.pk_null_or_empty as f64 / total >= 0.05) || (self.pk_date_like > 0);
        let f32_rate = if self.price_valid > 0 {
            self.price_f32_noisy as f64 / self.price_valid as f64
        } else {
            0.0
        };
        let f32_trig = self.price_valid >= 20 && f32_rate >= 0.05;

        let findings = vec![
            DetectorSummary {
                detector: "inline_headers_and_nulls".to_string(),
                category: "STRUCTURAL_HARD".to_string(),
                triggered: inline_trig,
                affected_rows: self.inline_header_or_null_rows,
                metric_value: (self.inline_header_or_null_rows as f64 / total * 10000.0).round() / 10000.0,
            },
            DetectorSummary {
                detector: "ddmmyy_key_wipe".to_string(),
                category: "STRUCTURAL_HARD".to_string(),
                triggered: pk_trig,
                affected_rows: self.pk_null_or_empty + self.pk_date_like,
                metric_value: (pk_rate * 100000.0).round() / 100000.0,
            },
            DetectorSummary {
                detector: "float32_quantization".to_string(),
                category: "FINANCIAL_PRECISION".to_string(),
                triggered: f32_trig,
                affected_rows: self.price_f32_noisy,
                metric_value: (f32_rate * 10000.0).round() / 10000.0,
            },
        ];

        let structural_hard_hits = findings
            .iter()
            .filter(|f| f.category == "STRUCTURAL_HARD" && f.triggered)
            .count() as u32;
        let precision_hits = findings
            .iter()
            .filter(|f| f.category == "FINANCIAL_PRECISION" && f.triggered)
            .count() as u32;

        let adjudication_tier = if structural_hard_hits >= 1 {
            "TIER_3_HARD_REFUSAL"
        } else if precision_hits >= 1 {
            "TIER_2_PROBABILISTIC"
        } else {
            "TIER_1_DETERMINISTIC"
        }
        .to_string();

        let penalty = (structural_hard_hits as f64 * 0.40) + (precision_hits as f64 * 0.15);
        let authenticity_score = ((1.0 - penalty).max(0.0) * 10000.0).round() / 10000.0;

        ScanSummary {
            schema_version: "1.0".to_string(),
            row_count: self.row_count,
            adjudication_tier,
            authenticity_score,
            structural_hard_hits,
            precision_hits,
            findings,
        }
    }

    fn process_line(&mut self, raw: &[u8]) {
        let s = String::from_utf8_lossy(raw);
        let trimmed = s.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.trim().is_empty() {
            return;
        }
        let cols = split_csv_line(trimmed, self.delimiter as char);
        if self.header.is_none() {
            let cleaned: Vec<String> = cols
                .into_iter()
                .enumerate()
                .map(|(i, c)| {
                    if i == 0 {
                        c.trim_start_matches('\u{feff}').trim().to_string()
                    } else {
                        c.trim().to_string()
                    }
                })
                .collect();
            self.id_idx = cleaned.iter().position(|c| {
                let lc = c.to_ascii_lowercase();
                lc.contains("order_id") || lc == "id" || lc == "txn_id" || lc == "trans_num"
            });
            self.price_idx = cleaned.iter().position(|c| {
                let lc = c.to_ascii_lowercase();
                lc.contains("price") || lc.contains("amount") || lc == "amt"
            });
            self.header = Some(cleaned);
            return;
        }

        self.row_count += 1;
        let hdr = self.header.as_ref().unwrap();
        let all_null = cols.iter().all(|c| {
            let t = c.trim();
            t.is_empty() || t.eq_ignore_ascii_case("null") || t.eq_ignore_ascii_case("nan")
        });
        let matches_header = !hdr.is_empty()
            && cols.len() >= hdr.len()
            && hdr
                .iter()
                .zip(cols.iter())
                .all(|(h, v)| h.eq_ignore_ascii_case(v.trim()));
        if all_null || matches_header {
            self.inline_header_or_null_rows += 1;
        }

        if let Some(idx) = self.id_idx {
            if let Some(val) = cols.get(idx) {
                let v = val.trim();
                if v.is_empty() || v.eq_ignore_ascii_case("null") {
                    self.pk_null_or_empty += 1;
                } else if is_iso_date_only(v) {
                    self.pk_date_like += 1;
                }
            }
        }

        if let Some(idx) = self.price_idx {
            if let Some(val) = cols.get(idx) {
                let v = val.trim().replace(',', "");
                if let Ok(f) = v.parse::<f64>() {
                    if f.is_finite() {
                        self.price_valid += 1;
                        if is_float32_noise(&v, f) {
                            self.price_f32_noisy += 1;
                        }
                    }
                }
            }
        }
    }
}

fn split_csv_line(line: &str, delim: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '"' {
            if in_quotes && chars.peek() == Some(&'"') {
                cur.push('"');
                chars.next();
            } else {
                in_quotes = !in_quotes;
            }
        } else if ch == delim && !in_quotes {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(ch);
        }
    }
    out.push(cur);
    out
}

fn is_iso_date_only(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[0..4].iter().all(|c| c.is_ascii_digit())
        && b[5..7].iter().all(|c| c.is_ascii_digit())
        && b[8..10].iter().all(|c| c.is_ascii_digit())
}

fn is_float32_noise(raw: &str, val: f64) -> bool {
    let Some(dot) = raw.find('.') else {
        return false;
    };
    let frac_len = raw.len() - dot - 1;
    if frac_len < 6 {
        return false;
    }
    let f32_roundtrip = (val as f32) as f64;
    let diff = (val - f32_roundtrip).abs();
    let rounded2 = (val * 100.0).round() / 100.0;
    diff < 1e-9 && (val - rounded2).abs() > 1e-9 && (val - rounded2).abs() < 1e-3
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_csv_passes_tier1() {
        let mut sc = CsvScanner::new(b',');
        sc.push_chunk(b"Order_ID,Price_Each\n1001,19.99\n1002,49.95\n")
            .unwrap();
        let res = sc.finish();
        assert_eq!(res.adjudication_tier, "TIER_1_DETERMINISTIC");
        assert_eq!(res.row_count, 2);
        assert_eq!(res.structural_hard_hits, 0);
    }

    #[test]
    fn inline_header_and_date_key_trigger_tier3() {
        let mut sc = CsvScanner::new(b',');
        sc.push_chunk(
            b"Order_ID,Price_Each\n1001,19.99\nOrder_ID,Price_Each\n2026-01-01,29.99\n",
        )
        .unwrap();
        let res = sc.finish();
        assert_eq!(res.adjudication_tier, "TIER_3_HARD_REFUSAL");
        assert_eq!(res.structural_hard_hits, 2);
    }

    #[test]
    fn float32_quantization_triggers_tier2() {
        let mut sc = CsvScanner::new(b',');
        let mut data = String::from("Order_ID,Price_Each\n");
        for i in 0..30 {
            let f32_str = format!("{}", (19.99_f32) as f64);
            data.push_str(&format!("{},{}\n", 1000 + i, f32_str));
        }
        sc.push_chunk(data.as_bytes()).unwrap();
        let res = sc.finish();
        assert_eq!(res.adjudication_tier, "TIER_2_PROBABILISTIC");
        assert_eq!(res.precision_hits, 1);
    }
}
