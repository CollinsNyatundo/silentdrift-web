//! Streaming, zero-upload CSV data-forensics kernel matching SilentDrift `spec/detectors_v1.json`.

use serde::{Deserialize, Serialize};

pub const MAX_LINE_BYTES: usize = 1_048_576; // 1 MiB per CSV record safety ceiling
const MACRO_F32_MAX: f64 = 16_777_216.0; // 2^24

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
    scan_pos: usize,
    in_quotes: bool,
    field_start: bool,
    poisoned: bool,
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
            scan_pos: 0,
            in_quotes: false,
            field_start: true,
            poisoned: false,
            row_count: 0,
            inline_header_or_null_rows: 0,
            pk_null_or_empty: 0,
            pk_date_like: 0,
            price_valid: 0,
            price_f32_noisy: 0,
        }
    }

    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    fn poison_with(&mut self, msg: String) -> Result<(), String> {
        self.poisoned = true;
        self.pending.clear();
        self.scan_pos = 0;
        self.in_quotes = false;
        self.field_start = true;
        Err(msg)
    }

    pub fn push_chunk(&mut self, chunk: &[u8]) -> Result<(), String> {
        if self.poisoned {
            return Err("Scanner is poisoned after a previous error.".to_string());
        }
        if chunk.is_empty() {
            return Ok(());
        }

        self.pending.extend_from_slice(chunk);

        let mut cursor: usize = 0;
        let mut i: usize = self.scan_pos;
        let len = self.pending.len();
        let delim = self.delimiter;

        while i < len {
            if i == cursor && !self.in_quotes && self.field_start {
                let rem = &self.pending[i..];
                if rem.starts_with(b"\xEF\xBB\xBF") {
                    i += 3;
                    continue;
                }
                if rem.len() < 3 && b"\xEF\xBB\xBF".starts_with(rem) {
                    break;
                }
            }
            let b = self.pending[i];
            if self.in_quotes {
                if b == b'"' {
                    if i + 1 >= len {
                        // Defer deciding whether this is an escaped "" or closing quote until next chunk/finish
                        break;
                    }
                    if self.pending[i + 1] == b'"' {
                        i += 2;
                        continue;
                    }
                    self.in_quotes = false;
                    self.field_start = false;
                }
                if (i - cursor + 1) > MAX_LINE_BYTES {
                    let rec_len = i - cursor + 1;
                    return self.poison_with(format!(
                        "CSV record ({rec_len} bytes) exceeded MAX_LINE_BYTES ({MAX_LINE_BYTES})."
                    ));
                }
                i += 1;
                continue;
            }

            if b == b'"' && self.field_start {
                self.in_quotes = true;
                self.field_start = false;
                if (i - cursor + 1) > MAX_LINE_BYTES {
                    let rec_len = i - cursor + 1;
                    return self.poison_with(format!(
                        "CSV record ({rec_len} bytes) exceeded MAX_LINE_BYTES ({MAX_LINE_BYTES})."
                    ));
                }
                i += 1;
                continue;
            }

            if b == b'\n' || b == b'\r' {
                if b == b'\r' && i + 1 >= len {
                    // Defer to check if next chunk starts with '\n'
                    break;
                }
                let rec_end_excl = i;
                let term_len = if b == b'\r' && i + 1 < len && self.pending[i + 1] == b'\n' {
                    2
                } else {
                    1
                };
                let rec_len = (rec_end_excl - cursor) + term_len;
                if rec_len > MAX_LINE_BYTES {
                    return self.poison_with(format!(
                        "CSV line ({rec_len} bytes) exceeded MAX_LINE_BYTES ({MAX_LINE_BYTES})."
                    ));
                }
                let line_slice = self.pending[cursor..rec_end_excl].to_vec();
                self.process_line(&line_slice);
                cursor = rec_end_excl + term_len;
                i = cursor;
                self.field_start = true;
                continue;
            }

            if b == delim {
                self.field_start = true;
            } else {
                self.field_start = false;
            }

            if (i - cursor + 1) > MAX_LINE_BYTES {
                let rec_len = i - cursor + 1;
                return self.poison_with(format!(
                    "CSV line ({rec_len} bytes) exceeded MAX_LINE_BYTES ({MAX_LINE_BYTES})."
                ));
            }
            i += 1;
        }

        if cursor > 0 {
            self.pending.drain(..cursor);
            i -= cursor;
        }
        self.scan_pos = i;

        if self.pending.len() > MAX_LINE_BYTES {
            let rem = self.pending.len();
            return self.poison_with(format!(
                "Unterminated CSV line ({rem} bytes) exceeded MAX_LINE_BYTES ({MAX_LINE_BYTES})."
            ));
        }
        Ok(())
    }

    pub fn finish(mut self) -> ScanSummary {
        if !self.poisoned && !self.pending.is_empty() {
            let mut tail = std::mem::take(&mut self.pending);
            if tail.ends_with(b"\r\n") {
                tail.truncate(tail.len() - 2);
            } else if tail.ends_with(b"\n") || tail.ends_with(b"\r") {
                tail.truncate(tail.len() - 1);
            }
            self.process_line(&tail);
        }

        let total = self.row_count.max(1) as f64;
        let (inline_trig, inline_metric) = if self.row_count == 0 {
            (true, 1.0)
        } else {
            let trig = self.inline_header_or_null_rows > 0;
            let metric =
                (self.inline_header_or_null_rows as f64 / total * 1_000_000.0).round() / 1_000_000.0;
            (trig, metric)
        };
        let pk_rate = (self.pk_null_or_empty + self.pk_date_like) as f64 / total;
        let pk_trig = self.row_count > 0
            && ((self.pk_null_or_empty as f64 / total >= 0.05) || (self.pk_date_like > 0));
        let f32_rate = if self.price_valid > 0 {
            self.price_f32_noisy as f64 / self.price_valid as f64
        } else {
            0.0
        };
        let f32_trig = self.price_valid > 0 && f32_rate >= 0.05;

        let findings = vec![
            DetectorSummary {
                detector: "inline_headers_and_nulls".to_string(),
                category: "STRUCTURAL_HARD".to_string(),
                triggered: inline_trig,
                affected_rows: self.inline_header_or_null_rows,
                metric_value: inline_metric,
            },
            DetectorSummary {
                detector: "ddmmyy_key_wipe".to_string(),
                category: "STRUCTURAL_HARD".to_string(),
                triggered: pk_trig,
                affected_rows: self.pk_null_or_empty + self.pk_date_like,
                metric_value: (pk_rate * 10000.0).round() / 10000.0,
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
        let trimmed = s.trim_end_matches(&['\r', '\n'][..]).trim_start_matches('\u{feff}');
        if self.header.is_none() {
            if trimmed.trim().is_empty() {
                return;
            }
            let cols = split_csv_line(trimmed, self.delimiter as char);
            let cleaned: Vec<String> = cols.into_iter().map(|c| c.trim().to_string()).collect();
            self.id_idx = resolve_id_col(&cleaned);
            self.price_idx = resolve_price_col(&cleaned);
            self.header = Some(cleaned);
            return;
        }

        // After header is parsed, blank body lines are all-NULL rows (matches Python firewall)
        if trimmed.trim().is_empty() {
            self.row_count += 1;
            self.inline_header_or_null_rows += 1;
            if self.id_idx.is_some() {
                self.pk_null_or_empty += 1;
            }
            return;
        }

        let cols = split_csv_line(trimmed, self.delimiter as char);

        self.row_count += 1;
        let hdr = self.header.as_ref().unwrap();
        let all_null = cols.iter().all(|c| {
            let t = c.trim();
            t.is_empty() || t.eq_ignore_ascii_case("null") || t.eq_ignore_ascii_case("nan")
        });
        let matched_cols = hdr
            .iter()
            .zip(cols.iter())
            .filter(|(h, v)| h.eq_ignore_ascii_case(v.trim()))
            .count();
        let matches_header = !hdr.is_empty()
            && (matched_cols >= 2 || (hdr.len() == 1 && matched_cols == 1));
        if all_null || matches_header {
            self.inline_header_or_null_rows += 1;
        }

        if let Some(idx) = self.id_idx {
            let v = cols.get(idx).map(|s| s.trim()).unwrap_or("");
            if v.is_empty()
                || v.eq_ignore_ascii_case("null")
                || v.eq_ignore_ascii_case("nan")
            {
                self.pk_null_or_empty += 1;
            } else if is_iso_date_only(v) {
                self.pk_date_like += 1;
            }
        }

        if let Some(idx) = self.price_idx {
            if let Some(val) = cols.get(idx) {
                if let Some((clean_str, f)) = parse_price(val, self.delimiter) {
                    if f.is_finite() {
                        self.price_valid += 1;
                        if is_float32_noise(&clean_str, f) {
                            self.price_f32_noisy += 1;
                        }
                    }
                }
            }
        }
    }
}

fn resolve_id_col(cols: &[String]) -> Option<usize> {
    const EXACT: &[&str] = &[
        "order_id",
        "order id",
        "id",
        "txn_id",
        "trans_num",
        "transaction_id",
        "invoice_id",
        "invoiceno",
    ];
    for target in EXACT {
        if let Some(idx) = cols
            .iter()
            .position(|c| c.to_ascii_lowercase() == *target)
        {
            return Some(idx);
        }
    }
    cols.iter().position(|c| {
        let lc = c.to_ascii_lowercase();
        (lc.contains("order_id") || lc.contains("transaction_id") || lc.contains("invoice_id"))
            && !lc.contains("product")
            && !lc.contains("customer")
            && !lc.contains("user")
    })
}

fn resolve_price_col(cols: &[String]) -> Option<usize> {
    const EXACT: &[&str] = &[
        "price_each",
        "price each",
        "unit_price",
        "unitprice",
        "price",
        "amount",
        "total_amount",
        "amt",
    ];
    for target in EXACT {
        if let Some(idx) = cols
            .iter()
            .position(|c| c.to_ascii_lowercase() == *target)
        {
            return Some(idx);
        }
    }
    const EXCLUDE: &[&str] = &[
        "currency",
        "code",
        "type",
        "tier",
        "status",
        "date",
        "time",
        "id",
        "name",
        "desc",
        "unit",
    ];
    cols.iter().position(|c| {
        let lc = c.to_ascii_lowercase();
        let matches = lc.contains("price") || lc.contains("amount") || lc == "amt";
        matches && !EXCLUDE.iter().any(|ex| lc.contains(ex))
    })
}

fn parse_price(raw: &str, delimiter: u8) -> Option<(String, f64)> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let (neg, rest) = if let Some(r) = s.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = s.strip_prefix('+') {
        (false, r)
    } else {
        (false, s)
    };
    let rest = rest.trim_start_matches(&['$', '€', '£', '¥', ' '][..]).trim();
    let (neg2, body) = if !neg {
        if let Some(r) = rest.strip_prefix('-') {
            (true, r.trim())
        } else {
            (false, rest)
        }
    } else {
        (true, rest)
    };
    if body.is_empty() {
        return None;
    }
    let normalized_abs = if delimiter == b';' && body.contains(',') {
        if body.contains('.') {
            if body.rfind(',') > body.rfind('.') {
                body.replace('.', "").replace(',', ".")
            } else {
                body.replace(',', "")
            }
        } else {
            body.replace(',', ".")
        }
    } else {
        body.replace(',', "")
    };
    let normalized = if neg2 {
        format!("-{normalized_abs}")
    } else {
        normalized_abs
    };
    let val = normalized.parse::<f64>().ok()?;
    Some((normalized, val))
}

fn split_csv_line(line: &str, delim: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut at_field_start = true;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '"' {
            if in_quotes {
                if chars.peek() == Some(&'"') {
                    cur.push('"');
                    chars.next();
                } else {
                    in_quotes = false;
                }
            } else if at_field_start {
                in_quotes = true;
                at_field_start = false;
            } else {
                // Unescaped quote inside an unquoted field (e.g., `5" pipe`) — treat literally
                cur.push('"');
            }
        } else if ch == delim && !in_quotes {
            out.push(std::mem::take(&mut cur));
            at_field_start = true;
        } else {
            cur.push(ch);
            at_field_start = false;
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
    if !val.is_finite() || val.abs() >= MACRO_F32_MAX {
        return false;
    }
    // Exclude exponent characters when counting fractional digits
    let mantissa = raw.split(&['e', 'E'][..]).next().unwrap_or(raw);
    let Some(dot) = mantissa.find('.') else {
        return false;
    };
    let frac_len = mantissa.len() - dot - 1;
    if frac_len < 6 {
        return false;
    }
    // Mirror Python `firewall.count_float32_noise_values` across 2- and 3-decimal currencies
    let r2 = (val * 100.0).round() / 100.0;
    let r3 = (val * 1000.0).round() / 1000.0;
    let clean = (val - r2).abs() <= 1e-9 || (val - r3).abs() <= 1e-9;
    if clean {
        return false;
    }
    let f32_self = (val as f32) as f64;
    let is_f32_exact = (val - f32_self).abs() < 1e-12;
    let f32_r2 = (r2 as f32) as f64;
    let f32_r3 = (r3 as f32) as f64;
    let matches_f32_quant = ((val - r2).abs() > 1e-8 && (val - f32_r2).abs() < 1e-10)
        || ((val - r3).abs() > 1e-8 && (val - f32_r3).abs() < 1e-10);
    is_f32_exact && matches_f32_quant
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Deserialize)]
    struct ParitySpec {
        parity_cases: Vec<ParityCase>,
    }

    #[derive(Deserialize)]
    struct ParityCase {
        name: String,
        csv: String,
        #[serde(default = "default_delim")]
        delimiter: u8,
        expected_tier: String,
    }

    fn default_delim() -> u8 {
        b','
    }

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
    fn empty_and_header_only_csv_trigger_tier3() {
        for input in [b"" as &[u8], b"Order_ID,Price_Each\n"] {
            let mut sc = CsvScanner::new(b',');
            sc.push_chunk(input).unwrap();
            let res = sc.finish();
            assert_eq!(res.adjudication_tier, "TIER_3_HARD_REFUSAL");
            assert_eq!(res.authenticity_score, 0.6);
            assert_eq!(res.row_count, 0);
        }
    }

    #[test]
    fn multiline_quoted_fields_and_midfield_quotes() {
        let csv = b"Order_ID,Notes,Price_Each\n1001,\"Line 1\nLine 2\",19.99\n1002,5\" pipe,29.95\n";
        let mut sc = CsvScanner::new(b',');
        // Feed 1 byte at a time to stress chunk boundaries
        for b in csv {
            sc.push_chunk(&[*b]).unwrap();
        }
        let res = sc.finish();
        assert_eq!(res.adjudication_tier, "TIER_1_DETERMINISTIC");
        assert_eq!(res.row_count, 2);
    }

    #[test]
    fn blank_body_lines_and_bom_inline_header_caught() {
        let csv = "\u{feff}Order_ID,Price_Each\n1001,19.99\n\n\u{feff}Order_ID,Price_Each\n1002,29.99\n";
        let mut sc = CsvScanner::new(b',');
        sc.push_chunk(csv.as_bytes()).unwrap();
        let res = sc.finish();
        assert_eq!(res.adjudication_tier, "TIER_3_HARD_REFUSAL");
        assert_eq!(res.findings[0].affected_rows, 2);
    }

    #[test]
    fn float32_quantization_3dec_and_no_exact_binary_fp() {
        let mut sc_clean = CsvScanner::new(b',');
        sc_clean
            .push_chunk(b"Order_ID,Price_Each\n1001,1.0009765625\n1002,19.995\n1003,1.5e-7\n")
            .unwrap();
        let clean = sc_clean.finish();
        assert_eq!(clean.adjudication_tier, "TIER_1_DETERMINISTIC");

        let mut sc_dirty = CsvScanner::new(b',');
        let f32_kwd = format!("{}", (19.995_f32) as f64);
        let csv = format!("Order_ID,Price_Each\n1001,{f32_kwd}\n");
        sc_dirty.push_chunk(csv.as_bytes()).unwrap();
        let dirty = sc_dirty.finish();
        assert_eq!(dirty.adjudication_tier, "TIER_2_PROBABILISTIC");
        assert_eq!(dirty.precision_hits, 1);
    }

    #[test]
    fn cr_only_and_poisoned_max_line_bytes() {
        let mut sc_cr = CsvScanner::new(b',');
        sc_cr
            .push_chunk(b"Order_ID,Price_Each\r1001,19.99\r1002,29.99\r")
            .unwrap();
        let res = sc_cr.finish();
        assert_eq!(res.adjudication_tier, "TIER_1_DETERMINISTIC");
        assert_eq!(res.row_count, 2);

        let mut sc_big = CsvScanner::new(b',');
        let huge = vec![b'a'; MAX_LINE_BYTES + 1];
        assert!(sc_big.push_chunk(&huge).is_err());
        assert!(sc_big.is_poisoned());
        assert!(sc_big.push_chunk(b"Order_ID,Price_Each\n").is_err());
    }

    #[test]
    fn quoted_bom_headers_and_negative_eu_prices() {
        let csv = "\u{feff}\"Order_ID\",\"Price_Each\"\n1001,\"-$19.99\"\n\u{feff}\"Order_ID\",\"Price_Each\"\n";
        let mut sc = CsvScanner::new(b',');
        for b in csv.as_bytes() {
            sc.push_chunk(&[*b]).unwrap();
        }
        let res = sc.finish();
        assert_eq!(res.adjudication_tier, "TIER_3_HARD_REFUSAL");
        assert_eq!(res.findings[0].affected_rows, 1);

        let (_, p_neg) = parse_price("-$19.99", b',').unwrap();
        assert!((p_neg - (-19.99)).abs() < 1e-9);
        let (_, p_eu) = parse_price("-€1.234,56", b';').unwrap();
        assert!((p_eu - (-1234.56)).abs() < 1e-9);
    }

    #[test]
    fn spec_detectors_v1_parity_whole_and_byte_stream() {
        let raw = include_str!("../../../spec/detectors_v1.json");
        let spec: ParitySpec = serde_json::from_str(raw).expect("valid detectors_v1.json");
        assert!(spec.parity_cases.len() >= 6);
        for case in &spec.parity_cases {
            let mut whole = CsvScanner::new(case.delimiter);
            whole.push_chunk(case.csv.as_bytes()).unwrap();
            let r1 = whole.finish();
            assert_eq!(
                r1.adjudication_tier, case.expected_tier,
                "whole-chunk mismatch on {}",
                case.name
            );

            let mut bytewise = CsvScanner::new(case.delimiter);
            for b in case.csv.as_bytes() {
                bytewise.push_chunk(&[*b]).unwrap();
            }
            let r2 = bytewise.finish();
            assert_eq!(r1, r2, "bytewise chunk mismatch on {}", case.name);
        }
    }
}
