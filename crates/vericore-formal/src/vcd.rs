//! IEEE 1364 VCD counterexample generation (from BTOR2 witnesses) and VCD trace analysis.
//!
//! Produces standard `.vcd` waveforms directly loadable by Surfer (WCP) and GTKWave, and extracts
//! compact trigger-cycle + key-signal summaries for LSP/RPC diagnostics.

use crate::config::{VcdCounterexampleSummary, VcdSignalSample};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

/// A signal declared in a BTOR2 model (state or input node).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtorSignal {
    pub index: usize,
    pub name: String,
    pub width: u32,
    pub is_state: bool,
}

/// Parses BTOR2 sort widths and named `input`/`state` declarations in declaration order.
#[must_use]
pub fn parse_btor2_signals(btor2_text: &str) -> (Vec<BtorSignal>, Vec<BtorSignal>) {
    let mut sort_widths: BTreeMap<u64, u32> = BTreeMap::new();
    let mut states = Vec::new();
    let mut inputs = Vec::new();

    for raw_line in btor2_text.lines() {
        let line = raw_line.split(';').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 3 {
            continue;
        }
        let Ok(id) = toks[0].parse::<u64>() else {
            continue;
        };
        match toks[1] {
            "sort" if toks.len() >= 4 && toks[2] == "bitvec" => {
                if let Ok(w) = toks[3].parse::<u32>() {
                    sort_widths.insert(id, w.max(1));
                }
            }
            "state" => {
                let width = toks
                    .get(2)
                    .and_then(|s| s.parse::<u64>().ok())
                    .and_then(|sid| sort_widths.get(&sid).copied())
                    .unwrap_or(1);
                let idx = states.len();
                let name = toks
                    .get(3)
                    .map(|s| sanitize_vcd_name(s))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("state_{idx}"));
                states.push(BtorSignal {
                    index: idx,
                    name,
                    width,
                    is_state: true,
                });
            }
            "input" => {
                let width = toks
                    .get(2)
                    .and_then(|s| s.parse::<u64>().ok())
                    .and_then(|sid| sort_widths.get(&sid).copied())
                    .unwrap_or(1);
                let idx = inputs.len();
                let name = toks
                    .get(3)
                    .map(|s| sanitize_vcd_name(s))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("input_{idx}"));
                inputs.push(BtorSignal {
                    index: idx,
                    name,
                    width,
                    is_state: false,
                });
            }
            _ => {}
        }
    }

    (states, inputs)
}

/// Converts a BTOR2 witness (`rIC3` / `btormc` format) into a valid IEEE 1364 `.vcd` file.
///
/// Witness format reference:
/// - `sat` header + property IDs (`b0`, `j0`, ...)
/// - `#<cycle>` initial state assignments (`<state_idx> <bits> [name]`)
/// - `@<cycle>` primary input assignments (`<input_idx> <bits> [name]`)
/// - `.` terminator
pub fn write_btor2_witness_vcd(
    module_name: &str,
    btor2_text: &str,
    witness_text: &str,
    out_vcd: &Path,
) -> Result<VcdCounterexampleSummary, String> {
    let (mut states, mut inputs) = parse_btor2_signals(btor2_text);

    // Map cycle -> (signal_name -> value_bits)
    let mut frames: BTreeMap<u32, BTreeMap<String, String>> = BTreeMap::new();
    let mut signal_widths: BTreeMap<String, u32> = BTreeMap::new();
    for s in states.iter().chain(inputs.iter()) {
        signal_widths.insert(s.name.clone(), s.width);
    }

    let mut cur_cycle: u32 = 0;
    let mut in_state_section = false;

    for raw_line in witness_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line == "sat" || line == "." || line.starts_with(';') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('#') {
            if let Ok(cyc) = rest.trim().parse::<u32>() {
                cur_cycle = cyc;
                in_state_section = true;
                frames.entry(cur_cycle).or_default();
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix('@') {
            if let Ok(cyc) = rest.trim().parse::<u32>() {
                cur_cycle = cyc;
                in_state_section = false;
                frames.entry(cur_cycle).or_default();
            }
            continue;
        }
        // Skip property tag lines like `b0` or `j0`.
        if (line.starts_with('b') || line.starts_with('j'))
            && line[1..].chars().all(|c| c.is_ascii_digit())
        {
            continue;
        }

        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 2 {
            continue;
        }
        let Ok(idx) = toks[0].parse::<usize>() else {
            continue;
        };
        let raw_bits = toks[1];
        if !raw_bits
            .chars()
            .all(|c| matches!(c, '0' | '1' | 'x' | 'X' | 'z' | 'Z'))
        {
            continue;
        }

        let explicit_name = toks.get(2).map(|s| sanitize_vcd_name(s));
        let sig_name = if in_state_section {
            if let Some(s) = states.get(idx) {
                s.name.clone()
            } else {
                let n = explicit_name.unwrap_or_else(|| format!("state_{idx}"));
                let w = raw_bits.len() as u32;
                states.push(BtorSignal {
                    index: idx,
                    name: n.clone(),
                    width: w.max(1),
                    is_state: true,
                });
                n
            }
        } else if let Some(inp) = inputs.get(idx) {
            inp.name.clone()
        } else {
            let n = explicit_name.unwrap_or_else(|| format!("input_{idx}"));
            let w = raw_bits.len() as u32;
            inputs.push(BtorSignal {
                index: idx,
                name: n.clone(),
                width: w.max(1),
                is_state: false,
            });
            n
        };

        let width = signal_widths
            .entry(sig_name.clone())
            .or_insert_with(|| (raw_bits.len() as u32).max(1));
        if raw_bits.len() as u32 > *width {
            *width = raw_bits.len() as u32;
        }

        frames
            .entry(cur_cycle)
            .or_default()
            .insert(sig_name, raw_bits.to_ascii_lowercase());
    }

    if frames.is_empty() {
        frames.insert(0, BTreeMap::new());
    }

    // Assign deterministic compact VCD identifier codes (`!`, `"`, ..., `~`, `!!`, ...).
    let mut name_to_code: BTreeMap<String, String> = BTreeMap::new();
    for (i, name) in signal_widths.keys().enumerate() {
        name_to_code.insert(name.clone(), encode_vcd_id(i));
    }

    let safe_mod = sanitize_vcd_name(module_name);
    let scope_name = if safe_mod.is_empty() {
        "dut"
    } else {
        safe_mod.as_str()
    };

    let mut vcd = String::new();
    vcd.push_str("$date\n    Generated by CI-VeriCore Formal Worker\n$end\n");
    vcd.push_str("$version\n    CI-VeriCore Auto-Formal VCD 1.0\n$end\n");
    vcd.push_str("$timescale 1ns $end\n");
    let _ = writeln!(vcd, "$scope module {scope_name} $end");
    for (name, width) in &signal_widths {
        if let Some(code) = name_to_code.get(name) {
            let _ = writeln!(vcd, "$var wire {width} {code} {name} $end");
        }
    }
    vcd.push_str("$upscope $end\n");
    vcd.push_str("$enddefinitions $end\n");

    for (cyc, assigns) in &frames {
        let ts = u64::from(*cyc) * 10;
        let _ = writeln!(vcd, "#{ts}");
        if *cyc == 0 {
            vcd.push_str("$dumpvars\n");
        }
        for (name, bits) in assigns {
            let Some(code) = name_to_code.get(name) else {
                continue;
            };
            let width = signal_widths.get(name).copied().unwrap_or(1);
            if width <= 1 {
                let ch = bits.chars().last().unwrap_or('0');
                let _ = writeln!(vcd, "{ch}{code}");
            } else {
                let _ = writeln!(vcd, "b{bits} {code}");
            }
        }
        if *cyc == 0 {
            vcd.push_str("$end\n");
        }
    }

    if let Some(parent) = out_vcd.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "failed to create VCD parent dir '{}': {e}",
                parent.display()
            )
        })?;
    }
    fs::write(out_vcd, &vcd)
        .map_err(|e| format!("failed to write VCD '{}': {e}", out_vcd.display()))?;

    analyze_vcd(out_vcd)
}

/// Parses any IEEE 1364 `.vcd` waveform and extracts trigger cycle + key signal transitions.
pub fn analyze_vcd(vcd_path: &Path) -> Result<VcdCounterexampleSummary, String> {
    let raw = fs::read_to_string(vcd_path)
        .map_err(|e| format!("failed to read VCD '{}': {e}", vcd_path.display()))?;

    let mut id_to_sig: BTreeMap<String, (String, u32)> = BTreeMap::new();
    let mut scope_stack: Vec<String> = Vec::new();
    let mut in_defs = true;
    let mut timestamps: Vec<u64> = Vec::new();
    let mut current_vals: BTreeMap<String, String> = BTreeMap::new();
    let mut prev_vals: BTreeMap<String, String> = BTreeMap::new();
    let mut last_step_vals: BTreeMap<String, String> = BTreeMap::new();

    for raw_line in raw.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if in_defs {
            if line.starts_with("$scope") {
                let toks: Vec<&str> = line.split_whitespace().collect();
                if toks.len() >= 3 {
                    scope_stack.push(toks[2].to_string());
                }
            } else if line.starts_with("$upscope") {
                scope_stack.pop();
            } else if line.starts_with("$var") {
                // Format: $var <type> <size> <id> <reference> [bitrange] $end
                let toks: Vec<&str> = line.split_whitespace().collect();
                if toks.len() >= 5 {
                    let width = toks[2].parse::<u32>().unwrap_or(1).max(1);
                    let id = toks[3].to_string();
                    let ref_name = toks[4];
                    let full_name = if scope_stack.len() > 1 {
                        format!("{}.{}", scope_stack[1..].join("."), ref_name)
                    } else {
                        ref_name.to_string()
                    };
                    id_to_sig.entry(id).or_insert((full_name, width));
                }
            } else if line.contains("$enddefinitions") {
                in_defs = false;
            }
            continue;
        }

        if let Some(ts_str) = line.strip_prefix('#') {
            if let Ok(ts) = ts_str.trim().parse::<u64>() {
                if !timestamps.is_empty() {
                    prev_vals = last_step_vals.clone();
                }
                timestamps.push(ts);
                last_step_vals = current_vals.clone();
            }
            continue;
        }
        if line.starts_with('$') {
            continue;
        }

        // Vector change: `b1010 <id>` or `B1010 <id>`
        if let Some(rest) = line.strip_prefix('b').or_else(|| line.strip_prefix('B')) {
            let mut parts = rest.split_whitespace();
            if let (Some(bits), Some(id)) = (parts.next(), parts.next()) {
                current_vals.insert(id.to_string(), format_vcd_bits(bits));
                last_step_vals.insert(id.to_string(), format_vcd_bits(bits));
            }
            continue;
        }

        // Scalar change: `0!`, `1"`, `x#`, `z$`
        let first = line.as_bytes()[0];
        if matches!(first, b'0' | b'1' | b'x' | b'X' | b'z' | b'Z') && line.len() >= 2 {
            let val = (first as char).to_ascii_lowercase().to_string();
            let id = line[1..].trim().to_string();
            current_vals.insert(id.clone(), val.clone());
            last_step_vals.insert(id, val);
        }
    }

    let total_cycles = timestamps.len().max(1) as u32;
    let trigger_cycle = total_cycles.saturating_sub(1);

    let mut samples: Vec<VcdSignalSample> = Vec::new();
    for (id, (sig_name, width)) in &id_to_sig {
        if let Some(val) = current_vals.get(id) {
            let prev = prev_vals.get(id).cloned().filter(|p| p != val);
            samples.push(VcdSignalSample {
                signal: sig_name.clone(),
                width: *width,
                value: val.clone(),
                prev_value: prev,
            });
        }
    }

    // Prioritize signals that changed on the trigger cycle, then deterministic name order.
    samples.sort_by(|a, b| {
        b.prev_value
            .is_some()
            .cmp(&a.prev_value.is_some())
            .then_with(|| a.signal.cmp(&b.signal))
    });
    samples.truncate(24);

    Ok(VcdCounterexampleSummary {
        vcd_path: vcd_path.to_path_buf(),
        total_cycles,
        trigger_cycle,
        key_signals: samples,
    })
}

fn format_vcd_bits(bits: &str) -> String {
    let lower = bits.to_ascii_lowercase();
    if lower.len() <= 64 && lower.chars().all(|c| c == '0' || c == '1') {
        if let Ok(v) = u64::from_str_radix(&lower, 2) {
            if lower.len() > 4 {
                return format!("{}'h{:x} (b{})", lower.len(), v, lower);
            }
            return format!("{}'b{}", lower.len(), lower);
        }
    }
    format!("b{lower}")
}

fn sanitize_vcd_name(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('\\')
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '[' | ']' | '$') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn encode_vcd_id(mut idx: usize) -> String {
    // Printable ASCII range 33 ('!') to 126 ('~') => base 94.
    let mut chars = Vec::new();
    loop {
        let rem = (idx % 94) as u8;
        chars.push((b'!' + rem) as char);
        idx /= 94;
        if idx == 0 {
            break;
        }
        idx -= 1;
    }
    chars.into_iter().rev().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_btor2_witness_to_valid_vcd_and_extracts_trigger_cycle() {
        let btor2 = "\
1 sort bitvec 1
2 sort bitvec 4
3 input 1 clk
4 input 1 rst_n
5 input 4 idx
6 state 2 state
";
        let witness = "\
sat
b0
#0
0 0000 state
@0
0 0 clk
1 0 rst_n
2 0000 idx
@1
0 1 clk
1 1 rst_n
2 0101 idx
@2
0 1 clk
1 1 rst_n
2 1010 idx
.
";
        let out =
            std::env::temp_dir().join(format!("vericore_vcd_test_{}.vcd", std::process::id()));
        let summary = write_btor2_witness_vcd("oob_dut", btor2, witness, &out).expect("vcd");
        assert_eq!(summary.total_cycles, 3);
        assert_eq!(summary.trigger_cycle, 2);
        assert!(
            summary
                .key_signals
                .iter()
                .any(|s| s.signal == "idx" && s.value.contains("1010"))
        );
        let vcd_text = fs::read_to_string(&out).expect("read vcd");
        assert!(vcd_text.contains("$scope module oob_dut $end"));
        assert!(vcd_text.contains("$enddefinitions $end"));
        assert!(vcd_text.contains("#20"));
        let _ = fs::remove_file(&out);
    }
}
