//! Streaming structural parser for Liberty (`.lib`) files.

use crate::lexer::{LibLexer, Token};
use crate::model::{LibCell, LibError, LibLibrary, LibPin, LibPinDir, LibSeqInfo};
use std::collections::BTreeMap;

#[derive(Clone, Debug)]
struct BusTypeDef {
    bit_width: u32,
    bit_from: i64,
    bit_to: i64,
}

/// Parses a Liberty `.lib` document, extracting structural cell/pin/bus/sequential/clock-gate
/// attributes while skipping timing and power lookup tables at raw byte speed.
pub(crate) fn parse_lib_str(source_name: &str, content: &str) -> Result<LibLibrary, LibError> {
    let mut lex = LibLexer::new(content);
    let mut library = LibLibrary {
        name: String::new(),
        source_file: source_name.to_string(),
        cells: BTreeMap::new(),
    };
    let mut found_library = false;
    let mut top_bus_types: BTreeMap<String, BusTypeDef> = BTreeMap::new();

    while let Some(tok) = lex.next_token() {
        let Token::Ident(kw) = tok else {
            continue;
        };
        if kw.eq_ignore_ascii_case("library") {
            let args = consume_group_args(&mut lex);
            let lib_name = args.first().cloned().unwrap_or_default();
            if expect_lbrace(&mut lex) {
                found_library = true;
                if library.name.is_empty() {
                    library.name = lib_name.clone();
                }
                parse_library_body(&mut lex, &lib_name, &mut library);
            }
        } else if kw.eq_ignore_ascii_case("type") {
            let args = consume_group_args(&mut lex);
            if expect_lbrace(&mut lex)
                && let Some(type_name) = args.first()
            {
                let def = parse_bus_type_body(&mut lex);
                top_bus_types.insert(type_name.clone(), def);
            }
        } else if kw.eq_ignore_ascii_case("cell") {
            // Standalone per-cell `.lib` fragment (e.g., Google GF180MCU `cells/*/*.lib`).
            let args = consume_group_args(&mut lex);
            if expect_lbrace(&mut lex) {
                found_library = true;
                if library.name.is_empty() {
                    library.name = std::path::Path::new(source_name)
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or(source_name)
                        .to_string();
                }
                let cell_name = args.first().cloned().unwrap_or_default();
                let cell = parse_cell_body(&mut lex, &cell_name, &library.name, &top_bus_types);
                if !cell.name.is_empty() {
                    library.cells.insert(cell.name.clone(), cell);
                }
            }
        } else {
            skip_statement_or_group(&mut lex);
        }
    }

    if !found_library {
        return Err(LibError::Parse {
            source_name: source_name.to_string(),
            message: "no 'library (...)' or top-level 'cell (...)' group found".to_string(),
        });
    }

    Ok(library)
}

fn parse_library_body(lex: &mut LibLexer<'_>, lib_name: &str, out: &mut LibLibrary) {
    let mut bus_types: BTreeMap<String, BusTypeDef> = BTreeMap::new();

    while let Some(tok) = lex.next_token() {
        match tok {
            Token::RBrace => return,
            Token::Ident(kw) => {
                let lower = kw.to_ascii_lowercase();
                if lower == "type" {
                    let args = consume_group_args(lex);
                    if expect_lbrace(lex)
                        && let Some(type_name) = args.first()
                    {
                        let def = parse_bus_type_body(lex);
                        bus_types.insert(type_name.clone(), def);
                    }
                } else if lower == "cell" {
                    let args = consume_group_args(lex);
                    if expect_lbrace(lex) {
                        let cell_name = args.first().cloned().unwrap_or_default();
                        let cell = parse_cell_body(lex, &cell_name, lib_name, &bus_types);
                        if !cell.name.is_empty() {
                            out.cells.insert(cell.name.clone(), cell);
                        }
                    }
                } else {
                    skip_statement_or_group(lex);
                }
            }
            _ => {}
        }
    }
}

fn parse_bus_type_body(lex: &mut LibLexer<'_>) -> BusTypeDef {
    let mut bit_width: Option<u32> = None;
    let mut bit_from: Option<i64> = None;
    let mut bit_to: Option<i64> = None;

    while let Some(tok) = lex.next_token() {
        match tok {
            Token::RBrace => break,
            Token::Ident(kw) => {
                let lower = kw.to_ascii_lowercase();
                if matches!(lex.peek_token(), Some(Token::Colon)) {
                    let _ = lex.next_token();
                    let val = lex.read_attr_value();
                    match lower.as_str() {
                        "bit_width" => {
                            if let Ok(w) = val.parse::<u32>() {
                                bit_width = Some(w);
                            }
                        }
                        "bit_from" => {
                            if let Ok(v) = val.parse::<i64>() {
                                bit_from = Some(v);
                            }
                        }
                        "bit_to" => {
                            if let Ok(v) = val.parse::<i64>() {
                                bit_to = Some(v);
                            }
                        }
                        _ => {}
                    }
                } else {
                    skip_statement_or_group(lex);
                }
            }
            _ => {}
        }
    }

    let (msb, lsb) = match (bit_from, bit_to, bit_width) {
        (Some(f), Some(t), _) => (f, t),
        (Some(f), None, Some(w)) => (f, f - i64::from(w) + 1),
        (None, Some(t), Some(w)) => (t + i64::from(w) - 1, t),
        (None, None, Some(w)) => (i64::from(w).saturating_sub(1), 0),
        _ => (0, 0),
    };
    let width = bit_width.unwrap_or_else(|| (msb.abs_diff(lsb) as u32).saturating_add(1));
    BusTypeDef {
        bit_width: width.max(1),
        bit_from: msb,
        bit_to: lsb,
    }
}

fn parse_cell_body(
    lex: &mut LibLexer<'_>,
    cell_name: &str,
    lib_name: &str,
    lib_bus_types: &BTreeMap<String, BusTypeDef>,
) -> LibCell {
    let mut cell = LibCell {
        name: cell_name.to_string(),
        library_name: lib_name.to_string(),
        is_macro: false,
        is_memory: false,
        is_pad: false,
        is_clock_gate: false,
        is_sequential_ff: false,
        is_latch: false,
        dont_use: false,
        dont_touch: false,
        seq: None,
        pins: Vec::new(),
    };
    let mut local_bus_types: BTreeMap<String, BusTypeDef> = BTreeMap::new();

    while let Some(tok) = lex.next_token() {
        match tok {
            Token::RBrace => break,
            Token::Ident(kw) => {
                let lower = kw.to_ascii_lowercase();
                if matches!(lex.peek_token(), Some(Token::Colon)) {
                    let _ = lex.next_token();
                    let val = lex.read_attr_value();
                    match lower.as_str() {
                        "is_macro_cell" if is_liberty_true(&val) => {
                            cell.is_macro = true;
                        }
                        "pad_cell" | "is_pad" if is_liberty_true(&val) => {
                            cell.is_pad = true;
                        }
                        "clock_gating_integrated_cell"
                            if !val.eq_ignore_ascii_case("none")
                                && !val.eq_ignore_ascii_case("false") =>
                        {
                            cell.is_clock_gate = true;
                        }
                        "dont_use" if is_liberty_true(&val) => {
                            cell.dont_use = true;
                        }
                        "dont_touch" if is_liberty_true(&val) => {
                            cell.dont_touch = true;
                        }
                        _ => {}
                    }
                    continue;
                }

                match lower.as_str() {
                    "type" => {
                        let args = consume_group_args(lex);
                        if expect_lbrace(lex)
                            && let Some(type_name) = args.first()
                        {
                            local_bus_types.insert(type_name.clone(), parse_bus_type_body(lex));
                        }
                    }
                    "pin" => {
                        let args = consume_group_args(lex);
                        if expect_lbrace(lex) {
                            let pin_names = if args.is_empty() { Vec::new() } else { args };
                            let proto = parse_pin_body(lex, "");
                            for raw_name in pin_names {
                                let (clean_name, width, msb, lsb) = parse_pin_name_range(&raw_name);
                                let mut p = proto.clone();
                                p.name = clean_name;
                                if width > 1 || msb != lsb {
                                    p.width = width;
                                    p.msb = msb;
                                    p.lsb = lsb;
                                }
                                upsert_pin(&mut cell.pins, p);
                            }
                        }
                    }
                    "bus" => {
                        let args = consume_group_args(lex);
                        if expect_lbrace(lex) {
                            let bus_name = args.first().cloned().unwrap_or_default();
                            let p = parse_bus_body(lex, &bus_name, &local_bus_types, lib_bus_types);
                            if !p.name.is_empty() {
                                upsert_pin(&mut cell.pins, p);
                            }
                        }
                    }
                    "bundle" => {
                        let args = consume_group_args(lex);
                        if expect_lbrace(lex) {
                            let bundle_name = args.first().cloned().unwrap_or_default();
                            let p = parse_bundle_body(lex, &bundle_name);
                            if !p.name.is_empty() {
                                upsert_pin(&mut cell.pins, p);
                            }
                        }
                    }
                    "ff" | "ff_bank" => {
                        let _ = consume_group_args(lex);
                        if expect_lbrace(lex) {
                            cell.is_sequential_ff = true;
                            let info = parse_seq_body(lex, false);
                            merge_seq_info(&mut cell.seq, info);
                        }
                    }
                    "latch" | "latch_bank" => {
                        let _ = consume_group_args(lex);
                        if expect_lbrace(lex) {
                            cell.is_latch = true;
                            let info = parse_seq_body(lex, true);
                            merge_seq_info(&mut cell.seq, info);
                        }
                    }
                    "memory" => {
                        let _ = consume_group_args(lex);
                        if expect_lbrace(lex) {
                            cell.is_memory = true;
                            cell.is_macro = true;
                            lex.skip_braced_body();
                        }
                    }
                    // Explicitly skip power/ground pins, test cells, and heavy power/timing tables.
                    _ => skip_statement_or_group(lex),
                }
            }
            _ => {}
        }
    }

    // If a cell has clock_gate_* pins even without cell-level attribute, classify as clock gate.
    if !cell.is_clock_gate
        && cell
            .pins
            .iter()
            .any(|p| p.is_clock_gate_clock || p.is_clock_gate_enable || p.is_clock_gate_out)
    {
        cell.is_clock_gate = true;
    }

    cell
}

fn parse_pin_body(lex: &mut LibLexer<'_>, pin_name: &str) -> LibPin {
    let mut pin = LibPin {
        name: pin_name.to_string(),
        direction: LibPinDir::Input,
        width: 1,
        msb: 0,
        lsb: 0,
        is_clock: false,
        is_clock_gate_clock: false,
        is_clock_gate_enable: false,
        is_clock_gate_out: false,
        is_three_state: false,
        function: None,
        const_tie: None,
    };

    while let Some(tok) = lex.next_token() {
        match tok {
            Token::RBrace => break,
            Token::Ident(kw) => {
                let lower = kw.to_ascii_lowercase();
                if matches!(lex.peek_token(), Some(Token::Colon)) {
                    let _ = lex.next_token();
                    let val = lex.read_attr_value();
                    apply_pin_attr(&mut pin, &lower, &val);
                } else {
                    // Fast-skip timing(), internal_power(), ccs_*, etc.
                    skip_statement_or_group(lex);
                }
            }
            _ => {}
        }
    }

    pin
}

fn parse_bus_body(
    lex: &mut LibLexer<'_>,
    bus_name: &str,
    local_types: &BTreeMap<String, BusTypeDef>,
    lib_types: &BTreeMap<String, BusTypeDef>,
) -> LibPin {
    let mut pin = LibPin {
        name: bus_name.to_string(),
        direction: LibPinDir::Input,
        width: 1,
        msb: 0,
        lsb: 0,
        is_clock: false,
        is_clock_gate_clock: false,
        is_clock_gate_enable: false,
        is_clock_gate_out: false,
        is_three_state: false,
        function: None,
        const_tie: None,
    };
    let mut member_indices: Vec<i64> = Vec::new();

    while let Some(tok) = lex.next_token() {
        match tok {
            Token::RBrace => break,
            Token::Ident(kw) => {
                let lower = kw.to_ascii_lowercase();
                if matches!(lex.peek_token(), Some(Token::Colon)) {
                    let _ = lex.next_token();
                    let val = lex.read_attr_value();
                    if lower == "bus_type" {
                        if let Some(bt) = local_types.get(&val).or_else(|| lib_types.get(&val)) {
                            pin.width = bt.bit_width;
                            pin.msb = bt.bit_from;
                            pin.lsb = bt.bit_to;
                        }
                    } else {
                        apply_pin_attr(&mut pin, &lower, &val);
                    }
                } else if lower == "pin" {
                    let args = consume_group_args(lex);
                    if expect_lbrace(lex) {
                        for arg in &args {
                            if let Some(idx) = parse_single_bit_index(arg) {
                                member_indices.push(idx);
                            }
                        }
                        let sub = parse_pin_body(lex, "");
                        merge_subpin_attrs(&mut pin, &sub);
                    }
                } else {
                    skip_statement_or_group(lex);
                }
            }
            _ => {}
        }
    }

    if pin.width == 1 && !member_indices.is_empty() {
        let min_i = *member_indices.iter().min().unwrap_or(&0);
        let max_i = *member_indices.iter().max().unwrap_or(&0);
        pin.msb = max_i;
        pin.lsb = min_i;
        pin.width = (max_i.abs_diff(min_i) as u32).saturating_add(1);
    }

    pin
}

fn parse_bundle_body(lex: &mut LibLexer<'_>, bundle_name: &str) -> LibPin {
    let mut pin = LibPin {
        name: bundle_name.to_string(),
        direction: LibPinDir::Input,
        width: 1,
        msb: 0,
        lsb: 0,
        is_clock: false,
        is_clock_gate_clock: false,
        is_clock_gate_enable: false,
        is_clock_gate_out: false,
        is_three_state: false,
        function: None,
        const_tie: None,
    };

    while let Some(tok) = lex.next_token() {
        match tok {
            Token::RBrace => break,
            Token::Ident(kw) => {
                let lower = kw.to_ascii_lowercase();
                if matches!(lex.peek_token(), Some(Token::Colon)) {
                    let _ = lex.next_token();
                    let val = lex.read_attr_value();
                    apply_pin_attr(&mut pin, &lower, &val);
                } else if lower == "members" {
                    let members = consume_group_args(lex);
                    if !members.is_empty() {
                        pin.width = members.len() as u32;
                        pin.msb = i64::from(pin.width).saturating_sub(1);
                        pin.lsb = 0;
                    }
                    if matches!(lex.peek_token(), Some(Token::Semi)) {
                        let _ = lex.next_token();
                    }
                } else {
                    skip_statement_or_group(lex);
                }
            }
            _ => {}
        }
    }

    pin
}

fn parse_seq_body(lex: &mut LibLexer<'_>, is_latch: bool) -> LibSeqInfo {
    let mut info = LibSeqInfo {
        is_latch,
        ..LibSeqInfo::default()
    };

    while let Some(tok) = lex.next_token() {
        match tok {
            Token::RBrace => break,
            Token::Ident(kw) => {
                let lower = kw.to_ascii_lowercase();
                if matches!(lex.peek_token(), Some(Token::Colon)) {
                    let _ = lex.next_token();
                    let val = lex.read_attr_value();
                    match lower.as_str() {
                        "clocked_on" => info.clocked_on = Some(val),
                        "next_state" => info.next_state = Some(val),
                        "clear" => info.clear = Some(val),
                        "preset" => info.preset = Some(val),
                        "enable" => info.enable = Some(val),
                        "data_in" => info.data_in = Some(val),
                        _ => {}
                    }
                } else {
                    skip_statement_or_group(lex);
                }
            }
            _ => {}
        }
    }
    info
}

fn merge_seq_info(target: &mut Option<LibSeqInfo>, incoming: LibSeqInfo) {
    if let Some(existing) = target {
        if existing.clocked_on.is_none() {
            existing.clocked_on = incoming.clocked_on;
        }
        if existing.next_state.is_none() {
            existing.next_state = incoming.next_state;
        }
        if existing.clear.is_none() {
            existing.clear = incoming.clear;
        }
        if existing.preset.is_none() {
            existing.preset = incoming.preset;
        }
        if existing.enable.is_none() {
            existing.enable = incoming.enable;
        }
        if existing.data_in.is_none() {
            existing.data_in = incoming.data_in;
        }
    } else {
        *target = Some(incoming);
    }
}

fn apply_pin_attr(pin: &mut LibPin, lower_attr: &str, val: &str) {
    match lower_attr {
        "direction" => {
            pin.direction = match val.to_ascii_lowercase().as_str() {
                "output" => LibPinDir::Output,
                "inout" => LibPinDir::Inout,
                "internal" => LibPinDir::Internal,
                _ => LibPinDir::Input,
            };
        }
        "clock" if is_liberty_true(val) => {
            pin.is_clock = true;
        }
        "clock_gate_clock_pin" if is_liberty_true(val) => {
            pin.is_clock_gate_clock = true;
            pin.is_clock = true;
        }
        "clock_gate_enable_pin" if is_liberty_true(val) => {
            pin.is_clock_gate_enable = true;
        }
        "clock_gate_out_pin" if is_liberty_true(val) => {
            pin.is_clock_gate_out = true;
        }
        "three_state" if !val.is_empty() && !val.eq_ignore_ascii_case("false") => {
            pin.is_three_state = true;
        }
        "function" => {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                if trimmed == "0" || trimmed == "1'b0" {
                    pin.const_tie = Some("1'b0".to_string());
                } else if trimmed == "1" || trimmed == "1'b1" {
                    pin.const_tie = Some("1'b1".to_string());
                }
                pin.function = Some(trimmed.to_string());
            }
        }
        _ => {}
    }
}

fn merge_subpin_attrs(bus_pin: &mut LibPin, sub: &LibPin) {
    if bus_pin.direction == LibPinDir::Input && sub.direction != LibPinDir::Input {
        bus_pin.direction = sub.direction;
    }
    bus_pin.is_clock |= sub.is_clock;
    bus_pin.is_clock_gate_clock |= sub.is_clock_gate_clock;
    bus_pin.is_clock_gate_enable |= sub.is_clock_gate_enable;
    bus_pin.is_clock_gate_out |= sub.is_clock_gate_out;
    bus_pin.is_three_state |= sub.is_three_state;
    if bus_pin.function.is_none() {
        bus_pin.function.clone_from(&sub.function);
    }
    if bus_pin.const_tie.is_none() {
        bus_pin.const_tie.clone_from(&sub.const_tie);
    }
}

fn upsert_pin(pins: &mut Vec<LibPin>, pin: LibPin) {
    if let Some(existing) = pins.iter_mut().find(|p| p.name == pin.name) {
        *existing = pin;
    } else {
        pins.push(pin);
    }
}

fn parse_pin_name_range(raw: &str) -> (String, u32, i64, i64) {
    let trimmed = raw.trim();
    if let Some(lbrack) = trimmed.find('[')
        && let Some(rbrack) = trimmed.rfind(']')
        && rbrack > lbrack
    {
        let base = trimmed[..lbrack].trim();
        let inner = trimmed[lbrack + 1..rbrack].trim();
        if let Some((a, b)) = inner.split_once(':')
            && let (Ok(msb), Ok(lsb)) = (a.trim().parse::<i64>(), b.trim().parse::<i64>())
        {
            let width = (msb.abs_diff(lsb) as u32).saturating_add(1);
            return (base.to_string(), width.max(1), msb, lsb);
        }
    }
    (trimmed.to_string(), 1, 0, 0)
}

fn parse_single_bit_index(raw: &str) -> Option<i64> {
    let lbrack = raw.find('[')?;
    let rbrack = raw.rfind(']')?;
    if rbrack <= lbrack {
        return None;
    }
    raw[lbrack + 1..rbrack].trim().parse::<i64>().ok()
}

fn is_liberty_true(val: &str) -> bool {
    let t = val.trim();
    t.eq_ignore_ascii_case("true") || t == "1"
}

fn consume_group_args(lex: &mut LibLexer<'_>) -> Vec<String> {
    if matches!(lex.peek_token(), Some(Token::LParen)) {
        let _ = lex.next_token();
        lex.read_paren_args()
    } else {
        Vec::new()
    }
}

fn expect_lbrace(lex: &mut LibLexer<'_>) -> bool {
    if matches!(lex.peek_token(), Some(Token::LBrace)) {
        let _ = lex.next_token();
        true
    } else {
        false
    }
}

/// Skips either a simple attribute (`: value;`), complex attribute (`(args);`), or nested group
/// (`(args) { ... }`).
fn skip_statement_or_group(lex: &mut LibLexer<'_>) {
    match lex.peek_token() {
        Some(Token::Colon) => {
            let _ = lex.next_token();
            let _ = lex.read_attr_value();
        }
        Some(Token::LParen) => {
            let _ = lex.next_token();
            let _ = lex.read_paren_args();
            if matches!(lex.peek_token(), Some(Token::LBrace)) {
                let _ = lex.next_token();
                lex.skip_braced_body();
            } else if matches!(lex.peek_token(), Some(Token::Semi)) {
                let _ = lex.next_token();
            }
        }
        Some(Token::LBrace) => {
            let _ = lex.next_token();
            lex.skip_braced_body();
        }
        Some(Token::Semi) => {
            let _ = lex.next_token();
        }
        _ => {}
    }
}
