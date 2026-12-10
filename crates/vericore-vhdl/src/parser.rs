//! Built-in pure-Rust VHDL-2008 entity/package/architecture structural extractor.
//!
//! Extracts [`LintIlm`] and SystemVerilog [`ModuleStub`] records directly from `.vhd`/`.vhdl`
//! sources with zero external or GPL dependencies:
//! - `package` integer constants for width evaluation
//! - `entity` `generic`s (with defaults) and `port`s (exact direction, bit width, MSB/LSB, signedness)
//! - `architecture` clock/reset role inference (`rising_edge`, `falling_edge`, `'event`, async reset)
//! - `architecture` combinational feedthroughs & constant-driven output detection
//! - Child entity/component instantiation discovery.

use crate::config::ExtractedVhdlEntity;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use vericore_ir::{
    BitFeedthrough, ClkRstRole, ConstPortSlice, DiagSeverity, Diagnostic, HierPath, LintIlm,
    LogicValueKind, ModuleStub, ParamDecl, PortClkRst, PortDirection, PortSummary, SourceSpan,
};

#[derive(Clone, Debug)]
struct ParsedEntity {
    name: String,
    source_file: String,
    parameters: Vec<ParamDecl>,
    ports: Vec<PortSummary>,
}

#[derive(Clone, Debug)]
struct ParsedArchitecture {
    entity_name_lower: String,
    body_text: String,
    body_start_line: u32,
}

/// Parses one or more VHDL files `(path_str, content)` into [`ExtractedVhdlEntity`] records and
/// any syntax/structural diagnostics.
#[must_use]
pub fn extract_vhdl_sources(
    files: &[(String, String)],
) -> (Vec<ExtractedVhdlEntity>, Vec<Diagnostic>) {
    let mut pkg_constants: BTreeMap<String, i64> = BTreeMap::new();
    let mut stripped_files: Vec<(String, String)> = Vec::with_capacity(files.len());
    let mut diagnostics = Vec::new();

    for (path, content) in files {
        let stripped = strip_vhdl_comments(content);
        collect_package_constants(&stripped, &mut pkg_constants);
        stripped_files.push((path.clone(), stripped));
    }

    let mut parsed_entities: Vec<ParsedEntity> = Vec::new();
    let mut architectures_by_entity: HashMap<String, Vec<ParsedArchitecture>> = HashMap::new();

    for (path, stripped) in &stripped_files {
        parse_entities_in_file(
            path,
            stripped,
            &pkg_constants,
            &mut parsed_entities,
            &mut diagnostics,
        );
        parse_architectures_in_file(stripped, &mut architectures_by_entity);
    }

    let mut out = Vec::with_capacity(parsed_entities.len());
    let mut seen_entities: BTreeSet<String> = BTreeSet::new();

    for ent in parsed_entities {
        let lower = ent.name.to_ascii_lowercase();
        if !seen_entities.insert(lower.clone()) {
            continue;
        }
        let mut ilm = LintIlm::new(&ent.name, 0);
        ilm.ports = ent.ports.clone();

        let mut child_entities = BTreeSet::new();
        if let Some(archs) = architectures_by_entity.get(&lower) {
            for arch in archs {
                analyze_architecture(&ent, arch, &mut ilm, &mut child_entities);
            }
        }

        ilm.compute_hashes();
        let stub = ModuleStub {
            module_name: ent.name.clone(),
            parameters: ent.parameters,
            ports: ent.ports,
            raw_header_sv: None,
        };

        out.push(ExtractedVhdlEntity {
            entity_name: ent.name,
            source_file: ent.source_file,
            ilm,
            stub,
            child_entities: child_entities.into_iter().collect(),
        });
    }

    (out, diagnostics)
}

/// Strips VHDL `--` line comments and VHDL-2008 `/* ... */` block comments while preserving exact
/// line counts (`\n`) and keeping string literals intact.
#[must_use]
pub fn strip_vhdl_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut in_double_quote = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_double_quote {
            out.push(b as char);
            if b == b'"' {
                in_double_quote = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_double_quote = true;
            out.push('"');
            i += 1;
            continue;
        }
        // Line comment `-- ...`
        if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(' ');
                i += 1;
            }
            continue;
        }
        // VHDL-2008 block comment `/* ... */`
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            out.push(' ');
            out.push(' ');
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                } else {
                    out.push(' ');
                }
                i += 1;
            }
            if i + 1 < bytes.len() {
                out.push(' ');
                out.push(' ');
                i += 2;
            } else {
                i = bytes.len();
            }
            continue;
        }
        out.push(b as char);
        i += 1;
    }
    out
}

fn collect_package_constants(stripped: &str, out: &mut BTreeMap<String, i64>) {
    for stmt in stripped.split(';') {
        let t = stmt.trim();
        let lower = t.to_ascii_lowercase();
        let Some(pos) = find_kw(&lower, "constant") else {
            continue;
        };
        let rest = t[pos + "constant".len()..].trim();
        let Some((lhs, rhs)) = rest.split_once(":=") else {
            continue;
        };
        let Some((name_part, _ty)) = lhs.split_once(':') else {
            continue;
        };
        let name = name_part.trim();
        if is_valid_vhdl_ident(name)
            && let Some(val) = eval_vhdl_int_expr(rhs.trim(), out)
        {
            out.insert(name.to_ascii_lowercase(), val);
        }
    }
}

fn parse_entities_in_file(
    source_file: &str,
    stripped: &str,
    pkg_constants: &BTreeMap<String, i64>,
    out: &mut Vec<ParsedEntity>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let lower = stripped.to_ascii_lowercase();
    let mut search_from = 0usize;

    while let Some(rel) = find_kw(&lower[search_from..], "entity") {
        let kw_pos = search_from + rel;
        let before = lower[..kw_pos].trim_end();
        // Skip `end entity`, `configuration ... entity`, and direct instantiations `: entity work.foo`.
        if ends_with_kw(before, "end") || before.ends_with(':') {
            search_from = kw_pos + "entity".len();
            continue;
        }

        let after_kw = &stripped[kw_pos + "entity".len()..];
        let after_ws = after_kw.trim_start();
        let ws_skip = after_kw.len() - after_ws.len();
        let name_start = kw_pos + "entity".len() + ws_skip;
        let Some((ent_name, rest_after_name)) = take_ident(after_ws) else {
            search_from = kw_pos + "entity".len();
            continue;
        };

        let after_name_ws = rest_after_name.trim_start();
        let Some(after_is) = strip_kw_prefix_ci(after_name_ws, "is") else {
            search_from = name_start + ent_name.len();
            continue;
        };

        let body_start = stripped.len() - after_is.len();
        let Some(body_end_rel) =
            find_entity_end(&lower[body_start..], &ent_name.to_ascii_lowercase())
        else {
            let line = line_of_offset(stripped, kw_pos);
            diagnostics.push(Diagnostic {
                code: "VhdlSyntaxError".to_string(),
                severity: DiagSeverity::Warning,
                message: format!("unterminated VHDL entity '{ent_name}'"),
                span: SourceSpan::clamped(source_file, line, 1, line, 1),
                hier_path: Some(HierPath::new(ent_name)),
                source: "vericore-vhdl".to_string(),
            });
            search_from = body_start;
            continue;
        };
        let body_end = body_start + body_end_rel;
        let entity_body = &stripped[body_start..body_end];

        let mut generic_ints = pkg_constants.clone();
        let mut parameters = Vec::new();
        if let Some((gen_inner, _)) = find_clause_paren_group(entity_body, "generic") {
            parse_generics(gen_inner, &mut generic_ints, &mut parameters);
        }

        let mut ports = Vec::new();
        if let Some((port_inner, inner_offset)) = find_clause_paren_group(entity_body, "port") {
            let abs_inner_start = body_start + inner_offset;
            parse_ports(
                source_file,
                stripped,
                port_inner,
                abs_inner_start,
                &generic_ints,
                &mut ports,
            );
        }

        out.push(ParsedEntity {
            name: ent_name.to_string(),
            source_file: source_file.to_string(),
            parameters,
            ports,
        });

        search_from = body_end;
    }
}

fn find_entity_end(lower_tail: &str, ent_lower: &str) -> Option<usize> {
    let mut pos = 0usize;
    while let Some(rel) = find_kw(&lower_tail[pos..], "end") {
        let end_pos = pos + rel;
        let after = lower_tail[end_pos + 3..].trim_start();
        let ok = after.starts_with(';')
            || strip_kw_prefix_ci(after, "entity").is_some()
            || strip_kw_prefix_ci(after, ent_lower).is_some();
        if ok {
            return Some(end_pos);
        }
        pos = end_pos + 3;
    }
    None
}

fn find_clause_paren_group<'a>(body: &'a str, kw: &str) -> Option<(&'a str, usize)> {
    let lower = body.to_ascii_lowercase();
    let kw_pos = find_kw(&lower, kw)?;
    let after = &body[kw_pos + kw.len()..];
    let trimmed = after.trim_start();
    if !trimmed.starts_with('(') {
        return None;
    }
    let open_abs = body.len() - trimmed.len();
    let close_abs = find_matching_paren(body, open_abs)?;
    Some((&body[open_abs + 1..close_abs], open_abs + 1))
}

fn parse_generics(
    inner: &str,
    generic_ints: &mut BTreeMap<String, i64>,
    parameters: &mut Vec<ParamDecl>,
) {
    for decl in split_top_level(inner, b';') {
        let t = decl.trim();
        if t.is_empty() {
            continue;
        }
        let Some((lhs, rhs)) = split_top_level_colon(t) else {
            continue;
        };
        let (ty_raw, default_raw) = match rhs.split_once(":=") {
            Some((ty, def)) => (ty.trim(), def.trim()),
            None => (rhs.trim(), ""),
        };
        let eval_val = if !default_raw.is_empty() {
            eval_vhdl_int_expr(default_raw, generic_ints)
        } else {
            None
        };
        let sv_default = if let Some(v) = eval_val {
            v.to_string()
        } else if !default_raw.is_empty() {
            vhdl_literal_to_sv(default_raw)
        } else {
            "0".to_string()
        };
        let sv_type = if ty_raw.to_ascii_lowercase().contains("integer")
            || ty_raw.to_ascii_lowercase().contains("natural")
            || ty_raw.to_ascii_lowercase().contains("positive")
        {
            "int".to_string()
        } else {
            String::new()
        };

        for raw_name in lhs.split(',') {
            let name = raw_name.trim();
            if is_valid_vhdl_ident(name) {
                if let Some(v) = eval_val {
                    generic_ints.insert(name.to_ascii_lowercase(), v);
                }
                parameters.push(ParamDecl {
                    name: name.to_string(),
                    type_text: sv_type.clone(),
                    default_expr: sv_default.clone(),
                });
            }
        }
    }
}

fn parse_ports(
    source_file: &str,
    full_stripped: &str,
    inner: &str,
    abs_inner_start: usize,
    generic_ints: &BTreeMap<String, i64>,
    ports: &mut Vec<PortSummary>,
) {
    for (raw_decl, rel_start) in split_top_level_with_offsets(inner, b';') {
        let decl = raw_decl.trim();
        if decl.is_empty() {
            continue;
        }
        let Some((lhs, rhs)) = split_top_level_colon(decl) else {
            continue;
        };
        let rhs_no_default = rhs.split(":=").next().unwrap_or(rhs).trim();
        let (dir, type_part) = parse_port_direction(rhs_no_default);
        let (width, msb, lsb, is_signed, logic_kind) = parse_vhdl_type(type_part, generic_ints);
        let line = line_of_offset(full_stripped, abs_inner_start + rel_start);
        let span = SourceSpan::clamped(source_file, line, 1, line, 1);

        for raw_name in lhs.split(',') {
            let name = raw_name.trim();
            if !is_valid_vhdl_ident(name) {
                continue;
            }
            ports.push(PortSummary {
                name: name.to_string(),
                direction: dir,
                width,
                msb,
                lsb,
                is_signed,
                logic_kind,
                type_text: String::new(),
                span: span.clone(),
            });
        }
    }
}

fn parse_port_direction(rhs: &str) -> (PortDirection, &str) {
    let t = rhs.trim();
    if let Some(r) = strip_kw_prefix_ci(t, "inout") {
        (PortDirection::Inout, r.trim_start())
    } else if let Some(r) = strip_kw_prefix_ci(t, "in") {
        (PortDirection::Input, r.trim_start())
    } else if let Some(r) = strip_kw_prefix_ci(t, "out") {
        (PortDirection::Output, r.trim_start())
    } else if let Some(r) = strip_kw_prefix_ci(t, "buffer") {
        (PortDirection::Output, r.trim_start())
    } else if let Some(r) = strip_kw_prefix_ci(t, "linkage") {
        (PortDirection::Inout, r.trim_start())
    } else {
        (PortDirection::Input, t)
    }
}

fn parse_vhdl_type(
    type_part: &str,
    generic_ints: &BTreeMap<String, i64>,
) -> (u32, i64, i64, bool, LogicValueKind) {
    let lower = type_part.trim().to_ascii_lowercase();
    let is_signed =
        lower.starts_with("signed") || lower.starts_with("sfixed") || lower.starts_with("integer");
    let logic_kind = if lower.starts_with("bit")
        || lower.starts_with("boolean")
        || lower.starts_with("integer")
        || lower.starts_with("natural")
        || lower.starts_with("positive")
    {
        LogicValueKind::TwoState
    } else {
        LogicValueKind::FourState
    };

    // Range in parentheses: `std_logic_vector(7 downto 0)`, `unsigned(WIDTH-1 downto 0)`, `bit_vector(0 to 3)`
    if let Some(open) = type_part.find('(')
        && let Some(close) = find_matching_paren(type_part, open)
    {
        let inside = &type_part[open + 1..close];
        if let Some((a, b)) = parse_vhdl_range(inside, generic_ints) {
            let width = ((a - b).abs() + 1).clamp(1, 65_536) as u32;
            return (width, a, b, is_signed, logic_kind);
        }
    }

    // Integer range: `integer range 0 to 15` / `natural range 0 to DEPTH-1`
    if let Some(rpos) = find_kw(&lower, "range") {
        let r_text = &type_part[rpos + "range".len()..];
        if let Some((a, b)) = parse_vhdl_range(r_text, generic_ints) {
            let max_abs = a.abs().max(b.abs()).max(1);
            let bits = (64 - max_abs.leading_zeros()).max(1);
            let width = if a < 0 || b < 0 { bits + 1 } else { bits };
            return (width, i64::from(width) - 1, 0, a < 0 || b < 0, logic_kind);
        }
    }

    if lower.starts_with("integer") || lower.starts_with("natural") || lower.starts_with("positive")
    {
        return (
            32,
            31,
            0,
            lower.starts_with("integer"),
            LogicValueKind::TwoState,
        );
    }

    // Scalar `std_logic`, `std_ulogic`, `bit`, `boolean`.
    (1, 0, 0, is_signed, logic_kind)
}

fn parse_vhdl_range(expr: &str, env: &BTreeMap<String, i64>) -> Option<(i64, i64)> {
    let lower = expr.to_ascii_lowercase();
    if let Some(pos) = find_kw(&lower, "downto") {
        let a = eval_vhdl_int_expr(expr[..pos].trim(), env)?;
        let b = eval_vhdl_int_expr(expr[pos + "downto".len()..].trim(), env)?;
        return Some((a, b));
    }
    if let Some(pos) = find_kw(&lower, "to") {
        let a = eval_vhdl_int_expr(expr[..pos].trim(), env)?;
        let b = eval_vhdl_int_expr(expr[pos + "to".len()..].trim(), env)?;
        return Some((a, b));
    }
    None
}

fn parse_architectures_in_file(stripped: &str, out: &mut HashMap<String, Vec<ParsedArchitecture>>) {
    let lower = stripped.to_ascii_lowercase();
    let mut search_from = 0usize;

    while let Some(rel) = find_kw(&lower[search_from..], "architecture") {
        let kw_pos = search_from + rel;
        let before = lower[..kw_pos].trim_end();
        if ends_with_kw(before, "end") {
            search_from = kw_pos + "architecture".len();
            continue;
        }
        let after_kw = stripped[kw_pos + "architecture".len()..].trim_start();
        let Some((arch_name, after_arch_name)) = take_ident(after_kw) else {
            search_from = kw_pos + "architecture".len();
            continue;
        };
        let Some(after_of) = strip_kw_prefix_ci(after_arch_name.trim_start(), "of") else {
            search_from = kw_pos + "architecture".len();
            continue;
        };
        let Some((ent_name, after_ent)) = take_ident(after_of.trim_start()) else {
            search_from = kw_pos + "architecture".len();
            continue;
        };
        let Some(after_is) = strip_kw_prefix_ci(after_ent.trim_start(), "is") else {
            search_from = kw_pos + "architecture".len();
            continue;
        };

        let arch_start = stripped.len() - after_is.len();
        let arch_lower = arch_name.to_ascii_lowercase();
        let ent_lower = ent_name.to_ascii_lowercase();

        let Some(end_rel) = find_architecture_end(&lower[arch_start..], &arch_lower) else {
            search_from = arch_start;
            continue;
        };
        let arch_end = arch_start + end_rel;
        let arch_slice_lower = &lower[arch_start..arch_end];

        // Find architecture `begin` (skipping declarative part).
        if let Some(begin_rel) = find_kw(arch_slice_lower, "begin") {
            let body_abs = arch_start + begin_rel + "begin".len();
            out.entry(ent_lower).or_default().push(ParsedArchitecture {
                entity_name_lower: ent_name.to_ascii_lowercase(),
                body_text: stripped[body_abs..arch_end].to_string(),
                body_start_line: line_of_offset(stripped, body_abs),
            });
        }

        search_from = arch_end;
    }
}

fn find_architecture_end(lower_tail: &str, arch_lower: &str) -> Option<usize> {
    let mut pos = 0usize;
    while let Some(rel) = find_kw(&lower_tail[pos..], "end") {
        let end_pos = pos + rel;
        let after = lower_tail[end_pos + 3..].trim_start();
        let is_arch_end = strip_kw_prefix_ci(after, "architecture").is_some()
            || strip_kw_prefix_ci(after, arch_lower).is_some();
        if is_arch_end {
            return Some(end_pos);
        }
        // Fallback: bare `end;` at top architecture level (not `end process`, `end if`, `end case`, `end loop`, `end generate`).
        if after.starts_with(';') {
            return Some(end_pos);
        }
        pos = end_pos + 3;
    }
    None
}

fn analyze_architecture(
    ent: &ParsedEntity,
    arch: &ParsedArchitecture,
    ilm: &mut LintIlm,
    child_entities: &mut BTreeSet<String>,
) {
    let _ = (&arch.entity_name_lower, arch.body_start_line);
    let body = &arch.body_text;
    let body_lower = body.to_ascii_lowercase();

    // Map lowercase port name -> canonical port summary.
    let mut port_by_lower: HashMap<String, &PortSummary> = HashMap::new();
    for p in &ent.ports {
        port_by_lower.insert(p.name.to_ascii_lowercase(), p);
    }

    // 1. Detect clock & reset roles from `rising_edge(sig)`, `falling_edge(sig)`, `sig'event`,
    //    and async reset guards `if rst = '0' then` / `if rst = '1' then` inside processes.
    let mut roles: BTreeMap<String, ClkRstRole> = BTreeMap::new();
    for fn_kw in ["rising_edge", "falling_edge"] {
        let mut pos = 0usize;
        while let Some(rel) = find_kw(&body_lower[pos..], fn_kw) {
            let p = pos + rel + fn_kw.len();
            let rest = body[p..].trim_start();
            if rest.starts_with('(')
                && let Some(close) = find_matching_paren(rest, 0)
            {
                let sig_lower = rest[1..close].trim().to_ascii_lowercase();
                if let Some(port) = port_by_lower.get(&sig_lower)
                    && port.direction == PortDirection::Input
                {
                    roles.insert(port.name.clone(), ClkRstRole::Clock);
                }
            }
            pos = p;
        }
    }
    // Classic VHDL `clk'event`
    let mut ev_pos = 0usize;
    while let Some(rel) = body_lower[ev_pos..].find("'event") {
        let tick = ev_pos + rel;
        let prefix = body_lower[..tick].trim_end();
        let sig_lower: String = prefix
            .chars()
            .rev()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        if let Some(port) = port_by_lower.get(&sig_lower)
            && port.direction == PortDirection::Input
        {
            roles.insert(port.name.clone(), ClkRstRole::Clock);
        }
        ev_pos = tick + "'event".len();
    }

    // Extract process blocks to separate sequential processes from combinational concurrent code,
    // and inspect async reset conditions inside sequential processes.
    let mut seq_spans: Vec<(usize, usize)> = Vec::new();
    let mut p_search = 0usize;
    while let Some(rel) = find_kw(&body_lower[p_search..], "process") {
        let p_start = p_search + rel;
        let before = body_lower[..p_start].trim_end();
        if ends_with_kw(before, "end") {
            p_search = p_start + "process".len();
            continue;
        }
        let Some(end_rel) = find_end_process(&body_lower[p_start..]) else {
            p_search = p_start + "process".len();
            continue;
        };
        let p_end = p_start + end_rel;
        let proc_lower = &body_lower[p_start..p_end];
        let is_seq = find_kw(proc_lower, "rising_edge").is_some()
            || find_kw(proc_lower, "falling_edge").is_some()
            || proc_lower.contains("'event");
        if is_seq {
            seq_spans.push((p_start, p_end));
            // Check async reset condition `if <rst> = '0' then` or `if <rst> = '1' then` before `elsif rising_edge`.
            if let Some(if_rel) = find_kw(proc_lower, "if")
                && let Some(then_rel) = find_kw(&proc_lower[if_rel..], "then")
            {
                let cond = proc_lower[if_rel + 2..if_rel + then_rel].trim();
                if let Some((lhs, rhs)) = cond.split_once('=') {
                    let sig_lower = lhs.trim().trim_matches('(').trim_matches(')').trim();
                    let val = rhs.trim().trim_matches('(').trim_matches(')').trim();
                    if let Some(port) = port_by_lower.get(sig_lower)
                        && port.direction == PortDirection::Input
                        && !roles.contains_key(&port.name)
                    {
                        if val == "'0'" {
                            roles.insert(port.name.clone(), ClkRstRole::AsyncResetActiveLow);
                        } else if val == "'1'" {
                            roles.insert(port.name.clone(), ClkRstRole::AsyncResetActiveHigh);
                        }
                    }
                }
            }
        }
        p_search = p_end;
    }

    for (port_name, role) in roles {
        if !ilm
            .clock_reset_roles
            .iter()
            .any(|r| r.port_name == port_name)
        {
            ilm.clock_reset_roles.push(PortClkRst { port_name, role });
        }
    }

    // 2. Discover direct child entity / component instantiations (`u_sub : entity work.child` or `u_sub : child port map`).
    for stmt in body.split(';') {
        let t = stmt.trim();
        let tl = t.to_ascii_lowercase();
        if find_kw(&tl, "port").is_some()
            && find_kw(&tl, "map").is_some()
            && let Some((_, rhs)) = t.split_once(':')
        {
            let mut r = rhs.trim();
            if let Some(after_ent) = strip_kw_prefix_ci(r, "entity") {
                r = after_ent.trim_start();
                if let Some((_, mod_tail)) = r.split_once('.') {
                    r = mod_tail.trim_start();
                }
            } else if let Some(after_comp) = strip_kw_prefix_ci(r, "component") {
                r = after_comp.trim_start();
            }
            if let Some((child_name, _)) = take_ident(r) {
                child_entities.insert(child_name.to_string());
            }
        }
    }

    // 3. Collect combinational signal dependency graph & constant output assignments outside sequential processes.
    let mut comb_adj: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut const_out_candidates: HashMap<String, String> = HashMap::new();
    let mut non_const_targets: HashSet<String> = HashSet::new();

    // Also track targets assigned inside sequential processes so they are never falsely treated as comb constants.
    for &(s, e) in &seq_spans {
        for stmt in body[s..e].split(';') {
            if let Some((lhs, _)) = stmt.split_once("<=")
                && let Some((sig, _)) = take_ident(lhs.trim())
            {
                non_const_targets.insert(sig.to_ascii_lowercase());
            }
        }
    }

    let mut stmt_start = 0usize;
    for raw_stmt in body.split(';') {
        let stmt_end = stmt_start + raw_stmt.len();
        let in_seq = seq_spans
            .iter()
            .any(|&(s, e)| stmt_start >= s && stmt_end <= e);
        stmt_start = stmt_end + 1;
        if in_seq {
            continue;
        }
        let stmt = raw_stmt.trim();
        if stmt.is_empty() || !stmt.contains("<=") {
            continue;
        }
        let Some((lhs_raw, rhs_raw)) = stmt.split_once("<=") else {
            continue;
        };
        // Strip optional label `lbl:` or `if ... then` before LHS.
        let lhs_clean = lhs_raw.rsplit(':').next().unwrap_or(lhs_raw).trim();
        let lhs_after_then = if let Some(pos) = find_kw(&lhs_clean.to_ascii_lowercase(), "then") {
            lhs_clean[pos + 4..].trim()
        } else {
            lhs_clean
        };
        let Some((lhs_id, _)) = take_ident(lhs_after_then) else {
            continue;
        };
        let lhs_lower = lhs_id.to_ascii_lowercase();
        let rhs = rhs_raw.trim();

        if let Some(const_val) = parse_vhdl_const_rhs(rhs) {
            const_out_candidates.entry(lhs_lower).or_insert(const_val);
        } else {
            non_const_targets.insert(lhs_lower.clone());
            for ident in extract_vhdl_identifiers(rhs) {
                let id_l = ident.to_ascii_lowercase();
                if !is_vhdl_keyword(&id_l) && id_l != lhs_lower {
                    comb_adj.entry(id_l).or_default().insert(lhs_lower.clone());
                }
            }
        }
    }

    // Record constant outputs on entity output ports with no competing non-constant drivers.
    for p in &ent.ports {
        if p.direction == PortDirection::Output {
            let pl = p.name.to_ascii_lowercase();
            if !non_const_targets.contains(&pl)
                && let Some(val) = const_out_candidates.get(&pl)
                && !ilm.const_outputs.iter().any(|c| c.port_name == p.name)
            {
                let w = p.width.max(1);
                ilm.const_outputs.push(ConstPortSlice {
                    port_name: p.name.clone(),
                    msb: w - 1,
                    lsb: 0,
                    const_value: val.clone(),
                });
            }
        }
    }

    // Compute transitive combinational feedthroughs from input ports to output ports.
    let output_ports_lower: HashMap<String, &PortSummary> = ent
        .ports
        .iter()
        .filter(|p| matches!(p.direction, PortDirection::Output | PortDirection::Inout))
        .map(|p| (p.name.to_ascii_lowercase(), p))
        .collect();

    for in_p in &ent.ports {
        if !matches!(in_p.direction, PortDirection::Input | PortDirection::Inout) {
            continue;
        }
        let start = in_p.name.to_ascii_lowercase();
        let mut visited: HashSet<String> = HashSet::new();
        let mut queue: VecDeque<String> = VecDeque::new();
        visited.insert(start.clone());
        queue.push_back(start.clone());

        while let Some(u) = queue.pop_front() {
            if let Some(nbrs) = comb_adj.get(&u) {
                for v in nbrs {
                    if visited.insert(v.clone()) {
                        if let Some(out_p) = output_ports_lower.get(v)
                            && out_p.name != in_p.name
                        {
                            let ft = BitFeedthrough {
                                in_port: in_p.name.clone(),
                                in_msb: in_p.width.max(1) - 1,
                                in_lsb: 0,
                                out_port: out_p.name.clone(),
                                out_msb: out_p.width.max(1) - 1,
                                out_lsb: 0,
                            };
                            if !ilm.feedthroughs.contains(&ft) {
                                ilm.feedthroughs.push(ft);
                            }
                        }
                        queue.push_back(v.clone());
                    }
                }
            }
        }
    }
}

fn find_end_process(lower_slice: &str) -> Option<usize> {
    let mut pos = 0usize;
    while let Some(rel) = find_kw(&lower_slice[pos..], "end") {
        let p = pos + rel;
        let after = lower_slice[p + 3..].trim_start();
        if let Some(after_proc) = strip_kw_prefix_ci(after, "process") {
            let semi = after_proc.find(';').map_or(after_proc.len(), |s| s + 1);
            return Some(lower_slice.len() - after_proc.len() + semi);
        }
        pos = p + 3;
    }
    None
}

fn parse_vhdl_const_rhs(rhs: &str) -> Option<String> {
    let t = rhs.trim();
    if t == "'0'" {
        return Some("1'b0".to_string());
    }
    if t == "'1'" {
        return Some("1'b1".to_string());
    }
    let tl = t.to_ascii_lowercase().replace(' ', "");
    if tl == "(others=>'0')" {
        return Some("'0".to_string());
    }
    if tl == "(others=>'1')" {
        return Some("'1".to_string());
    }
    if t.starts_with('"')
        && t.ends_with('"')
        && t.len() > 2
        && t[1..t.len() - 1]
            .bytes()
            .all(|b| matches!(b, b'0' | b'1' | b'_'))
    {
        let bits = t[1..t.len() - 1].replace('_', "");
        return Some(format!("{}'b{bits}", bits.len()));
    }
    if let Some(hex_body) = tl.strip_prefix("x\"").and_then(|s| s.strip_suffix('"'))
        && !hex_body.is_empty()
        && hex_body.bytes().all(|b| b.is_ascii_hexdigit() || b == b'_')
    {
        let clean = hex_body.replace('_', "");
        return Some(format!("{}'h{clean}", clean.len() * 4));
    }
    None
}

fn vhdl_literal_to_sv(raw: &str) -> String {
    if let Some(sv) = parse_vhdl_const_rhs(raw) {
        return sv;
    }
    raw.to_string()
}

fn eval_vhdl_int_expr(expr: &str, env: &BTreeMap<String, i64>) -> Option<i64> {
    let mut s = expr.trim();
    loop {
        if s.starts_with('(') && s.ends_with(')') && find_matching_paren(s, 0) == Some(s.len() - 1)
        {
            s = s[1..s.len() - 1].trim();
        } else {
            break;
        }
    }
    if s.is_empty() {
        return None;
    }
    let clean: String = s.chars().filter(|&c| c != '_').collect();
    if let Ok(v) = clean.parse::<i64>() {
        return Some(v);
    }
    if let Some(&v) = env.get(&s.to_ascii_lowercase()) {
        return Some(v);
    }

    // Lowest precedence: `+` and `-` right-to-left outside parentheses.
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    for i in (1..bytes.len()).rev() {
        match bytes[i] {
            b')' => depth += 1,
            b'(' => depth -= 1,
            b'+' | b'-' if depth == 0 => {
                let l = eval_vhdl_int_expr(&s[..i], env)?;
                let r = eval_vhdl_int_expr(&s[i + 1..], env)?;
                return Some(if bytes[i] == b'+' { l + r } else { l - r });
            }
            _ => {}
        }
    }
    // Next precedence: `*` and `/` right-to-left outside parentheses.
    depth = 0;
    for i in (1..bytes.len()).rev() {
        match bytes[i] {
            b')' => depth += 1,
            b'(' => depth -= 1,
            b'*' | b'/' if depth == 0 => {
                let l = eval_vhdl_int_expr(&s[..i], env)?;
                let r = eval_vhdl_int_expr(&s[i + 1..], env)?;
                if bytes[i] == b'*' {
                    return Some(l * r);
                }
                return (r != 0).then_some(l / r);
            }
            _ => {}
        }
    }
    None
}

fn find_matching_paren(s: &str, open_idx: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.get(open_idx) != Some(&b'(') {
        return None;
    }
    let mut depth = 0i32;
    for (i, &b) in bytes.iter().enumerate().skip(open_idx) {
        if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
    }
    None
}

fn split_top_level(s: &str, sep: u8) -> Vec<&str> {
    split_top_level_with_offsets(s, sep)
        .into_iter()
        .map(|(chunk, _)| chunk)
        .collect()
}

fn split_top_level_with_offsets(s: &str, sep: u8) -> Vec<(&str, usize)> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    for (i, b) in s.bytes().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => depth -= 1,
            c if c == sep && depth == 0 => {
                out.push((&s[start..i], start));
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push((&s[start..], start));
    out
}

fn split_top_level_colon(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => depth -= 1,
            b':' if depth == 0 && bytes.get(i + 1) != Some(&b'=') => {
                return Some((&s[..i], &s[i + 1..]));
            }
            _ => {}
        }
    }
    None
}

fn find_kw(haystack_lower: &str, kw_lower: &str) -> Option<usize> {
    let bytes = haystack_lower.as_bytes();
    let mut from = 0usize;
    while let Some(rel) = haystack_lower[from..].find(kw_lower) {
        let pos = from + rel;
        let end = pos + kw_lower.len();
        let l_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
        let r_ok = end >= bytes.len() || !is_ident_byte(bytes[end]);
        if l_ok && r_ok {
            return Some(pos);
        }
        from = pos + 1;
    }
    None
}

fn ends_with_kw(haystack_lower: &str, kw_lower: &str) -> bool {
    if !haystack_lower.ends_with(kw_lower) {
        return false;
    }
    let start = haystack_lower.len() - kw_lower.len();
    start == 0 || !is_ident_byte(haystack_lower.as_bytes()[start - 1])
}

fn strip_kw_prefix_ci<'a>(s: &'a str, kw_lower: &str) -> Option<&'a str> {
    if s.len() < kw_lower.len() {
        return None;
    }
    if !s[..kw_lower.len()].eq_ignore_ascii_case(kw_lower) {
        return None;
    }
    let rest = &s[kw_lower.len()..];
    if rest.is_empty() || !is_ident_byte(rest.as_bytes()[0]) {
        Some(rest)
    } else {
        None
    }
}

fn take_ident(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_alphabetic() {
        return None;
    }
    let mut i = 0usize;
    while i < bytes.len() && is_ident_byte(bytes[i]) {
        i += 1;
    }
    Some((&s[..i], &s[i..]))
}

fn is_valid_vhdl_ident(s: &str) -> bool {
    !s.is_empty() && s.as_bytes()[0].is_ascii_alphabetic() && s.bytes().all(is_ident_byte)
}

const fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn extract_vhdl_identifiers(expr: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = expr.as_bytes();
    let mut i = 0usize;
    let mut in_quote = false;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            in_quote = !in_quote;
            i += 1;
            continue;
        }
        if in_quote {
            i += 1;
            continue;
        }
        if bytes[i].is_ascii_alphabetic() {
            let start = i;
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
            out.push(&expr[start..i]);
        } else {
            i += 1;
        }
    }
    out
}

fn is_vhdl_keyword(lower: &str) -> bool {
    matches!(
        lower,
        "and"
            | "or"
            | "xor"
            | "nand"
            | "nor"
            | "xnor"
            | "not"
            | "mod"
            | "rem"
            | "abs"
            | "sll"
            | "srl"
            | "sla"
            | "sra"
            | "rol"
            | "ror"
            | "when"
            | "else"
            | "others"
            | "downto"
            | "to"
            | "std_logic"
            | "std_logic_vector"
            | "unsigned"
            | "signed"
            | "to_unsigned"
            | "to_signed"
            | "to_integer"
            | "resize"
    )
}

fn line_of_offset(text: &str, offset: usize) -> u32 {
    let clamped = offset.min(text.len());
    (text[..clamped].bytes().filter(|&b| b == b'\n').count() + 1) as u32
}
