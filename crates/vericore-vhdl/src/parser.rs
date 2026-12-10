//! Built-in pure-Rust VHDL-2008 package, entity, and architecture parser.
//!
//! Extracts workspace types (`constant`, `subtype`, `enum`, `array`, `record`, `component`),
//! entity interfaces (`generic`, `port`), and architecture declaration/body slices with exact
//! 1-based line/column spans and zero external or GPL dependencies.

use crate::config::ExtractedVhdlEntity;
use crate::ir_builder::build_entity_ir;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use vericore_ir::{
    DiagSeverity, Diagnostic, HierPath, LogicValueKind, ModuleStub, ParamDecl, PortDirection,
    PortSummary, SourceSpan,
};

/// Resolved VHDL type descriptor used for width, signedness, OOB, and case completeness checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VhdlTypeInfo {
    pub(crate) width: u32,
    pub(crate) width_known: bool,
    pub(crate) msb: i64,
    pub(crate) lsb: i64,
    pub(crate) is_signed: bool,
    pub(crate) is_integer: bool,
    pub(crate) logic_kind: LogicValueKind,
    pub(crate) type_text: String,
    pub(crate) enum_name: Option<String>,
    pub(crate) array_bounds: Option<(i64, i64, u32)>, // (lo, hi, elem_width)
    pub(crate) record_name: Option<String>,
}

impl Default for VhdlTypeInfo {
    fn default() -> Self {
        Self {
            width: 1,
            width_known: true,
            msb: 0,
            lsb: 0,
            is_signed: false,
            is_integer: false,
            logic_kind: LogicValueKind::FourState,
            type_text: "std_logic".to_string(),
            enum_name: None,
            array_bounds: None,
            record_name: None,
        }
    }
}

/// Resolved VHDL record layout with deterministic non-overlapping packed bit ranges per field
/// (mirrors SystemVerilog `struct packed` so distinct record fields never falsely collide in
/// driver/load/comb-loop analysis).
#[derive(Clone, Debug, Default)]
pub(crate) struct VhdlRecordInfo {
    pub(crate) fields: BTreeMap<String, VhdlTypeInfo>,
    /// Lowercase field name -> `(lsb, msb)` bit range inside the packed record.
    pub(crate) field_bits: BTreeMap<String, (u32, u32)>,
}

/// Workspace-wide VHDL package & type environment collected before entity elaboration.
#[derive(Clone, Debug, Default)]
pub(crate) struct VhdlWorkspaceEnv {
    pub(crate) constants: BTreeMap<String, i64>,
    pub(crate) bool_constants: BTreeMap<String, bool>,
    pub(crate) subtypes: BTreeMap<String, VhdlTypeInfo>,
    pub(crate) enums: BTreeMap<String, Vec<String>>,
    /// Lowercase enumerator literal -> lowercase enum type name.
    pub(crate) enum_literals: BTreeMap<String, String>,
    /// Lowercase record type name -> packed record descriptor.
    pub(crate) records: BTreeMap<String, VhdlRecordInfo>,
    /// Lowercase function/procedure names declared in packages (so calls are never misread as nets).
    pub(crate) known_subprograms: BTreeSet<String>,
    /// Lowercase component name -> stub.
    pub(crate) components: BTreeMap<String, ModuleStub>,
    /// Package name -> source file path.
    pub(crate) package_files: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
pub(crate) struct ParsedGeneric {
    pub(crate) param: ParamDecl,
    pub(crate) span: SourceSpan,
    pub(crate) int_value: Option<i64>,
    pub(crate) bool_value: Option<bool>,
}

#[derive(Clone, Debug)]
pub(crate) struct ParsedEntity {
    pub(crate) name: String,
    pub(crate) source_file: String,
    pub(crate) span: SourceSpan,
    pub(crate) generics: Vec<ParsedGeneric>,
    pub(crate) ports: Vec<PortSummary>,
    pub(crate) port_types: BTreeMap<String, VhdlTypeInfo>,
}

#[derive(Clone, Debug)]
pub(crate) struct ParsedArchitecture {
    pub(crate) source_file: String,
    pub(crate) decl_text: String,
    pub(crate) decl_offset: usize,
    pub(crate) body_text: String,
    pub(crate) body_offset: usize,
    pub(crate) full_stripped: String,
}

/// Parses one or more VHDL files `(path_str, content)` into [`ExtractedVhdlEntity`] records
/// (including complete [`vericore_ir::ModuleIr`]) and any syntax/structural diagnostics.
#[must_use]
pub fn extract_vhdl_sources(
    files: &[(String, String)],
) -> (Vec<ExtractedVhdlEntity>, Vec<Diagnostic>) {
    let (entities, diagnostics, _) = extract_vhdl_sources_with_stubs(files, &[]);
    (entities, diagnostics)
}

/// Parses VHDL files with visibility into external module stubs (SystemVerilog modules, Liberty
/// cells, `.vcilm` abstracts) so cross-language VHDL→Verilog instantiations resolve exact port
/// names, directions, widths, and coercion diagnostics.
#[must_use]
pub fn extract_vhdl_sources_with_stubs(
    files: &[(String, String)],
    external_stubs: &[ModuleStub],
) -> (
    Vec<ExtractedVhdlEntity>,
    Vec<Diagnostic>,
    BTreeMap<String, String>,
) {
    let mut env = VhdlWorkspaceEnv::default();
    let mut stripped_files: Vec<(String, String)> = Vec::with_capacity(files.len());
    let mut diagnostics = Vec::new();

    for (path, content) in files {
        let stripped = strip_vhdl_comments(content);
        collect_package_headers(path, &stripped, &mut env);
        stripped_files.push((path.clone(), stripped));
    }

    // Two-pass constant & type collection so forward-referenced package constants/subtypes resolve.
    for _pass in 0..2 {
        for (_path, stripped) in &stripped_files {
            collect_package_decls(stripped, &mut env);
        }
    }

    let mut parsed_entities: Vec<ParsedEntity> = Vec::new();
    let mut architectures_by_entity: HashMap<String, Vec<ParsedArchitecture>> = HashMap::new();

    for (path, stripped) in &stripped_files {
        parse_entities_in_file(path, stripped, &env, &mut parsed_entities, &mut diagnostics);
        parse_architectures_in_file(path, stripped, &mut architectures_by_entity);
    }

    // Build unified case-insensitive lookup table of all known child modules:
    // external SV/Liberty/VCILM stubs + VHDL components + parsed VHDL entities (entities win).
    let mut known_modules: HashMap<String, ModuleStub> = HashMap::new();
    for stub in external_stubs {
        known_modules.insert(stub.module_name.to_ascii_lowercase(), stub.clone());
    }
    for (comp_lower, stub) in &env.components {
        known_modules
            .entry(comp_lower.clone())
            .or_insert_with(|| stub.clone());
    }
    for ent in &parsed_entities {
        let stub = ModuleStub {
            module_name: ent.name.clone(),
            parameters: ent.generics.iter().map(|g| g.param.clone()).collect(),
            ports: ent.ports.clone(),
            raw_header_sv: None,
        };
        known_modules.insert(ent.name.to_ascii_lowercase(), stub);
    }

    let mut out = Vec::with_capacity(parsed_entities.len());
    let mut seen_entities: BTreeSet<String> = BTreeSet::new();

    for ent in parsed_entities {
        let lower = ent.name.to_ascii_lowercase();
        if !seen_entities.insert(lower.clone()) {
            continue;
        }
        let archs = architectures_by_entity
            .get(&lower)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let extracted = build_entity_ir(&ent, archs, &env, &known_modules);
        out.push(extracted);
    }

    (out, diagnostics, env.package_files)
}

/// Strips VHDL `--` line comments and VHDL-2008 `/* ... */` block comments while preserving exact
/// byte offsets and `\n` line counts, keeping string literals intact.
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

fn collect_package_headers(source_file: &str, stripped: &str, env: &mut VhdlWorkspaceEnv) {
    let lower = stripped.to_ascii_lowercase();
    let mut from = 0usize;
    while let Some(rel) = find_kw(&lower[from..], "package") {
        let pos = from + rel;
        let before = lower[..pos].trim_end();
        if ends_with_kw(before, "end") {
            from = pos + "package".len();
            continue;
        }
        let after = stripped[pos + "package".len()..].trim_start();
        if strip_kw_prefix_ci(after, "body").is_some() {
            from = pos + "package".len();
            continue;
        }
        if let Some((pkg_name, rest)) = take_ident(after)
            && strip_kw_prefix_ci(rest.trim_start(), "is").is_some()
        {
            env.package_files
                .entry(pkg_name.to_string())
                .or_insert_with(|| source_file.to_string());
        }
        from = pos + "package".len();
    }
}

/// Collects `constant`, `type` (enum/array/record), `subtype`, `function`/`procedure`, and
/// `component` declarations from a stripped VHDL file (typically packages, but safe across all files).
pub(crate) fn collect_package_decls(stripped: &str, env: &mut VhdlWorkspaceEnv) {
    // 1. Collect record types (`type foo_t is record ... end record;`).
    collect_record_types(stripped, env);
    // 2. Collect component declarations (`component foo is ... end component;`).
    collect_components(stripped, env);
    // 3. Collect function/procedure names so calls are never misclassified as nets.
    collect_subprogram_names(stripped, env);
    // 4. Collect constants, enums, arrays, subtypes from semicolon-delimited declarations.
    for stmt in split_top_level(stripped, b';') {
        let t = stmt.trim();
        if t.is_empty() {
            continue;
        }
        let lower = t.to_ascii_lowercase();

        if let Some(after_const) = strip_kw_prefix_ci(t, "constant") {
            parse_constant_decl(after_const.trim(), env);
        } else if let Some(after_sub) = strip_kw_prefix_ci(t, "subtype") {
            parse_subtype_decl(after_sub.trim(), env);
        } else if let Some(after_ty) = strip_kw_prefix_ci(t, "type") {
            parse_type_decl(after_ty.trim(), env);
        } else if let Some(pos) = find_kw(&lower, "constant") {
            // Handle declarations preceded by `package ... is constant ...`
            let before = lower[..pos].trim_end();
            if ends_with_kw(before, "is") {
                parse_constant_decl(t[pos + "constant".len()..].trim(), env);
            }
        }
    }
}

pub(crate) fn parse_constant_decl(rest: &str, env: &mut VhdlWorkspaceEnv) {
    let Some((lhs, rhs)) = rest.split_once(":=") else {
        return;
    };
    let Some((name_part, ty_part)) = split_top_level_colon(lhs) else {
        return;
    };
    let name = name_part.trim();
    if !is_valid_vhdl_ident(name) {
        return;
    }
    let name_lower = name.to_ascii_lowercase();
    let rhs_trim = rhs.trim();
    if let Some(val) = eval_vhdl_int_expr(rhs_trim, &env.constants)
        .or_else(|| eval_vhdl_cond_sel_int(rhs_trim, &env.constants, &env.bool_constants))
    {
        env.constants.insert(name_lower.clone(), val);
    }
    if let Some(bval) = eval_vhdl_bool_expr(rhs_trim, &env.constants, &env.bool_constants) {
        env.bool_constants.insert(name_lower.clone(), bval);
    }
    let _ = ty_part;
}

/// Evaluates common VHDL conditional-select integer helpers like `sel_natural_f(cond, a, b)` /
/// `cond_sel_natural_f(cond, a, b)` / `sel_int_f(cond, a, b)` used in generic-derived constants.
fn eval_vhdl_cond_sel_int(
    expr: &str,
    int_env: &BTreeMap<String, i64>,
    bool_env: &BTreeMap<String, bool>,
) -> Option<i64> {
    let s = expr.trim();
    let open = s.find('(')?;
    if find_matching_paren(s, open) != Some(s.len() - 1) {
        return None;
    }
    let fname = s[..open].trim().to_ascii_lowercase();
    if !matches!(
        fname.as_str(),
        "sel_natural_f"
            | "sel_int_f"
            | "sel_integer_f"
            | "cond_sel_natural_f"
            | "cond_sel_int_f"
            | "cond_sel_integer_f"
    ) {
        return None;
    }
    let args = split_top_level(&s[open + 1..s.len() - 1], b',');
    if args.len() != 3 {
        return None;
    }
    let cond = eval_vhdl_bool_expr(args[0], int_env, bool_env)?;
    let chosen = if cond { args[1] } else { args[2] };
    eval_vhdl_int_expr(chosen, int_env)
        .or_else(|| eval_vhdl_cond_sel_int(chosen, int_env, bool_env))
}

pub(crate) fn parse_subtype_decl(rest: &str, env: &mut VhdlWorkspaceEnv) {
    let Some((name, after_name)) = take_ident(rest) else {
        return;
    };
    let Some(after_is) = strip_kw_prefix_ci(after_name.trim_start(), "is") else {
        return;
    };
    let info = parse_vhdl_type_info(after_is.trim(), &env.constants, env);
    env.subtypes.insert(name.to_ascii_lowercase(), info);
}

pub(crate) fn parse_type_decl(rest: &str, env: &mut VhdlWorkspaceEnv) {
    let Some((name, after_name)) = take_ident(rest) else {
        return;
    };
    let Some(after_is) = strip_kw_prefix_ci(after_name.trim_start(), "is") else {
        return;
    };
    let rhs = after_is.trim();
    let name_lower = name.to_ascii_lowercase();

    // Enum type: `type state_t is (S_IDLE, S_RUN, S_DONE)`
    if rhs.starts_with('(')
        && let Some(close) = find_matching_paren(rhs, 0)
    {
        let inside = &rhs[1..close];
        let mut lits = Vec::new();
        for (ord, item) in inside.split(',').enumerate() {
            let lit = item.trim();
            if is_valid_vhdl_ident(lit) {
                let lit_l = lit.to_ascii_lowercase();
                env.enum_literals.insert(lit_l.clone(), name_lower.clone());
                // Record enum ordinal so enum-indexed arrays like `iodev_rsp(IODEV_UART0)`
                // resolve to distinct constant slot indices!
                env.constants.entry(lit_l).or_insert(ord as i64);
                lits.push(lit.to_string());
            }
        }
        if !lits.is_empty() {
            let bits = (64 - (lits.len().saturating_sub(1).max(1) as u64).leading_zeros()).max(1);
            env.subtypes.insert(
                name_lower.clone(),
                VhdlTypeInfo {
                    width: bits,
                    width_known: true,
                    msb: i64::from(bits) - 1,
                    lsb: 0,
                    is_signed: false,
                    is_integer: false,
                    logic_kind: LogicValueKind::FourState,
                    type_text: name.to_string(),
                    enum_name: Some(name_lower.clone()),
                    array_bounds: None,
                    record_name: None,
                },
            );
            env.enums.insert(name_lower, lits);
        }
        return;
    }

    // Array type: `type mem_t is array (0 to 15) of std_logic_vector(7 downto 0)`
    if let Some(after_ty) = strip_kw_prefix_ci(rhs, "array") {
        let a_trim = after_ty.trim_start();
        if a_trim.starts_with('(')
            && let Some(close) = find_matching_paren(a_trim, 0)
        {
            let range_inner = a_trim[1..close].trim();
            let after_paren = a_trim[close + 1..].trim_start();
            if let Some(after_of) = strip_kw_prefix_ci(after_paren, "of") {
                let elem_type = parse_vhdl_type_info(after_of.trim(), &env.constants, env);
                let parsed_r = parse_vhdl_range(range_inner, &env.constants).or_else(|| {
                    env.enums
                        .get(&range_inner.trim().to_ascii_lowercase())
                        .filter(|v| !v.is_empty())
                        .map(|v| (0, (v.len() - 1) as i64))
                });
                let (lo, hi) = parsed_r.unwrap_or((0, 0));
                let (min_b, max_b) = (lo.min(hi), lo.max(hi));
                let has_bounds = parsed_r.is_some();
                let slots = if has_bounds {
                    ((max_b - min_b + 1).clamp(1, 64)) as u32
                } else {
                    elem_type.width.max(1)
                };
                let total_w = if has_bounds && elem_type.record_name.is_some() {
                    slots.saturating_mul(elem_type.width.max(1))
                } else {
                    slots
                };
                env.subtypes.insert(
                    name_lower,
                    VhdlTypeInfo {
                        width: total_w,
                        width_known: false,
                        msb: i64::from(total_w) - 1,
                        lsb: 0,
                        is_signed: elem_type.is_signed,
                        is_integer: false,
                        logic_kind: elem_type.logic_kind,
                        type_text: name.to_string(),
                        enum_name: None,
                        array_bounds: has_bounds.then_some((min_b, max_b, elem_type.width)),
                        record_name: elem_type.record_name.clone(),
                    },
                );
            }
        }
    }
}

pub(crate) fn collect_record_types(stripped: &str, env: &mut VhdlWorkspaceEnv) {
    let lower = stripped.to_ascii_lowercase();
    let mut from = 0usize;
    while let Some(rel) = find_kw(&lower[from..], "type") {
        let pos = from + rel;
        let after = stripped[pos + "type".len()..].trim_start();
        let Some((name, after_name)) = take_ident(after) else {
            from = pos + "type".len();
            continue;
        };
        let Some(after_is) = strip_kw_prefix_ci(after_name.trim_start(), "is") else {
            from = pos + "type".len();
            continue;
        };
        let Some(after_rec) = strip_kw_prefix_ci(after_is.trim_start(), "record") else {
            from = pos + "type".len();
            continue;
        };
        let body_start = stripped.len() - after_rec.len();
        let Some(end_rel) = find_end_keyword(&lower[body_start..], "record") else {
            from = body_start;
            continue;
        };
        let body = &stripped[body_start..body_start + end_rel];
        let mut fields = BTreeMap::new();
        let mut field_bits = BTreeMap::new();
        let mut bit_cursor = 0u32;
        for fdecl in split_top_level(body, b';') {
            let t = fdecl.trim();
            if t.is_empty() {
                continue;
            }
            if let Some((lhs, rhs)) = split_top_level_colon(t) {
                let ftype = parse_vhdl_type_info(rhs.trim(), &env.constants, env);
                // Cap per-field packed slot to 8 bits when keeping total record width compact so
                // bit-expansion in `DesignGraph` stays fast while keeping EVERY field strictly disjoint!
                let slot_w = ftype.width.clamp(1, 8);
                for raw_f in lhs.split(',') {
                    let fname = raw_f.trim();
                    if is_valid_vhdl_ident(fname) {
                        let fl = fname.to_ascii_lowercase();
                        let lsb = bit_cursor;
                        let msb = bit_cursor + slot_w - 1;
                        bit_cursor = bit_cursor.saturating_add(slot_w);
                        field_bits.insert(fl.clone(), (lsb, msb));
                        fields.insert(fl, ftype.clone());
                    }
                }
            }
        }
        let name_lower = name.to_ascii_lowercase();
        let w = bit_cursor.max(1);
        env.records
            .insert(name_lower.clone(), VhdlRecordInfo { fields, field_bits });
        env.subtypes.insert(
            name_lower.clone(),
            VhdlTypeInfo {
                width: w,
                width_known: false,
                msb: i64::from(w) - 1,
                lsb: 0,
                is_signed: false,
                is_integer: false,
                logic_kind: LogicValueKind::FourState,
                type_text: name.to_string(),
                enum_name: None,
                array_bounds: None,
                record_name: Some(name_lower),
            },
        );
        from = body_start + end_rel;
    }
}

pub(crate) fn collect_components(stripped: &str, env: &mut VhdlWorkspaceEnv) {
    let lower = stripped.to_ascii_lowercase();
    let mut from = 0usize;
    while let Some(rel) = find_kw(&lower[from..], "component") {
        let pos = from + rel;
        let before = lower[..pos].trim_end();
        if ends_with_kw(before, "end") || before.ends_with(':') {
            from = pos + "component".len();
            continue;
        }
        let after = stripped[pos + "component".len()..].trim_start();
        let Some((comp_name, rest)) = take_ident(after) else {
            from = pos + "component".len();
            continue;
        };
        let rest_after_is = strip_kw_prefix_ci(rest.trim_start(), "is").unwrap_or(rest);
        let body_start = stripped.len() - rest_after_is.len();
        let Some(end_rel) = find_end_keyword(&lower[body_start..], "component") else {
            from = body_start;
            continue;
        };
        let comp_body = &stripped[body_start..body_start + end_rel];
        let mut generic_ints = env.constants.clone();
        let mut generic_bools = env.bool_constants.clone();
        let mut generics = Vec::new();
        if let Some((gen_inner, inner_off)) = find_clause_paren_group(comp_body, "generic") {
            parse_generics(
                "<component>",
                stripped,
                gen_inner,
                body_start + inner_off,
                &mut generic_ints,
                &mut generic_bools,
                &mut generics,
            );
        }
        let mut ports = Vec::new();
        let mut port_types = BTreeMap::new();
        if let Some((port_inner, inner_off)) = find_clause_paren_group(comp_body, "port") {
            parse_ports(
                "<component>",
                stripped,
                port_inner,
                body_start + inner_off,
                &generic_ints,
                env,
                &mut ports,
                &mut port_types,
            );
        }
        env.components.insert(
            comp_name.to_ascii_lowercase(),
            ModuleStub {
                module_name: comp_name.to_string(),
                parameters: generics.into_iter().map(|g| g.param).collect(),
                ports,
                raw_header_sv: None,
            },
        );
        from = body_start + end_rel;
    }
}

pub(crate) fn collect_subprogram_names(stripped: &str, env: &mut VhdlWorkspaceEnv) {
    let lower = stripped.to_ascii_lowercase();
    for kw in ["function", "procedure"] {
        let mut from = 0usize;
        while let Some(rel) = find_kw(&lower[from..], kw) {
            let pos = from + rel;
            let before = lower[..pos].trim_end();
            if ends_with_kw(before, "end") {
                from = pos + kw.len();
                continue;
            }
            let after = stripped[pos + kw.len()..].trim_start();
            if let Some((fn_name, _)) = take_ident(after) {
                env.known_subprograms.insert(fn_name.to_ascii_lowercase());
            }
            from = pos + kw.len();
        }
    }
}

fn parse_entities_in_file(
    source_file: &str,
    stripped: &str,
    env: &VhdlWorkspaceEnv,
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

        let mut generic_ints = env.constants.clone();
        let mut generic_bools = env.bool_constants.clone();
        let mut generics = Vec::new();
        if let Some((gen_inner, inner_offset)) = find_clause_paren_group(entity_body, "generic") {
            let abs_inner_start = body_start + inner_offset;
            parse_generics(
                source_file,
                stripped,
                gen_inner,
                abs_inner_start,
                &mut generic_ints,
                &mut generic_bools,
                &mut generics,
            );
        }

        let mut ports = Vec::new();
        let mut port_types = BTreeMap::new();
        if let Some((port_inner, inner_offset)) = find_clause_paren_group(entity_body, "port") {
            let abs_inner_start = body_start + inner_offset;
            parse_ports(
                source_file,
                stripped,
                port_inner,
                abs_inner_start,
                &generic_ints,
                env,
                &mut ports,
                &mut port_types,
            );
        }

        let start_line = line_of_offset(stripped, kw_pos);
        let start_col = col_of_offset(stripped, name_start);
        let end_line = line_of_offset(stripped, body_end);
        let span = SourceSpan::clamped(
            source_file,
            start_line,
            start_col,
            end_line,
            start_col + ent_name.len().saturating_sub(1) as u32,
        );

        out.push(ParsedEntity {
            name: ent_name.to_string(),
            source_file: source_file.to_string(),
            span,
            generics,
            ports,
            port_types,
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

pub(crate) fn find_end_keyword(lower_tail: &str, kw: &str) -> Option<usize> {
    let mut pos = 0usize;
    while let Some(rel) = find_kw(&lower_tail[pos..], "end") {
        let end_pos = pos + rel;
        let after = lower_tail[end_pos + 3..].trim_start();
        if strip_kw_prefix_ci(after, kw).is_some() {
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

#[allow(clippy::too_many_arguments)]
fn parse_generics(
    source_file: &str,
    full_stripped: &str,
    inner: &str,
    abs_inner_start: usize,
    generic_ints: &mut BTreeMap<String, i64>,
    generic_bools: &mut BTreeMap<String, bool>,
    generics: &mut Vec<ParsedGeneric>,
) {
    for (raw_decl, rel_start) in split_top_level_with_offsets(inner, b';') {
        let t = raw_decl.trim();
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
        let ty_l = ty_raw.to_ascii_lowercase();
        let eval_val = if !default_raw.is_empty() {
            eval_vhdl_int_expr(default_raw, generic_ints)
        } else {
            // Do NOT invent `0` for unconstrained integer/natural generics with no `:= default`:
            // leaving `None` prevents bogus negative widths like `WIDTH-1 downto 0` -> `-1 downto 0`.
            None
        };
        let eval_bool = if !default_raw.is_empty() {
            eval_vhdl_bool_expr(default_raw, generic_ints, generic_bools)
        } else if ty_l.starts_with("boolean") {
            // IEEE 1076 default for unconstrained `boolean` generic (`boolean'left = false`),
            // preventing mutually exclusive `if G generate` / `if not G generate` from BOTH elaborating.
            Some(false)
        } else {
            None
        };
        let sv_default = if let Some(v) = eval_val {
            v.to_string()
        } else if let Some(b) = eval_bool {
            if b { "1" } else { "0" }.to_string()
        } else if !default_raw.is_empty() {
            vhdl_literal_to_sv(default_raw)
        } else {
            "0".to_string()
        };
        let sv_type = if ty_l.contains("integer")
            || ty_l.contains("natural")
            || ty_l.contains("positive")
            || ty_l.contains("boolean")
        {
            "int".to_string()
        } else {
            String::new()
        };

        let decl_trim_lead = raw_decl.len() - raw_decl.trim_start().len();
        let line = line_of_offset(full_stripped, abs_inner_start + rel_start + decl_trim_lead);
        let col = col_of_offset(full_stripped, abs_inner_start + rel_start + decl_trim_lead);

        for raw_name in lhs.split(',') {
            let name = raw_name.trim();
            if is_valid_vhdl_ident(name) {
                let nl = name.to_ascii_lowercase();
                if let Some(v) = eval_val {
                    generic_ints.insert(nl.clone(), v);
                }
                if let Some(b) = eval_bool {
                    generic_bools.insert(nl, b);
                }
                generics.push(ParsedGeneric {
                    param: ParamDecl {
                        name: name.to_string(),
                        type_text: sv_type.clone(),
                        default_expr: sv_default.clone(),
                    },
                    span: SourceSpan::clamped(
                        source_file,
                        line,
                        col,
                        line,
                        col + name.len().saturating_sub(1) as u32,
                    ),
                    int_value: eval_val,
                    bool_value: eval_bool,
                });
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_ports(
    source_file: &str,
    full_stripped: &str,
    inner: &str,
    abs_inner_start: usize,
    generic_ints: &BTreeMap<String, i64>,
    env: &VhdlWorkspaceEnv,
    ports: &mut Vec<PortSummary>,
    port_types: &mut BTreeMap<String, VhdlTypeInfo>,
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
        let ty_info = parse_vhdl_type_info(type_part, generic_ints, env);
        let decl_trim_lead = raw_decl.len() - raw_decl.trim_start().len();
        let line = line_of_offset(full_stripped, abs_inner_start + rel_start + decl_trim_lead);
        let col = col_of_offset(full_stripped, abs_inner_start + rel_start + decl_trim_lead);

        for raw_name in lhs.split(',') {
            let name = raw_name.trim();
            if !is_valid_vhdl_ident(name) {
                continue;
            }
            let span = SourceSpan::clamped(
                source_file,
                line,
                col,
                line,
                col + name.len().saturating_sub(1) as u32,
            );
            port_types.insert(name.to_ascii_lowercase(), ty_info.clone());
            ports.push(PortSummary {
                name: name.to_string(),
                direction: dir,
                width: ty_info.width,
                msb: ty_info.msb,
                lsb: ty_info.lsb,
                is_signed: ty_info.is_signed,
                logic_kind: ty_info.logic_kind,
                type_text: ty_info.type_text.clone(),
                span,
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

pub(crate) fn parse_vhdl_type_info(
    type_part: &str,
    int_env: &BTreeMap<String, i64>,
    ws_env: &VhdlWorkspaceEnv,
) -> VhdlTypeInfo {
    let trimmed = type_part.trim();
    let lower = trimmed.to_ascii_lowercase();
    let base_ident = take_ident(&lower).map(|(id, _)| id).unwrap_or("");

    let is_signed = matches!(base_ident, "signed" | "u_signed" | "sfixed" | "integer");
    let is_integer = matches!(base_ident, "integer" | "natural" | "positive");
    let logic_kind = if matches!(
        base_ident,
        "bit" | "bit_vector" | "boolean" | "integer" | "natural" | "positive"
    ) {
        LogicValueKind::TwoState
    } else {
        LogicValueKind::FourState
    };

    // Range in parentheses: `std_logic_vector(7 downto 0)`, `std_ulogic_vector(WIDTH-1 downto 0)`,
    // `unsigned(3 downto 0)`, `bit_vector(0 to 3)`
    if let Some(open) = trimmed.find('(')
        && let Some(close) = find_matching_paren(trimmed, open)
    {
        let inside = &trimmed[open + 1..close];
        if let Some((a, b, is_downto)) = parse_vhdl_range_directional(inside, int_env) {
            let is_null_range = (is_downto && a < b) || (!is_downto && a > b);
            if is_null_range {
                return VhdlTypeInfo {
                    width: 1,
                    width_known: false,
                    msb: 0,
                    lsb: 0,
                    is_signed,
                    is_integer: false,
                    logic_kind,
                    type_text: trimmed.to_string(),
                    enum_name: None,
                    array_bounds: None,
                    record_name: None,
                };
            }
            let width = ((a - b).abs() + 1).clamp(1, 65_536) as u32;
            return VhdlTypeInfo {
                width,
                width_known: true,
                msb: a,
                lsb: b,
                is_signed,
                is_integer: false,
                logic_kind,
                type_text: trimmed.to_string(),
                enum_name: None,
                array_bounds: None,
                record_name: None,
            };
        }
        // Unresolved generic vector expression (e.g., `std_ulogic_vector(G_W-1 downto 0)` where G_W unknown).
        return VhdlTypeInfo {
            width: 1,
            width_known: false,
            msb: 0,
            lsb: 0,
            is_signed,
            is_integer: false,
            logic_kind,
            type_text: trimmed.to_string(),
            enum_name: None,
            array_bounds: None,
            record_name: None,
        };
    }

    // Integer range: `integer range 0 to 15` / `natural range 0 to DEPTH-1`
    if let Some(rpos) = find_kw(&lower, "range") {
        let r_text = &trimmed[rpos + "range".len()..];
        if let Some((a, b)) = parse_vhdl_range(r_text, int_env) {
            let max_abs = a.abs().max(b.abs()).max(1);
            let bits = (64 - max_abs.leading_zeros()).max(1);
            let width = if a < 0 || b < 0 { bits + 1 } else { bits };
            return VhdlTypeInfo {
                width,
                width_known: true,
                msb: i64::from(width) - 1,
                lsb: 0,
                is_signed: a < 0 || b < 0,
                is_integer: true,
                logic_kind: LogicValueKind::TwoState,
                type_text: trimmed.to_string(),
                enum_name: None,
                array_bounds: None,
                record_name: None,
            };
        }
    }

    if is_integer {
        return VhdlTypeInfo {
            width: 32,
            width_known: false,
            msb: 31,
            lsb: 0,
            is_signed: base_ident == "integer",
            is_integer: true,
            logic_kind: LogicValueKind::TwoState,
            type_text: trimmed.to_string(),
            enum_name: None,
            array_bounds: None,
            record_name: None,
        };
    }

    // Custom package/local subtype, enum, array, or record type!
    if let Some(sub) = ws_env.subtypes.get(base_ident) {
        return sub.clone();
    }

    // Scalar `std_logic`, `std_ulogic`, `bit`, `boolean`.
    let is_known_scalar = matches!(
        base_ident,
        "std_logic" | "std_ulogic" | "bit" | "boolean" | "x01" | "ux01"
    );
    VhdlTypeInfo {
        width: 1,
        width_known: is_known_scalar,
        msb: 0,
        lsb: 0,
        is_signed,
        is_integer: false,
        logic_kind,
        type_text: if trimmed.is_empty() {
            "std_logic".to_string()
        } else {
            trimmed.to_string()
        },
        enum_name: None,
        array_bounds: None,
        record_name: None,
    }
}

pub(crate) fn parse_vhdl_range(expr: &str, env: &BTreeMap<String, i64>) -> Option<(i64, i64)> {
    parse_vhdl_range_directional(expr, env).map(|(a, b, _)| (a, b))
}

/// Parses a VHDL discrete range returning `(left, right, is_downto)`.
/// Per IEEE 1076, `a downto b` with `a < b` or `a to b` with `a > b` is a **null range** (0 elements).
pub(crate) fn parse_vhdl_range_directional(
    expr: &str,
    env: &BTreeMap<String, i64>,
) -> Option<(i64, i64, bool)> {
    let lower = expr.to_ascii_lowercase();
    if let Some(pos) = find_kw(&lower, "downto") {
        let a = eval_vhdl_int_expr(expr[..pos].trim(), env)?;
        let b = eval_vhdl_int_expr(expr[pos + "downto".len()..].trim(), env)?;
        return Some((a, b, true));
    }
    if let Some(pos) = find_kw(&lower, "to") {
        let a = eval_vhdl_int_expr(expr[..pos].trim(), env)?;
        let b = eval_vhdl_int_expr(expr[pos + "to".len()..].trim(), env)?;
        return Some((a, b, false));
    }
    None
}

fn parse_architectures_in_file(
    source_file: &str,
    stripped: &str,
    out: &mut HashMap<String, Vec<ParsedArchitecture>>,
) {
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

        let arch_decl_start = stripped.len() - after_is.len();
        let arch_lower = arch_name.to_ascii_lowercase();
        let ent_lower = ent_name.to_ascii_lowercase();

        let Some((begin_abs, arch_end_abs)) =
            find_architecture_begin_and_end(&lower, arch_decl_start, &arch_lower)
        else {
            search_from = arch_decl_start;
            continue;
        };

        let body_abs = begin_abs + "begin".len();
        out.entry(ent_lower).or_default().push(ParsedArchitecture {
            source_file: source_file.to_string(),
            decl_text: stripped[arch_decl_start..begin_abs].to_string(),
            decl_offset: arch_decl_start,
            body_text: stripped[body_abs..arch_end_abs].to_string(),
            body_offset: body_abs,
            full_stripped: stripped.to_string(),
        });

        search_from = arch_end_abs;
    }
}

/// Scans from `decl_start` to locate BOTH the architecture's own top-level `begin` (skipping
/// `begin ... end function/procedure` inside declarative local subprograms!) AND the matching
/// `end [architecture | <arch_name> | ;]` closing the architecture body.
fn find_architecture_begin_and_end(
    lower: &str,
    decl_start: usize,
    arch_lower: &str,
) -> Option<(usize, usize)> {
    let bytes = lower.as_bytes();
    let len = bytes.len();
    let mut i = decl_start;
    let mut subprog_depth = 0usize;
    let mut comp_depth = 0usize;
    let mut rec_depth = 0usize;
    let mut arch_begin: Option<usize> = None;
    let mut body_block_depth = 0usize;

    let mut in_quote = false;
    while i < len {
        let b = bytes[i];
        if in_quote {
            if b == b'"' {
                in_quote = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_quote = true;
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() {
            let start = i;
            while i < len && is_ident_byte(bytes[i]) {
                i += 1;
            }
            let word = &lower[start..i];
            let after_ws = lower[i..].trim_start();

            if arch_begin.is_none() {
                // Inside architecture declarative part.
                match word {
                    "component" => {
                        let before = lower[..start].trim_end();
                        if !ends_with_kw(before, "end") && !before.ends_with(':') {
                            comp_depth += 1;
                        }
                    }
                    "record" => {
                        let before = lower[..start].trim_end();
                        if !ends_with_kw(before, "end") {
                            rec_depth += 1;
                        }
                    }
                    "function" | "procedure" => {
                        // Subprogram body (`function foo(...) return ... is ... begin ... end`),
                        // vs forward prototype ending with `;` before `is`.
                        let before = lower[..start].trim_end();
                        if !ends_with_kw(before, "end") && is_subprogram_body_header(&lower[i..]) {
                            subprog_depth += 1;
                        }
                    }
                    "end" => {
                        if strip_kw_prefix_ci(after_ws, "component").is_some() {
                            comp_depth = comp_depth.saturating_sub(1);
                        } else if strip_kw_prefix_ci(after_ws, "record").is_some() {
                            rec_depth = rec_depth.saturating_sub(1);
                        } else if strip_kw_prefix_ci(after_ws, "function").is_some()
                            || strip_kw_prefix_ci(after_ws, "procedure").is_some()
                        {
                            subprog_depth = subprog_depth.saturating_sub(1);
                        } else if subprog_depth > 0
                            && strip_kw_prefix_ci(after_ws, "if").is_none()
                            && strip_kw_prefix_ci(after_ws, "case").is_none()
                            && strip_kw_prefix_ci(after_ws, "loop").is_none()
                        {
                            // Classic VHDL `end func_name;` closing a local function/procedure.
                            subprog_depth = subprog_depth.saturating_sub(1);
                        }
                    }
                    "begin" if subprog_depth == 0 && comp_depth == 0 && rec_depth == 0 => {
                        arch_begin = Some(start);
                    }
                    _ => {}
                }
            } else {
                // Inside architecture statement body.
                match word {
                    "process" | "generate" | "block" => {
                        let before = lower[..start].trim_end();
                        if !ends_with_kw(before, "end") {
                            body_block_depth += 1;
                        }
                    }
                    "end" => {
                        if strip_kw_prefix_ci(after_ws, "architecture").is_some()
                            || strip_kw_prefix_ci(after_ws, arch_lower).is_some()
                        {
                            return Some((arch_begin?, start));
                        }
                        if strip_kw_prefix_ci(after_ws, "process").is_some()
                            || strip_kw_prefix_ci(after_ws, "generate").is_some()
                            || strip_kw_prefix_ci(after_ws, "block").is_some()
                        {
                            body_block_depth = body_block_depth.saturating_sub(1);
                        } else if body_block_depth == 0 && after_ws.starts_with(';') {
                            return Some((arch_begin?, start));
                        }
                    }
                    _ => {}
                }
            }
            continue;
        }
        i += 1;
    }

    None
}

/// Checks whether a `function`/`procedure` header is followed by `is` before the next top-level `;`
/// (a full subprogram body with `begin ... end`) rather than a prototype declaration.
fn is_subprogram_body_header(after_kw_lower: &str) -> bool {
    let bytes = after_kw_lower.as_bytes();
    let mut depth = 0i32;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' => {
                depth = (depth - 1).max(0);
                i += 1;
            }
            b';' if depth == 0 => return false,
            b if b.is_ascii_alphabetic() && depth == 0 => {
                let start = i;
                while i < bytes.len() && is_ident_byte(bytes[i]) {
                    i += 1;
                }
                if &after_kw_lower[start..i] == "is" {
                    return true;
                }
            }
            _ => i += 1,
        }
    }
    false
}

pub(crate) fn parse_vhdl_const_rhs(rhs: &str) -> Option<String> {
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

pub(crate) fn vhdl_literal_to_sv(raw: &str) -> String {
    if let Some(sv) = parse_vhdl_const_rhs(raw) {
        return sv;
    }
    raw.to_string()
}

pub(crate) fn eval_vhdl_bool_expr(
    expr: &str,
    int_env: &BTreeMap<String, i64>,
    bool_env: &BTreeMap<String, bool>,
) -> Option<bool> {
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
    let lower = s.to_ascii_lowercase();
    if lower == "true" {
        return Some(true);
    }
    if lower == "false" {
        return Some(false);
    }
    if let Some(&b) = bool_env.get(&lower) {
        return Some(b);
    }
    // Unwrap VHDL `boolean(<expr>)` type-qualification / conversion calls.
    if let Some(open) = s.find('(')
        && find_matching_paren(s, open) == Some(s.len() - 1)
        && s[..open].trim().eq_ignore_ascii_case("boolean")
    {
        return eval_vhdl_bool_expr(&s[open + 1..s.len() - 1], int_env, bool_env);
    }
    if let Some(after_not) = strip_kw_prefix_ci(s, "not") {
        return eval_vhdl_bool_expr(after_not.trim(), int_env, bool_env).map(|v| !v);
    }
    // Top-level `or` / `and` with IEEE 1076 three-valued short-circuiting so
    // `false and <unknown>` -> `false` and `true or <unknown>` -> `true`.
    for op in ["or", "and"] {
        if let Some(pos) = find_top_level_kw(&lower, op) {
            let l = eval_vhdl_bool_expr(&s[..pos], int_env, bool_env);
            let r = eval_vhdl_bool_expr(&s[pos + op.len()..], int_env, bool_env);
            return if op == "or" {
                match (l, r) {
                    (Some(true), _) | (_, Some(true)) => Some(true),
                    (Some(false), Some(false)) => Some(false),
                    _ => None,
                }
            } else {
                match (l, r) {
                    (Some(false), _) | (_, Some(false)) => Some(false),
                    (Some(true), Some(true)) => Some(true),
                    _ => None,
                }
            };
        }
    }
    // Comparisons: `/=`, `>=`, `<=`, `=`, `>`, `<`
    for op in ["/=", ">=", "<=", "=", ">", "<"] {
        if let Some(pos) = find_top_level_op(s, op) {
            let lhs = s[..pos].trim();
            let rhs = s[pos + op.len()..].trim();
            if let (Some(li), Some(ri)) = (
                eval_vhdl_int_expr(lhs, int_env),
                eval_vhdl_int_expr(rhs, int_env),
            ) {
                return Some(match op {
                    "=" => li == ri,
                    "/=" => li != ri,
                    ">" => li > ri,
                    "<" => li < ri,
                    ">=" => li >= ri,
                    "<=" => li <= ri,
                    _ => false,
                });
            }
            if let (Some(lb), Some(rb)) = (
                eval_vhdl_bool_expr(lhs, int_env, bool_env),
                eval_vhdl_bool_expr(rhs, int_env, bool_env),
            ) {
                return Some(match op {
                    "=" => lb == rb,
                    "/=" => lb != rb,
                    _ => false,
                });
            }
        }
    }
    None
}

pub(crate) fn eval_vhdl_int_expr(expr: &str, env: &BTreeMap<String, i64>) -> Option<i64> {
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
    let lower = s.to_ascii_lowercase();
    if let Some(&v) = env.get(&lower) {
        return Some(v);
    }
    // Common VHDL integer helper functions (e.g. NEORV32 `index_size_f(n)` / `clog2(n)` / `log2(n)`).
    if let Some(open) = s.find('(')
        && find_matching_paren(s, open) == Some(s.len() - 1)
    {
        let fname = s[..open].trim().to_ascii_lowercase();
        let arg = s[open + 1..s.len() - 1].trim();
        if matches!(
            fname.as_str(),
            "index_size_f" | "clog2" | "log2" | "ceil_log2"
        ) && let Some(v) = eval_vhdl_int_expr(arg, env)
        {
            if v <= 1 {
                return Some(0);
            }
            return Some(i64::from(64 - ((v - 1) as u64).leading_zeros()));
        }
        if matches!(fname.as_str(), "integer" | "natural" | "positive") {
            return eval_vhdl_int_expr(arg, env);
        }
    }

    // Lowest precedence: `+` and `-` right-to-left outside parentheses.
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    for i in (1..bytes.len()).rev() {
        match bytes[i] {
            b')' => depth += 1,
            b'(' => depth -= 1,
            b'+' | b'-' if depth == 0 => {
                // Skip unary sign right after another operator.
                let prev_non_ws = s[..i].trim_end().as_bytes().last().copied().unwrap_or(0);
                if matches!(prev_non_ws, b'+' | b'-' | b'*' | b'/' | b'(' | 0) {
                    continue;
                }
                let l = eval_vhdl_int_expr(&s[..i], env)?;
                let r = eval_vhdl_int_expr(&s[i + 1..], env)?;
                return Some(if bytes[i] == b'+' {
                    l.saturating_add(r)
                } else {
                    l.saturating_sub(r)
                });
            }
            _ => {}
        }
    }
    // Unary minus
    if let Some(rest) = s.strip_prefix('-') {
        return eval_vhdl_int_expr(rest, env).map(|v| -v);
    }
    // Next precedence: `*` and `/` right-to-left outside parentheses (skip `**`).
    depth = 0;
    for i in (1..bytes.len()).rev() {
        match bytes[i] {
            b')' => depth += 1,
            b'(' => depth -= 1,
            b'*' | b'/' if depth == 0 => {
                if bytes[i] == b'*'
                    && (bytes.get(i + 1) == Some(&b'*') || bytes.get(i - 1) == Some(&b'*'))
                {
                    continue;
                }
                let l = eval_vhdl_int_expr(&s[..i], env)?;
                let r = eval_vhdl_int_expr(&s[i + 1..], env)?;
                if bytes[i] == b'*' {
                    return Some(l.saturating_mul(r));
                }
                return (r != 0).then_some(l / r);
            }
            _ => {}
        }
    }
    // Highest binary precedence: exponentiation `**`.
    if let Some(pos) = find_top_level_op(s, "**") {
        let base = eval_vhdl_int_expr(&s[..pos], env)?;
        let exp = eval_vhdl_int_expr(&s[pos + 2..], env)?;
        if (0..=62).contains(&exp) {
            return base.checked_pow(exp as u32);
        }
    }
    None
}

pub(crate) fn find_top_level_kw(lower: &str, kw_lower: &str) -> Option<usize> {
    let bytes = lower.as_bytes();
    let mut depth = 0i32;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' => {
                depth = (depth - 1).max(0);
                i += 1;
            }
            b if b.is_ascii_alphabetic() => {
                let start = i;
                while i < bytes.len() && is_ident_byte(bytes[i]) {
                    i += 1;
                }
                if depth == 0 && &lower[start..i] == kw_lower {
                    return Some(start);
                }
            }
            _ => i += 1,
        }
    }
    None
}

pub(crate) fn find_top_level_op(s: &str, op: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let op_bytes = op.as_bytes();
    let mut depth = 0i32;
    let mut in_quote = false;
    let mut i = 0usize;
    while i + op_bytes.len() <= bytes.len() {
        let b = bytes[i];
        if in_quote {
            if b == b'"' {
                in_quote = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_quote = true;
            i += 1;
            continue;
        }
        if b == b'(' {
            depth += 1;
            i += 1;
            continue;
        }
        if b == b')' {
            depth = (depth - 1).max(0);
            i += 1;
            continue;
        }
        if depth == 0 && &bytes[i..i + op_bytes.len()] == op_bytes {
            // Avoid matching `=` inside `<=`, `>=`, `/=`, `:=`, `=>`.
            if op == "=" {
                let prev = if i > 0 { bytes[i - 1] } else { 0 };
                let next = bytes.get(i + 1).copied().unwrap_or(0);
                if matches!(prev, b'<' | b'>' | b'/' | b':' | b'?') || next == b'>' {
                    i += 1;
                    continue;
                }
            } else if (op == "<" || op == ">") && bytes.get(i + 1) == Some(&b'=') {
                i += 2;
                continue;
            } else if op == ">" && i > 0 && bytes[i - 1] == b'=' {
                i += 1;
                continue;
            }
            return Some(i);
        }
        i += 1;
    }
    None
}

pub(crate) fn find_matching_paren(s: &str, open_idx: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.get(open_idx) != Some(&b'(') {
        return None;
    }
    let mut depth = 0i32;
    let mut in_quote = false;
    for (i, &b) in bytes.iter().enumerate().skip(open_idx) {
        if in_quote {
            if b == b'"' {
                in_quote = false;
            }
            continue;
        }
        if b == b'"' {
            in_quote = true;
            continue;
        }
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

pub(crate) fn split_top_level(s: &str, sep: u8) -> Vec<&str> {
    split_top_level_with_offsets(s, sep)
        .into_iter()
        .map(|(chunk, _)| chunk)
        .collect()
}

pub(crate) fn split_top_level_with_offsets(s: &str, sep: u8) -> Vec<(&str, usize)> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut in_quote = false;
    let mut start = 0usize;
    for (i, b) in s.bytes().enumerate() {
        if in_quote {
            if b == b'"' {
                in_quote = false;
            }
            continue;
        }
        if b == b'"' {
            in_quote = true;
            continue;
        }
        match b {
            b'(' => depth += 1,
            b')' => depth = (depth - 1).max(0),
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

pub(crate) fn split_top_level_colon(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    let mut in_quote = false;
    for (i, &b) in bytes.iter().enumerate() {
        if in_quote {
            if b == b'"' {
                in_quote = false;
            }
            continue;
        }
        if b == b'"' {
            in_quote = true;
            continue;
        }
        match b {
            b'(' => depth += 1,
            b')' => depth = (depth - 1).max(0),
            b':' if depth == 0 && bytes.get(i + 1) != Some(&b'=') => {
                return Some((&s[..i], &s[i + 1..]));
            }
            _ => {}
        }
    }
    None
}

pub(crate) fn find_kw(haystack_lower: &str, kw_lower: &str) -> Option<usize> {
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

pub(crate) fn ends_with_kw(haystack_lower: &str, kw_lower: &str) -> bool {
    if !haystack_lower.ends_with(kw_lower) {
        return false;
    }
    let start = haystack_lower.len() - kw_lower.len();
    start == 0 || !is_ident_byte(haystack_lower.as_bytes()[start - 1])
}

pub(crate) fn strip_kw_prefix_ci<'a>(s: &'a str, kw_lower: &str) -> Option<&'a str> {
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

pub(crate) fn take_ident(s: &str) -> Option<(&str, &str)> {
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

pub(crate) fn is_valid_vhdl_ident(s: &str) -> bool {
    !s.is_empty() && s.as_bytes()[0].is_ascii_alphabetic() && s.bytes().all(is_ident_byte)
}

pub(crate) const fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

pub(crate) fn extract_vhdl_identifiers(expr: &str) -> Vec<&str> {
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
        // Skip VHDL attributes `'range`, `'length`, `'high`, `'low`, `'event`, `'left`, `'right`
        // and character literals `'0'`, `'1'`, `'X'`, `'Z'`.
        if bytes[i] == b'\'' {
            if bytes.get(i + 2) == Some(&b'\'') {
                i += 3;
                continue;
            }
            i += 1;
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
            continue;
        }
        if bytes[i].is_ascii_alphabetic() {
            // Skip record member accesses `.field` so only the base record signal is recorded.
            let is_member = i > 0 && bytes[i - 1] == b'.';
            // Skip hex/octal/binary string prefixes `x"FF"`, `b"01"`, `o"77"`.
            let start = i;
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
            if !is_member && bytes.get(i) != Some(&b'"') {
                out.push(&expr[start..i]);
            }
        } else {
            i += 1;
        }
    }
    out
}

pub(crate) fn is_vhdl_keyword(lower: &str) -> bool {
    matches!(
        lower,
        "abs"
            | "access"
            | "after"
            | "alias"
            | "all"
            | "and"
            | "architecture"
            | "array"
            | "assert"
            | "attribute"
            | "begin"
            | "block"
            | "body"
            | "buffer"
            | "bus"
            | "case"
            | "component"
            | "configuration"
            | "constant"
            | "disconnect"
            | "downto"
            | "else"
            | "elsif"
            | "end"
            | "entity"
            | "exit"
            | "file"
            | "for"
            | "function"
            | "generate"
            | "generic"
            | "group"
            | "guarded"
            | "if"
            | "impure"
            | "in"
            | "inertial"
            | "inout"
            | "is"
            | "label"
            | "library"
            | "linkage"
            | "literal"
            | "loop"
            | "map"
            | "mod"
            | "nand"
            | "new"
            | "next"
            | "nor"
            | "not"
            | "null"
            | "of"
            | "on"
            | "open"
            | "or"
            | "others"
            | "out"
            | "package"
            | "port"
            | "postponed"
            | "procedure"
            | "process"
            | "pure"
            | "range"
            | "record"
            | "register"
            | "reject"
            | "rem"
            | "report"
            | "return"
            | "rol"
            | "ror"
            | "select"
            | "severity"
            | "shared"
            | "signal"
            | "sla"
            | "sll"
            | "sra"
            | "srl"
            | "subtype"
            | "then"
            | "to"
            | "transport"
            | "type"
            | "unaffected"
            | "units"
            | "until"
            | "use"
            | "variable"
            | "wait"
            | "when"
            | "while"
            | "with"
            | "xnor"
            | "xor"
            | "true"
            | "false"
            | "std_logic"
            | "std_ulogic"
            | "std_logic_vector"
            | "std_ulogic_vector"
            | "unsigned"
            | "signed"
            | "u_unsigned"
            | "u_signed"
            | "bit"
            | "bit_vector"
            | "boolean"
            | "integer"
            | "natural"
            | "positive"
            | "real"
            | "time"
            | "character"
            | "string"
            | "to_unsigned"
            | "to_signed"
            | "to_integer"
            | "to_stdlogicvector"
            | "to_stdulogicvector"
            | "to_bitvector"
            | "to_x01"
            | "resize"
            | "shift_left"
            | "shift_right"
            | "rotate_left"
            | "rotate_right"
            | "rising_edge"
            | "falling_edge"
            | "std_match"
            | "conv_integer"
            | "conv_std_logic_vector"
            | "conv_unsigned"
            | "conv_signed"
            | "work"
            | "ieee"
            | "std"
            | "note"
            | "warning"
            | "error"
            | "failure"
            | "ns"
            | "ps"
            | "us"
            | "ms"
            | "fs"
            | "sec"
    )
}

pub(crate) fn line_of_offset(text: &str, offset: usize) -> u32 {
    let clamped = offset.min(text.len());
    (text[..clamped].bytes().filter(|&b| b == b'\n').count() + 1) as u32
}

pub(crate) fn col_of_offset(text: &str, offset: usize) -> u32 {
    let clamped = offset.min(text.len());
    match text[..clamped].rfind('\n') {
        Some(nl) => (clamped - nl) as u32,
        None => (clamped + 1) as u32,
    }
}
