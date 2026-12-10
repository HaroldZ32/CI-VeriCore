//! Full [`ModuleIr`] and semantic/DFA diagnostic builder for VHDL-2008 entities & architectures.
//!
//! Produces identical IR primitives (`NetDecl`, `ChildInstance`, `PortConnection`,
//! `BitDriverEdge`, `BitLoadEdge`, `SymbolDef`, `SymbolRef`, `LintIlm`, and canonical Slang-mapped
//! `Diagnostic` codes) so every L1, L2, L3 (`DesignGraph`), L4 (`vericore-formal`), LSP, Waiver,
//! and `.vcilm` feature operates with 100% parity between Verilog/SystemVerilog and VHDL.

use crate::config::ExtractedVhdlEntity;
use crate::parser::{
    ParsedArchitecture, ParsedEntity, VhdlTypeInfo, VhdlWorkspaceEnv, col_of_offset,
    collect_components, collect_record_types, collect_subprogram_names, ends_with_kw,
    eval_vhdl_bool_expr, eval_vhdl_int_expr, extract_vhdl_identifiers, find_end_keyword, find_kw,
    find_matching_paren, find_top_level_kw, find_top_level_op, is_ident_byte, is_valid_vhdl_ident,
    is_vhdl_keyword, line_of_offset, parse_constant_decl, parse_subtype_decl, parse_type_decl,
    parse_vhdl_const_rhs, parse_vhdl_range, parse_vhdl_range_directional, parse_vhdl_type_info,
    split_top_level, split_top_level_colon, split_top_level_with_offsets, strip_kw_prefix_ci,
    take_ident, vhdl_literal_to_sv,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use vericore_ir::{
    BitDriverEdge, BitFeedthrough, BitLoadEdge, ChildInstance, ClkRstRole, ConstPortSlice,
    DiagSeverity, Diagnostic, HierPath, LintIlm, ModuleIr, ModuleStub, NetDecl, PortClkRst,
    PortConnection, PortDirection, PortSummary, RefContext, SourceSpan, SymbolDef, SymbolKind,
    SymbolRef, fnv1a_64,
};

#[derive(Clone, Debug)]
struct SignalEntry {
    canonical_name: String,
    ty: VhdlTypeInfo,
    symbol_id: u64,
    span: SourceSpan,
    is_port: bool,
    port_dir: Option<PortDirection>,
}

#[derive(Clone, Debug)]
struct DriverRecord {
    group_id: String,
    lo: u32,
    hi: u32,
    is_tristate: bool,
    is_rtl: bool,
    symbolic_slice: Option<String>,
    span: SourceSpan,
}

#[derive(Clone, Debug, Default)]
struct ExprInfo {
    width: Option<u32>,
    is_signed: Option<bool>,
    is_unsized_int: bool,
    is_polymorphic_agg: bool,
    is_tristate_lit: bool,
    const_int: Option<i64>,
    enum_name: Option<String>,
}

#[derive(Clone, Debug)]
enum ProcStmt {
    Assign {
        lhs: String,
        rhs: String,
        is_var: bool,
        span: SourceSpan,
    },
    If {
        branches: Vec<(String, Vec<ProcStmt>, SourceSpan)>,
        else_stmts: Option<Vec<ProcStmt>>,
    },
    Case {
        expr: String,
        is_matching: bool,
        arms: Vec<(Vec<String>, Vec<ProcStmt>, SourceSpan)>,
        has_others: bool,
        span: SourceSpan,
    },
    Loop {
        loop_var: Option<String>,
        body: Vec<ProcStmt>,
    },
    Return {
        expr: Option<String>,
        span: SourceSpan,
    },
    Null,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SigBitDep {
    /// Lowercase signal key in `IrBuilder::signals`.
    sig_lower: String,
    msb: u32,
    lsb: u32,
}

/// Signal dependency flowing into bit/field range `[dst_lo..=dst_hi]` of a process-local variable.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct VarBitDep {
    dst_lo: u32,
    dst_hi: u32,
    /// True for simple bit-aligned copies (`tmp := a`), allowing narrower reads `tmp(k)` to map
    /// back to the exact corresponding source bit `a(k)`.
    direct_copy: bool,
    dep: SigBitDep,
}

struct IrBuilder<'a> {
    ent: &'a ParsedEntity,
    env: VhdlWorkspaceEnv,
    known_modules: &'a HashMap<String, ModuleStub>,
    local_components: HashMap<String, ModuleStub>,
    /// Lowercase signal/port name -> SignalEntry.
    signals: BTreeMap<String, SignalEntry>,
    /// Lowercase generic/constant names declared in entity/architecture (read-only values).
    known_consts: BTreeSet<String>,
    /// Lowercase local constant/generic spans (for shadowing checks).
    outer_names: BTreeSet<String>,
    /// Read/driven tracking (keys = lowercase signal/port name).
    read_signals: HashSet<String>,
    driven_signals: HashSet<String>,
    driver_records: BTreeMap<String, Vec<DriverRecord>>,
    /// Combinational constant output candidates & competing non-constant targets.
    const_out_candidates: HashMap<String, String>,
    non_const_targets: HashSet<String>,
    /// Detected clock/reset roles on entity input ports.
    clk_rst_roles: BTreeMap<String, ClkRstRole>,
    /// Output IR fields.
    instances: Vec<ChildInstance>,
    nets: Vec<NetDecl>,
    drivers: Vec<BitDriverEdge>,
    loads: Vec<BitLoadEdge>,
    symbols: Vec<SymbolDef>,
    references: Vec<SymbolRef>,
    diagnostics: Vec<Diagnostic>,
    child_entities: BTreeSet<String>,
    stmt_seq: u64,
    proc_seq: u64,
    conc_seq: u64,
    next_sym_id: u64,
}

impl<'a> IrBuilder<'a> {
    fn new(
        ent: &'a ParsedEntity,
        ws_env: &VhdlWorkspaceEnv,
        known_modules: &'a HashMap<String, ModuleStub>,
    ) -> Self {
        let env = ws_env.clone();
        let mut known_consts = BTreeSet::new();
        for k in env.constants.keys() {
            known_consts.insert(k.clone());
        }
        for k in env.bool_constants.keys() {
            known_consts.insert(k.clone());
        }

        let mut builder = Self {
            ent,
            env,
            known_modules,
            local_components: HashMap::new(),
            signals: BTreeMap::new(),
            known_consts,
            outer_names: BTreeSet::new(),
            read_signals: HashSet::new(),
            driven_signals: HashSet::new(),
            driver_records: BTreeMap::new(),
            const_out_candidates: HashMap::new(),
            non_const_targets: HashSet::new(),
            clk_rst_roles: BTreeMap::new(),
            instances: Vec::new(),
            nets: Vec::new(),
            drivers: Vec::new(),
            loads: Vec::new(),
            symbols: Vec::new(),
            references: Vec::new(),
            diagnostics: Vec::new(),
            child_entities: BTreeSet::new(),
            stmt_seq: 0,
            proc_seq: 0,
            conc_seq: 0,
            next_sym_id: 1,
        };

        // Module symbol
        let mod_id = builder.alloc_sym_id(&ent.name);
        builder.symbols.push(SymbolDef {
            id: mod_id,
            name: ent.name.clone(),
            kind: SymbolKind::Module,
            type_text: "entity".to_string(),
            resolved_width: 0,
            span: ent.span.clone(),
        });

        // Generic parameters
        for g in &ent.generics {
            let nl = g.param.name.to_ascii_lowercase();
            if let Some(v) = g.int_value {
                builder.env.constants.insert(nl.clone(), v);
            }
            if let Some(b) = g.bool_value {
                builder.env.bool_constants.insert(nl.clone(), b);
            }
            builder.known_consts.insert(nl.clone());
            builder.outer_names.insert(nl);
            let sid = builder.alloc_sym_id(&g.param.name);
            builder.symbols.push(SymbolDef {
                id: sid,
                name: g.param.name.clone(),
                kind: SymbolKind::Parameter,
                type_text: if g.param.type_text.is_empty() {
                    "generic".to_string()
                } else {
                    g.param.type_text.clone()
                },
                resolved_width: 32,
                span: g.span.clone(),
            });
        }

        // Entity ports
        for p in &ent.ports {
            let nl = p.name.to_ascii_lowercase();
            let ty = ent
                .port_types
                .get(&nl)
                .cloned()
                .unwrap_or_else(|| VhdlTypeInfo {
                    width: p.width.max(1),
                    width_known: true,
                    msb: p.msb,
                    lsb: p.lsb,
                    is_signed: p.is_signed,
                    is_integer: false,
                    logic_kind: p.logic_kind,
                    type_text: p.type_text.clone(),
                    enum_name: None,
                    array_bounds: None,
                    record_name: None,
                });
            let sid = builder.alloc_sym_id(&p.name);
            builder.symbols.push(SymbolDef {
                id: sid,
                name: p.name.clone(),
                kind: SymbolKind::Port,
                type_text: p.type_text.clone(),
                resolved_width: p.width.max(1),
                span: p.span.clone(),
            });
            builder.outer_names.insert(nl.clone());
            builder.signals.insert(
                nl,
                SignalEntry {
                    canonical_name: p.name.clone(),
                    ty,
                    symbol_id: sid,
                    span: p.span.clone(),
                    is_port: true,
                    port_dir: Some(p.direction),
                },
            );
        }

        builder
    }

    fn alloc_sym_id(&mut self, name: &str) -> u64 {
        let seq = self.next_sym_id;
        self.next_sym_id += 1;
        fnv1a_64(format!("{}:{name}:{seq}", self.ent.name).as_bytes())
    }

    fn emit_diag(&mut self, code: &str, severity: DiagSeverity, msg: String, span: SourceSpan) {
        self.diagnostics.push(Diagnostic {
            code: code.to_string(),
            severity,
            message: msg,
            span,
            hier_path: Some(HierPath::new(&self.ent.name)),
            source: "vericore-vhdl".to_string(),
        });
    }

    fn span_at(&self, arch: &ParsedArchitecture, abs_start: usize, len: usize) -> SourceSpan {
        let line = line_of_offset(&arch.full_stripped, abs_start);
        let col = col_of_offset(&arch.full_stripped, abs_start);
        let end_off = (abs_start + len.saturating_sub(1)).min(arch.full_stripped.len());
        let end_line = line_of_offset(&arch.full_stripped, end_off);
        let end_col = col_of_offset(&arch.full_stripped, end_off);
        SourceSpan::clamped(&arch.source_file, line, col, end_line, end_col)
    }

    fn process_architecture(&mut self, arch: &ParsedArchitecture) {
        self.parse_arch_declarations(arch);
        self.walk_arch_body(arch, &arch.body_text, arch.body_offset, &HashSet::new());
    }

    fn parse_arch_declarations(&mut self, arch: &ParsedArchitecture) {
        // First collect local records, components, and subprograms into local env.
        collect_record_types(&arch.decl_text, &mut self.env);
        collect_components(&arch.decl_text, &mut self.env);
        collect_subprogram_names(&arch.decl_text, &mut self.env);
        for (k, v) in &self.env.components {
            self.local_components
                .entry(k.clone())
                .or_insert_with(|| v.clone());
        }

        // Check local functions & procedures (symbol recording, param shadowing, incomplete return).
        self.parse_local_subprograms(arch);

        // Scan top-level declarative items (skipping inside function/procedure/component/record bodies).
        let masked_decl = mask_nested_decl_blocks(&arch.decl_text);
        for (raw_stmt, rel_off) in split_top_level_with_offsets(&masked_decl, b';') {
            let t = raw_stmt.trim();
            if t.is_empty() {
                continue;
            }
            let lead = raw_stmt.len() - raw_stmt.trim_start().len();
            let abs_off = arch.decl_offset + rel_off + lead;

            if let Some(after_sig) = strip_kw_prefix_ci(t, "signal") {
                self.register_signal_decl(arch, after_sig.trim(), abs_off, false);
            } else if let Some(after_shared) = strip_kw_prefix_ci(t, "shared")
                && let Some(after_var) = strip_kw_prefix_ci(after_shared.trim_start(), "variable")
            {
                self.register_signal_decl(arch, after_var.trim(), abs_off, true);
            } else if let Some(after_const) = strip_kw_prefix_ci(t, "constant") {
                parse_constant_decl(after_const.trim(), &mut self.env);
                if let Some((lhs, _)) = split_top_level_colon(after_const.trim()) {
                    for raw_n in lhs.split(',') {
                        let cname = raw_n.trim();
                        if is_valid_vhdl_ident(cname) {
                            let cl = cname.to_ascii_lowercase();
                            self.known_consts.insert(cl.clone());
                            self.outer_names.insert(cl);
                            let sid = self.alloc_sym_id(cname);
                            let span = self.span_at(arch, abs_off, cname.len());
                            self.symbols.push(SymbolDef {
                                id: sid,
                                name: cname.to_string(),
                                kind: SymbolKind::Localparam,
                                type_text: "constant".to_string(),
                                resolved_width: 32,
                                span,
                            });
                        }
                    }
                }
            } else if let Some(after_sub) = strip_kw_prefix_ci(t, "subtype") {
                parse_subtype_decl(after_sub.trim(), &mut self.env);
                if let Some((tname, _)) = take_ident(after_sub.trim()) {
                    let sid = self.alloc_sym_id(tname);
                    let span = self.span_at(arch, abs_off, tname.len());
                    self.symbols.push(SymbolDef {
                        id: sid,
                        name: tname.to_string(),
                        kind: SymbolKind::TypeDef,
                        type_text: "subtype".to_string(),
                        resolved_width: 0,
                        span,
                    });
                }
            } else if let Some(after_ty) = strip_kw_prefix_ci(t, "type") {
                parse_type_decl(after_ty.trim(), &mut self.env);
                if let Some((tname, _)) = take_ident(after_ty.trim()) {
                    let sid = self.alloc_sym_id(tname);
                    let span = self.span_at(arch, abs_off, tname.len());
                    self.symbols.push(SymbolDef {
                        id: sid,
                        name: tname.to_string(),
                        kind: SymbolKind::TypeDef,
                        type_text: "type".to_string(),
                        resolved_width: 0,
                        span,
                    });
                }
            }
        }
    }

    fn register_signal_decl(
        &mut self,
        arch: &ParsedArchitecture,
        decl_body: &str,
        abs_off: usize,
        is_shared_var: bool,
    ) {
        let Some((lhs, rhs)) = split_top_level_colon(decl_body) else {
            return;
        };
        let type_part = rhs.split(":=").next().unwrap_or(rhs).trim();
        let ty = parse_vhdl_type_info(type_part, &self.env.constants, &self.env);

        for raw_name in lhs.split(',') {
            let name = raw_name.trim();
            if !is_valid_vhdl_ident(name) {
                continue;
            }
            let nl = name.to_ascii_lowercase();
            let span = self.span_at(arch, abs_off, name.len());
            if self.outer_names.contains(&nl) {
                self.emit_diag(
                    "ShadowValue",
                    DiagSeverity::Warning,
                    format!("declaration of '{name}' shadows an outer entity port or generic"),
                    span.clone(),
                );
            }
            let sid = self.alloc_sym_id(name);
            self.symbols.push(SymbolDef {
                id: sid,
                name: name.to_string(),
                kind: if is_shared_var {
                    SymbolKind::Variable
                } else {
                    SymbolKind::Net
                },
                type_text: ty.type_text.clone(),
                resolved_width: ty.width.max(1),
                span: span.clone(),
            });
            self.nets.push(NetDecl {
                name: name.to_string(),
                width: ty.width.max(1),
                is_signed: ty.is_signed,
                logic_kind: ty.logic_kind,
                span: span.clone(),
            });
            self.outer_names.insert(nl.clone());
            self.signals.insert(
                nl,
                SignalEntry {
                    canonical_name: name.to_string(),
                    ty: ty.clone(),
                    symbol_id: sid,
                    span,
                    is_port: false,
                    port_dir: None,
                },
            );
        }
    }

    fn parse_local_subprograms(&mut self, arch: &ParsedArchitecture) {
        let decl = &arch.decl_text;
        let lower = decl.to_ascii_lowercase();
        let mut from = 0usize;

        while from < decl.len() {
            let next_fn = find_kw(&lower[from..], "function").map(|r| (from + r, true));
            let next_pr = find_kw(&lower[from..], "procedure").map(|r| (from + r, false));
            let Some((kw_pos, is_fn)) = (match (next_fn, next_pr) {
                (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            }) else {
                break;
            };
            let kw_len = if is_fn {
                "function".len()
            } else {
                "procedure".len()
            };
            let before = lower[..kw_pos].trim_end();
            if ends_with_kw(before, "end") {
                from = kw_pos + kw_len;
                continue;
            }
            let after_kw = decl[kw_pos + kw_len..].trim_start();
            let Some((fn_name, rest)) = take_ident(after_kw) else {
                from = kw_pos + kw_len;
                continue;
            };
            let fn_span = self.span_at(arch, arch.decl_offset + kw_pos, fn_name.len());
            let sid = self.alloc_sym_id(fn_name);
            self.symbols.push(SymbolDef {
                id: sid,
                name: fn_name.to_string(),
                kind: if is_fn {
                    SymbolKind::Function
                } else {
                    SymbolKind::Task
                },
                type_text: if is_fn {
                    "function".to_string()
                } else {
                    "procedure".to_string()
                },
                resolved_width: 0,
                span: fn_span.clone(),
            });

            // Check parameter list shadowing.
            let mut after_params = rest.trim_start();
            if after_params.starts_with('(')
                && let Some(close) = find_matching_paren(after_params, 0)
            {
                let params_inner = &after_params[1..close];
                for pdecl in split_top_level(params_inner, b';') {
                    if let Some((plhs, _)) = split_top_level_colon(pdecl.trim()) {
                        let cleaned = strip_kw_prefix_ci(plhs.trim(), "constant")
                            .or_else(|| strip_kw_prefix_ci(plhs.trim(), "signal"))
                            .or_else(|| strip_kw_prefix_ci(plhs.trim(), "variable"))
                            .unwrap_or(plhs.trim());
                        for pname in cleaned.split(',') {
                            let pn = pname.trim();
                            if is_valid_vhdl_ident(pn)
                                && self.outer_names.contains(&pn.to_ascii_lowercase())
                            {
                                self.emit_diag(
                                    "ShadowValue",
                                    DiagSeverity::Warning,
                                    format!(
                                        "parameter '{pn}' in subprogram '{fn_name}' shadows outer declaration"
                                    ),
                                    fn_span.clone(),
                                );
                            }
                        }
                    }
                }
                after_params = after_params[close + 1..].trim_start();
            }

            // Find `is ... begin ... end [function|procedure|<fn_name>];`
            let rest_offset = decl.len() - after_params.len();
            let tail_lower = &lower[rest_offset..];
            let Some(is_rel) = find_kw(tail_lower, "is") else {
                from = rest_offset;
                continue;
            };
            // Ensure no `;` before `is` (otherwise it's a forward declaration).
            if tail_lower[..is_rel].contains(';') {
                from = rest_offset;
                continue;
            }
            let after_is_off = rest_offset + is_rel + 2;
            let Some(begin_rel) = find_kw(&lower[after_is_off..], "begin") else {
                from = after_is_off;
                continue;
            };
            let body_start = after_is_off + begin_rel + "begin".len();
            let Some(end_rel) = find_subprogram_end(
                &lower[body_start..],
                if is_fn { "function" } else { "procedure" },
                &fn_name.to_ascii_lowercase(),
            ) else {
                from = body_start;
                continue;
            };
            let body_end = body_start + end_rel;

            if is_fn {
                let stmts = parse_proc_stmts(
                    &decl[body_start..body_end],
                    arch.decl_offset + body_start,
                    arch,
                );
                if !returns_on_all_paths(&stmts) {
                    self.emit_diag(
                        "IncompleteReturn",
                        DiagSeverity::Warning,
                        format!(
                            "function '{fn_name}' does not return a value on all control paths"
                        ),
                        fn_span,
                    );
                }
            }

            from = body_end;
        }
    }

    fn walk_arch_body(
        &mut self,
        arch: &ParsedArchitecture,
        slice: &str,
        base_offset: usize,
        loop_vars: &HashSet<String>,
    ) {
        let lower = slice.to_ascii_lowercase();
        let bytes = slice.as_bytes();
        let len = slice.len();
        let mut i = 0usize;
        let mut seen_unresolved_gen_conds: HashSet<String> = HashSet::new();
        let mut seen_unresolved_gen_cmps: HashMap<String, Vec<(GenCmpOp, i64)>> = HashMap::new();

        while i < len {
            // Skip whitespace & stray semicolons.
            while i < len && (bytes[i].is_ascii_whitespace() || bytes[i] == b';') {
                i += 1;
            }
            if i >= len {
                break;
            }

            let stmt_start = i;
            let tail = &slice[i..];
            let tail_l = &lower[i..];

            // Detect optional statement label `lbl : ...`
            let (label_opt, after_label_off) = parse_optional_label(tail);
            let after_lbl = &slice[stmt_start + after_label_off..];
            let after_lbl_l = &lower[stmt_start + after_label_off..];

            // 1. `process` block (`[lbl :] [postponed] process [(sens)] [is] ... begin ... end process [lbl];`)
            let proc_check = strip_kw_prefix_ci(after_lbl, "postponed")
                .map(str::trim_start)
                .unwrap_or(after_lbl);
            if strip_kw_prefix_ci(proc_check, "process").is_some() {
                let proc_kw_off = slice.len() - proc_check.len();
                if let Some(end_after_semi) = find_end_process_after_semi(&lower[proc_kw_off..]) {
                    let proc_end = proc_kw_off + end_after_semi;
                    self.analyze_process_block(
                        arch,
                        label_opt,
                        &slice[proc_kw_off..proc_end],
                        base_offset + proc_kw_off,
                        loop_vars,
                    );
                    i = proc_end;
                    continue;
                }
            }

            // 2. `generate` block (`[lbl :] if ... generate ... end generate;` or `[lbl :] for ... generate ... end generate;`)
            if is_generate_header(after_lbl_l) {
                if label_opt.is_none() {
                    let span = self.span_at(arch, base_offset + stmt_start, 8);
                    self.emit_diag(
                        "UnnamedGenerate",
                        DiagSeverity::Warning,
                        "generate block lacks an explicit label".to_string(),
                        span,
                    );
                }
                let gen_start = stmt_start + after_label_off;
                if let Some((
                    gen_decl_opt,
                    gen_decl_off,
                    gen_body,
                    gen_body_off,
                    next_pos,
                    cond_opt,
                    loop_spec_opt,
                )) =
                    parse_generate_block(slice, &lower, gen_start, base_offset, &self.env.constants)
                {
                    let active = match cond_opt {
                        Some(cond_expr) => match eval_vhdl_bool_expr(
                            &cond_expr,
                            &self.env.constants,
                            &self.env.bool_constants,
                        ) {
                            Some(b) => b,
                            None => {
                                // Unresolved condition: prevent mutually exclusive sibling generate
                                // branches (`if <X>` vs `if not <X>`, OR `if G = 0` vs `if G = 1`,
                                // `if G = 0` vs `if G > 0`, etc.) from BOTH elaborating.
                                let norm = normalize_gen_cond(&cond_expr);
                                if let Some((var, op, val)) =
                                    parse_symbolic_gen_cmp(&norm, &self.env.constants)
                                {
                                    let existing = seen_unresolved_gen_cmps.entry(var).or_default();
                                    let conflicts = existing
                                        .iter()
                                        .any(|&(po, pv)| gen_cmps_disjoint(po, pv, op, val));
                                    if conflicts {
                                        false
                                    } else {
                                        existing.push((op, val));
                                        true
                                    }
                                } else if let Some(after_not) = strip_kw_prefix_ci(&norm, "not") {
                                    let inner = normalize_gen_cond(after_not);
                                    !seen_unresolved_gen_conds.contains(&inner)
                                } else {
                                    seen_unresolved_gen_conds.insert(norm);
                                    true
                                }
                            }
                        },
                        None => true,
                    };
                    if active {
                        // Parse VHDL-2008 declarative items inside `generate ... begin ... end generate`.
                        if let Some(gen_decl) = gen_decl_opt {
                            for (raw_d, d_rel) in split_top_level_with_offsets(gen_decl, b';') {
                                let t = raw_d.trim();
                                if t.is_empty() {
                                    continue;
                                }
                                let lead = raw_d.len() - raw_d.trim_start().len();
                                let d_abs = gen_decl_off + d_rel + lead;
                                if let Some(after_sig) = strip_kw_prefix_ci(t, "signal") {
                                    self.register_signal_decl(arch, after_sig.trim(), d_abs, false);
                                } else if let Some(after_const) = strip_kw_prefix_ci(t, "constant")
                                {
                                    parse_constant_decl(after_const.trim(), &mut self.env);
                                } else if let Some(after_ty) = strip_kw_prefix_ci(t, "type") {
                                    parse_type_decl(after_ty.trim(), &mut self.env);
                                }
                            }
                        }

                        if let Some((lv, range_spec)) = loop_spec_opt {
                            let lv_low = lv.to_ascii_lowercase();
                            let mut child_loops = loop_vars.clone();
                            child_loops.insert(lv_low.clone());
                            let prev_val = self.env.constants.get(&lv_low).copied();
                            match range_spec {
                                GenRangeSpec::Concrete(a, b, is_downto) => {
                                    // Per IEEE 1076, `a downto b` with `a < b` or `a to b` with `a > b`
                                    // is a NULL RANGE: 0 iterations (skip generate body completely).
                                    let is_null_range =
                                        (is_downto && a < b) || (!is_downto && a > b);
                                    if !is_null_range {
                                        let (lo, hi) = (a.min(b), a.max(b));
                                        let count = (hi - lo + 1).clamp(1, 16);
                                        for val in lo..lo + count {
                                            self.env.constants.insert(lv_low.clone(), val);
                                            self.walk_arch_body(
                                                arch,
                                                gen_body,
                                                gen_body_off,
                                                &child_loops,
                                            );
                                        }
                                    }
                                }
                                GenRangeSpec::HalfKnown(rep_val) => {
                                    // One endpoint is statically known (e.g. `for i in 3 to HPM_NUM+2`
                                    // vs `for i in HPM_NUM+3 to 31`, or `for r in NUM_REGIONS-1 downto 0`).
                                    // Bind `lv` to the known endpoint while keeping `lv` in `child_loops`
                                    // so `skip_oob` suppresses bogus OOB while distinct loops & `r`/`r+1`
                                    // chains map to distinct bit slots!
                                    self.env.constants.insert(lv_low.clone(), rep_val);
                                    self.walk_arch_body(arch, gen_body, gen_body_off, &child_loops);
                                }
                                GenRangeSpec::Unknown => {
                                    // Fully unresolved bounds: walk once without binding a fake 0 index.
                                    self.walk_arch_body(arch, gen_body, gen_body_off, &child_loops);
                                }
                            }
                            if let Some(pv) = prev_val {
                                self.env.constants.insert(lv_low, pv);
                            } else {
                                self.env.constants.remove(&lv_low);
                            }
                        } else {
                            self.walk_arch_body(arch, gen_body, gen_body_off, loop_vars);
                        }
                    }
                    i = next_pos;
                    continue;
                }
            }

            // 3. `block` statement (`[lbl :] block ... begin ... end block;`)
            if strip_kw_prefix_ci(after_lbl, "block").is_some() {
                let blk_start = stmt_start + after_label_off;
                if let Some((blk_body, blk_body_off, next_pos)) =
                    parse_block_stmt(slice, &lower, blk_start, base_offset)
                {
                    self.walk_arch_body(arch, blk_body, blk_body_off, loop_vars);
                    i = next_pos;
                    continue;
                }
            }

            // 4. Otherwise scan to the next top-level `;` (handles instantiations, concurrent assignments,
            //    `with ... select`, `assert`, `report`, etc.).
            let stmt_end = find_next_top_level_semi(slice, stmt_start);
            let raw_stmt = slice[stmt_start..stmt_end].trim();
            let raw_lower = raw_stmt.to_ascii_lowercase();
            let stmt_after_lbl_start = (stmt_start + after_label_off).min(stmt_end);
            let stmt_after_lbl = slice[stmt_after_lbl_start..stmt_end].trim();

            if !raw_stmt.is_empty() {
                // Skip `assert ... report ...` and `report ...` statements.
                if strip_kw_prefix_ci(stmt_after_lbl, "assert").is_some()
                    || strip_kw_prefix_ci(stmt_after_lbl, "report").is_some()
                {
                    i = (stmt_end + 1).min(len);
                    continue;
                }

                // Child instantiation: has `label : ... port map (...)` (or `generic map (...)` + `port map`)
                if let Some(inst_lbl) = label_opt
                    && find_kw(&raw_lower, "port").is_some()
                    && find_kw(&raw_lower, "map").is_some()
                {
                    self.analyze_instantiation(
                        arch,
                        inst_lbl,
                        stmt_after_lbl,
                        base_offset + stmt_start,
                        loop_vars,
                    );
                } else if raw_stmt.contains("<=") {
                    self.analyze_concurrent_assign(
                        arch,
                        stmt_after_lbl,
                        base_offset + stmt_after_lbl_start,
                        loop_vars,
                    );
                } else {
                    let _ = tail_l;
                }
            }

            i = (stmt_end + 1).min(len);
        }
    }

    fn analyze_instantiation(
        &mut self,
        arch: &ParsedArchitecture,
        inst_lbl: &str,
        after_colon: &str,
        abs_start: usize,
        loop_vars: &HashSet<String>,
    ) {
        let mut r = after_colon.trim();
        if let Some(after_ent) = strip_kw_prefix_ci(r, "entity") {
            r = after_ent.trim_start();
            // Strip `<lib>.` (e.g., `work.foo` or `neorv32.neorv32_cpu`).
            if let Some(dot) = r.find('.') {
                r = r[dot + 1..].trim_start();
            }
        } else if let Some(after_comp) = strip_kw_prefix_ci(r, "component") {
            r = after_comp.trim_start();
        } else if let Some(after_cfg) = strip_kw_prefix_ci(r, "configuration") {
            r = after_cfg.trim_start();
            if let Some(dot) = r.find('.') {
                r = r[dot + 1..].trim_start();
            }
        }

        let Some((raw_mod_name, mut rest)) = take_ident(r) else {
            return;
        };
        // Strip optional architecture selector `entity work.foo(rtl)`
        let rest_trim = rest.trim_start();
        if rest_trim.starts_with('(')
            && let Some(close) = find_matching_paren(rest_trim, 0)
        {
            rest = &rest_trim[close + 1..];
        }

        let mod_lower = raw_mod_name.to_ascii_lowercase();
        let child_stub = self
            .known_modules
            .get(&mod_lower)
            .or_else(|| self.local_components.get(&mod_lower))
            .cloned();
        let canonical_mod = child_stub
            .as_ref()
            .map(|s| s.module_name.clone())
            .unwrap_or_else(|| raw_mod_name.to_string());

        self.child_entities.insert(canonical_mod.clone());

        let inst_span = self.span_at(arch, abs_start, inst_lbl.len());
        let sid = self.alloc_sym_id(inst_lbl);
        self.symbols.push(SymbolDef {
            id: sid,
            name: inst_lbl.to_string(),
            kind: SymbolKind::Instance,
            type_text: canonical_mod.clone(),
            resolved_width: 0,
            span: inst_span.clone(),
        });
        self.references.push(SymbolRef {
            target_name: canonical_mod.clone(),
            target_symbol_id: None,
            context: RefContext::Instantiation,
            span: inst_span.clone(),
        });

        // Parse `generic map (...)`
        let mut param_overrides: Vec<(String, String)> = Vec::new();
        let mut override_int_env = self.env.constants.clone();
        if let Some((gen_inner, _)) = find_map_clause(rest, "generic") {
            for (idx, item) in split_top_level(gen_inner, b',').into_iter().enumerate() {
                let t = item.trim();
                if t.is_empty() {
                    continue;
                }
                let (pname, val_raw) = if let Some((l, rv)) = t.split_once("=>") {
                    (l.trim().to_string(), rv.trim())
                } else if let Some(ref stub) = child_stub
                    && let Some(p) = stub.parameters.get(idx)
                {
                    (p.name.clone(), t)
                } else {
                    (format!("G{idx}"), t)
                };
                if let Some(iv) = eval_vhdl_int_expr(val_raw, &self.env.constants) {
                    override_int_env.insert(pname.to_ascii_lowercase(), iv);
                }
                param_overrides.push((pname, vhdl_literal_to_sv(val_raw)));
            }
        }

        // Build case-insensitive child port table (with overridden generic widths if applicable).
        let mut child_ports_by_lower: HashMap<String, (PortSummary, u32, bool)> = HashMap::new();
        let mut child_ports_ordered: Vec<PortSummary> = Vec::new();
        let has_param_overrides = !param_overrides.is_empty();
        if let Some(ref stub) = child_stub {
            for cp in &stub.ports {
                let mut eff_w = cp.width.max(1);
                let mut eff_known = true;
                // Check if port type is a known record, array, or unresolved generic-dependent vector.
                let ty_base = cp
                    .type_text
                    .trim()
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if self.env.records.contains_key(&ty_base)
                    || self
                        .env
                        .subtypes
                        .get(&ty_base)
                        .is_some_and(|st| !st.width_known)
                {
                    eff_known = false;
                } else if has_param_overrides
                    && !cp.type_text.is_empty()
                    && cp.type_text.contains('(')
                {
                    let re_eval = parse_vhdl_type_info(&cp.type_text, &override_int_env, &self.env);
                    if re_eval.width_known {
                        eff_w = re_eval.width.max(1);
                    } else {
                        eff_known = false;
                    }
                } else if has_param_overrides
                    && stub.parameters.iter().any(|p| {
                        param_overrides
                            .iter()
                            .any(|(k, _)| k.eq_ignore_ascii_case(&p.name))
                    })
                    && cp.width > 1
                {
                    eff_known = false;
                }
                child_ports_by_lower
                    .insert(cp.name.to_ascii_lowercase(), (cp.clone(), eff_w, eff_known));
                child_ports_ordered.push(cp.clone());
            }
        }

        let mut connections: Vec<PortConnection> = Vec::new();
        let mut connected_formals: HashSet<String> = HashSet::new();

        if let Some((port_inner, inner_rel_in_rest)) = find_map_clause(rest, "port") {
            let rest_offset_in_after_colon = after_colon.len() - rest.len();
            let colon_prefix_offset = arch.full_stripped[abs_start..]
                .find(':')
                .map_or(0, |p| p + 1);
            let after_colon_abs = abs_start + colon_prefix_offset;
            let port_inner_abs = after_colon_abs + rest_offset_in_after_colon + inner_rel_in_rest;

            for (idx, (raw_assoc, assoc_rel)) in split_top_level_with_offsets(port_inner, b',')
                .into_iter()
                .enumerate()
            {
                let t = raw_assoc.trim();
                if t.is_empty() {
                    continue;
                }
                let lead = raw_assoc.len() - raw_assoc.trim_start().len();
                let assoc_span = self.span_at(arch, port_inner_abs + assoc_rel + lead, t.len());

                let (formal_raw, actual_raw) = if let Some((l, rv)) = t.split_once("=>") {
                    (l.trim(), rv.trim())
                } else if let Some(cp) = child_ports_ordered.get(idx) {
                    (cp.name.as_str(), t)
                } else {
                    continue;
                };

                // Handle sliced formal `formal(7 downto 0) => sig` or type conversion `std_logic_vector(formal) => sig`.
                let (formal_base, formal_slice) =
                    extract_base_and_slice(formal_raw, &self.env.constants);
                let formal_lower = formal_base.to_ascii_lowercase();
                let child_port_info = child_ports_by_lower.get(&formal_lower);
                let canonical_formal = child_port_info
                    .map(|(p, _, _)| p.name.clone())
                    .unwrap_or_else(|| formal_base.to_string());

                connected_formals.insert(formal_lower.clone());

                // Handle explicit `port_x => open`
                if actual_raw.eq_ignore_ascii_case("open") {
                    if let Some((cp, _, _)) = child_port_info {
                        let code = match cp.direction {
                            PortDirection::Input => "UnconnectedInputPort",
                            PortDirection::Output => "UnconnectedOutputPort",
                            _ => "UnconnectedInOutPort",
                        };
                        self.emit_diag(
                            code,
                            DiagSeverity::Warning,
                            format!(
                                "port '{canonical_formal}' on instance '{inst_lbl}' is left open"
                            ),
                            assoc_span,
                        );
                    }
                    continue;
                }

                // Extract base connected signal (and exact bit/array/record-field slice) from actual expression.
                let (actual_base, mut actual_slice) =
                    extract_base_and_slice(actual_raw, &self.env.constants);
                let actual_entry_opt = self.signals.get(&actual_base.to_ascii_lowercase()).cloned();
                let actual_sig_opt = actual_entry_opt.as_ref().map(|s| s.canonical_name.clone());
                if let Some(ref entry) = actual_entry_opt
                    && (actual_raw.contains('.')
                        || (actual_raw.contains('(') && entry.ty.record_name.is_some()))
                {
                    let (f_hi, f_lo, _) = resolve_target_slice(actual_raw, entry, &self.env);
                    actual_slice = Some((f_hi, f_lo));
                }

                // Build normalized `expr_text` with SV-style `[msb:lsb]` if sliced/indexed so
                // `DesignGraph::extract_conn_signals` preserves exact bit/array slots and NEVER
                // leaks index constants (like `IODEV_SYSINFO` or loop var `i`) as connected signals!
                let expr_text = if let Some(ref sig_canon) = actual_sig_opt {
                    if let Some((hi, lo)) = actual_slice {
                        format!("{sig_canon}[{hi}:{lo}]")
                    } else if is_simple_signal_expr(actual_raw, actual_base)
                        || actual_raw.starts_with(actual_base)
                            && actual_raw[actual_base.len()..]
                                .trim_start()
                                .starts_with(['(', '.'])
                    {
                        sig_canon.clone()
                    } else {
                        actual_raw.to_string()
                    }
                } else {
                    actual_raw.to_string()
                };

                let connected_signal = if actual_sig_opt.is_some()
                    && (is_simple_signal_expr(actual_raw, actual_base)
                        || actual_slice.is_some()
                        || (actual_raw.starts_with(actual_base)
                            && actual_raw[actual_base.len()..]
                                .trim_start()
                                .starts_with(['(', '.'])))
                {
                    actual_sig_opt.clone()
                } else {
                    None
                };

                // Record port binding reference & parent read/drive tracking.
                self.references.push(SymbolRef {
                    target_name: canonical_formal.clone(),
                    target_symbol_id: None,
                    context: RefContext::PortBinding,
                    span: assoc_span.clone(),
                });

                let child_dir = child_port_info
                    .map(|(p, _, _)| p.direction)
                    .unwrap_or(PortDirection::Inout);

                match child_dir {
                    PortDirection::Input => {
                        self.record_expr_reads(actual_raw, &assoc_span, loop_vars);
                    }
                    PortDirection::Output => {
                        if let Some(entry) =
                            self.signals.get(&actual_base.to_ascii_lowercase()).cloned()
                        {
                            // Check port direction coercion: child Output driving parent Input port!
                            if entry.port_dir == Some(PortDirection::Input) {
                                self.emit_diag(
                                    "OutputPortCoercion",
                                    DiagSeverity::Warning,
                                    format!(
                                        "output port '{canonical_formal}' of '{inst_lbl}' drives input port '{}'",
                                        entry.canonical_name
                                    ),
                                    assoc_span.clone(),
                                );
                            }
                            let nl = actual_base.to_ascii_lowercase();
                            self.driven_signals.insert(nl.clone());
                            self.non_const_targets.insert(nl.clone());
                            let (lo, hi) = actual_slice
                                .map(|(a, b)| (a.min(b), a.max(b)))
                                .unwrap_or((0, entry.ty.width.saturating_sub(1)));
                            self.driver_records
                                .entry(nl)
                                .or_default()
                                .push(DriverRecord {
                                    group_id: format!("inst#{inst_lbl}.{canonical_formal}"),
                                    lo,
                                    hi,
                                    is_tristate: false,
                                    is_rtl: false,
                                    symbolic_slice: extract_unresolved_symbolic_slice(
                                        actual_raw,
                                        &self.env.constants,
                                    ),
                                    span: assoc_span.clone(),
                                });
                            self.references.push(SymbolRef {
                                target_name: entry.canonical_name,
                                target_symbol_id: Some(entry.symbol_id),
                                context: RefContext::Write,
                                span: assoc_span.clone(),
                            });
                        } else if parse_vhdl_const_rhs(actual_raw).is_some() {
                            self.emit_diag(
                                "OutputPortCoercion",
                                DiagSeverity::Warning,
                                format!(
                                    "output port '{canonical_formal}' of '{inst_lbl}' is connected to a constant literal"
                                ),
                                assoc_span.clone(),
                            );
                        }
                    }
                    PortDirection::Inout
                    | PortDirection::Ref
                    | PortDirection::Interface
                    | PortDirection::Unknown => {
                        self.record_expr_reads(actual_raw, &assoc_span, loop_vars);
                        let nl = actual_base.to_ascii_lowercase();
                        if self.signals.contains_key(&nl) {
                            self.driven_signals.insert(nl.clone());
                            self.non_const_targets.insert(nl);
                        }
                    }
                }

                // Port width mismatch check (`PortWidthTruncate` / `PortWidthExpand`).
                if let Some((cp, formal_w_full, formal_w_known)) = child_port_info
                    && *formal_w_known
                {
                    let formal_w = formal_slice
                        .map(|(a, b)| a.abs_diff(b) + 1)
                        .unwrap_or(*formal_w_full);
                    let actual_info =
                        self.analyze_expr(actual_raw, &assoc_span, loop_vars, &HashMap::new());
                    if !actual_info.is_polymorphic_agg
                        && let Some(actual_w) = actual_info.width
                        && actual_w != formal_w
                    {
                        let trunc = match cp.direction {
                            PortDirection::Input => actual_w > formal_w,
                            PortDirection::Output => formal_w > actual_w,
                            _ => actual_w > formal_w,
                        };
                        let code = if trunc {
                            "PortWidthTruncate"
                        } else {
                            "PortWidthExpand"
                        };
                        self.emit_diag(
                            code,
                            DiagSeverity::Warning,
                            format!(
                                "port '{canonical_formal}' width ({formal_w}) does not match connected expression width ({actual_w}) on instance '{inst_lbl}'"
                            ),
                            assoc_span.clone(),
                        );
                    }
                }

                connections.push(PortConnection {
                    port_name: canonical_formal,
                    expr_text,
                    connected_signal,
                    span: assoc_span,
                });
            }
        }

        // Check omitted ports on resolved child module.
        for cp in &child_ports_ordered {
            let pl = cp.name.to_ascii_lowercase();
            if !connected_formals.contains(&pl) {
                let code = match cp.direction {
                    PortDirection::Input => "UnconnectedInputPort",
                    PortDirection::Output => "UnconnectedOutputPort",
                    _ => "UnconnectedInOutPort",
                };
                self.emit_diag(
                    code,
                    DiagSeverity::Warning,
                    format!(
                        "port '{}' on instance '{inst_lbl}' of '{canonical_mod}' is unconnected",
                        cp.name
                    ),
                    inst_span.clone(),
                );
            }
        }

        self.instances.push(ChildInstance {
            instance_name: inst_lbl.to_string(),
            module_name: canonical_mod,
            param_overrides,
            connections,
            span: inst_span,
        });
    }

    fn analyze_concurrent_assign(
        &mut self,
        arch: &ParsedArchitecture,
        stmt: &str,
        abs_start: usize,
        loop_vars: &HashSet<String>,
    ) {
        let span = self.span_at(arch, abs_start, stmt.len());
        let stmt_l = stmt.to_ascii_lowercase();

        // Handle `with <sel> select <lhs> <= <v1> when <c1>, <v2> when others`
        let (sel_expr_opt, assign_part) = if strip_kw_prefix_ci(stmt, "with").is_some()
            && let Some(sel_pos) = find_kw(&stmt_l, "select")
        {
            let sel = stmt["with".len()..sel_pos].trim();
            (Some(sel), stmt[sel_pos + "select".len()..].trim())
        } else {
            (None, stmt)
        };

        let Some((lhs_raw, rhs_raw)) = assign_part.split_once("<=") else {
            return;
        };
        let lhs_trim = lhs_raw.trim();
        let rhs_trim = rhs_raw.trim();

        self.conc_seq += 1;
        let group_id = format!("conc#{}", self.conc_seq);
        self.stmt_seq += 1;
        let consumer = format!("{}.assign@{}", self.ent.name, self.stmt_seq);

        if let Some(sel) = sel_expr_opt {
            let empty_vars = HashMap::new();
            let empty_var_deps = HashMap::new();
            let sel_deps = self.collect_expr_signal_deps(
                sel,
                &span,
                loop_vars,
                &empty_vars,
                &empty_var_deps,
                true,
            );
            let mut seen_keys = HashSet::new();
            self.emit_dep_loads(&sel_deps, &consumer, &span, true, &mut seen_keys);
            let _ = self.analyze_expr(sel, &span, loop_vars, &empty_vars);
        }

        // Split conditional concurrent `val1 when cond1 else val2 when cond2 else val3`
        // or selected `val1 when choice1, val2 when others`.
        let rhs_parts = split_concurrent_rhs(rhs_trim, sel_expr_opt.is_some());
        let is_simple_unconditional =
            sel_expr_opt.is_none() && rhs_parts.len() == 1 && rhs_parts[0].1.is_none();

        let (lhs_base, lhs_slice) = extract_base_and_slice(lhs_trim, &self.env.constants);
        let lhs_lower = lhs_base.to_ascii_lowercase();
        let target_entry = self.signals.get(&lhs_lower).cloned();

        // Check static OOB on LHS index (skip if index contains a loop variable!).
        let mut skip_oob = false;
        if let Some(open) = lhs_trim.find('(')
            && let Some(close) = find_matching_paren(lhs_trim, open)
        {
            let idx_part = &lhs_trim[open + 1..close];
            skip_oob = extract_vhdl_identifiers(idx_part)
                .iter()
                .any(|id| loop_vars.contains(&id.to_ascii_lowercase()));
        }
        if let Some(ref entry) = target_entry {
            if !skip_oob {
                self.check_static_index_oob(lhs_trim, entry, &span);
            }
        } else if !is_vhdl_keyword(&lhs_lower)
            && !loop_vars.contains(&lhs_lower)
            && is_valid_vhdl_ident(lhs_base)
        {
            self.emit_diag(
                "ImplicitNet",
                DiagSeverity::Warning,
                format!("signal '{lhs_base}' is assigned without an explicit declaration"),
                span.clone(),
            );
        }

        let (drv_msb, drv_lsb, lhs_w, lhs_signed) = if let Some(ref entry) = target_entry {
            let (hi, lo, w) = resolve_target_slice(lhs_trim, entry, &self.env);
            (hi, lo, w, entry.ty.is_signed)
        } else {
            (0, 0, None, false)
        };

        let mut any_tristate = false;
        let mut all_const_val: Option<String> = None;
        let mut has_non_const = false;

        for (val_expr, cond_opt) in &rhs_parts {
            // Strip optional `after <delay>` clause before expression analysis.
            let clean_val = strip_after_delay(val_expr);
            let info = self.analyze_expr(clean_val, &span, loop_vars, &HashMap::new());
            if info.is_tristate_lit {
                any_tristate = true;
            }
            self.emit_loads_for_expr(clean_val, &consumer, &span, loop_vars, &HashMap::new());
            if let Some(cond) = cond_opt {
                let empty_vars = HashMap::new();
                let empty_var_deps = HashMap::new();
                let _ = self.analyze_expr(cond, &span, loop_vars, &empty_vars);
                let cond_deps = self.collect_expr_signal_deps(
                    cond,
                    &span,
                    loop_vars,
                    &empty_vars,
                    &empty_var_deps,
                    true,
                );
                let mut seen_keys = HashSet::new();
                self.emit_dep_loads(&cond_deps, &consumer, &span, true, &mut seen_keys);
            }

            // Width & sign checks against LHS.
            if let Some(lw) = lhs_w
                && !info.is_polymorphic_agg
                && !info.is_tristate_lit
                && let Some(rw) = info.width
                && rw != lw
            {
                let code = if rw > lw {
                    "WidthTruncate"
                } else {
                    "WidthExpand"
                };
                self.emit_diag(
                    code,
                    DiagSeverity::Warning,
                    format!(
                        "assignment to '{lhs_base}' ({lw}-bit) from {rw}-bit expression '{clean_val}'"
                    ),
                    span.clone(),
                );
            }
            if let Some(rs) = info.is_signed
                && target_entry.as_ref().is_some_and(|e| {
                    let tl = e.ty.type_text.to_ascii_lowercase();
                    tl.starts_with("signed") || tl.starts_with("unsigned")
                })
                && rs != lhs_signed
                && !info.is_polymorphic_agg
            {
                self.emit_diag(
                    "SignCompare",
                    DiagSeverity::Warning,
                    format!("implicit signedness mismatch assigning to '{lhs_base}'"),
                    span.clone(),
                );
            }

            if is_simple_unconditional {
                if let Some(cv) = parse_vhdl_const_rhs(clean_val) {
                    all_const_val = Some(cv);
                } else {
                    has_non_const = true;
                }
            } else {
                has_non_const = true;
            }
        }

        if let Some(entry) = target_entry {
            if entry.port_dir == Some(PortDirection::Input) {
                self.emit_diag(
                    "InputPortCoercion",
                    DiagSeverity::Warning,
                    format!(
                        "input port '{}' is driven inside architecture",
                        entry.canonical_name
                    ),
                    span.clone(),
                );
            }
            self.driven_signals.insert(lhs_lower.clone());
            if !has_non_const
                && let Some(cv) = all_const_val
                && lhs_slice.is_none()
            {
                self.const_out_candidates
                    .entry(lhs_lower.clone())
                    .or_insert(cv);
            } else {
                self.non_const_targets.insert(lhs_lower.clone());
            }

            self.drivers.push(BitDriverEdge {
                driver_hier: consumer,
                target_net: entry.canonical_name.clone(),
                msb: drv_msb,
                lsb: drv_lsb,
                is_sequential: false,
                span: span.clone(),
            });
            self.driver_records
                .entry(lhs_lower)
                .or_default()
                .push(DriverRecord {
                    group_id,
                    lo: drv_lsb.min(drv_msb),
                    hi: drv_lsb.max(drv_msb),
                    is_tristate: any_tristate,
                    is_rtl: true,
                    symbolic_slice: extract_unresolved_symbolic_slice(
                        lhs_trim,
                        &self.env.constants,
                    ),
                    span: span.clone(),
                });
            self.references.push(SymbolRef {
                target_name: entry.canonical_name,
                target_symbol_id: Some(entry.symbol_id),
                context: RefContext::Write,
                span,
            });
        }
    }

    fn analyze_process_block(
        &mut self,
        arch: &ParsedArchitecture,
        label_opt: Option<&str>,
        proc_text: &str,
        abs_start: usize,
        loop_vars: &HashSet<String>,
    ) {
        self.proc_seq += 1;
        let proc_idx = self.proc_seq;
        let proc_lower = proc_text.to_ascii_lowercase();

        // Split process header / declarative part / `begin` / body / `end process`.
        let Some(begin_rel) = find_kw(&proc_lower, "begin") else {
            return;
        };
        let header_and_decls = &proc_text[..begin_rel];
        let body_start_rel = begin_rel + "begin".len();
        let body_end_rel = find_end_keyword(&proc_lower[body_start_rel..], "process")
            .map(|r| body_start_rel + r)
            .unwrap_or(proc_text.len());
        let proc_body = &proc_text[body_start_rel..body_end_rel];
        let proc_body_abs = abs_start + body_start_rel;

        // Parse local `variable` and `constant` declarations inside process header.
        let mut local_vars: HashMap<String, VhdlTypeInfo> = HashMap::new();
        let mut proc_decls_slice = header_and_decls;
        if let Some(after_p) = strip_kw_prefix_ci(header_and_decls.trim_start(), "process") {
            let trimmed = after_p.trim_start();
            if trimmed.starts_with('(')
                && let Some(close) = find_matching_paren(trimmed, 0)
            {
                proc_decls_slice = &trimmed[close + 1..];
            } else {
                proc_decls_slice = trimmed;
            }
            if let Some(after_is) = strip_kw_prefix_ci(proc_decls_slice.trim_start(), "is") {
                proc_decls_slice = after_is;
            }
        }
        let decls_rel = header_and_decls.len() - proc_decls_slice.len();
        let mut var_deps: HashMap<String, BTreeSet<VarBitDep>> = HashMap::new();
        for (raw_d, d_rel) in split_top_level_with_offsets(proc_decls_slice, b';') {
            let t = raw_d.trim();
            if t.is_empty() {
                continue;
            }
            let lead = raw_d.len() - raw_d.trim_start().len();
            let d_abs = abs_start + decls_rel + d_rel + lead;
            if let Some(after_v) = strip_kw_prefix_ci(t, "variable")
                && let Some((lhs, rhs)) = split_top_level_colon(after_v.trim())
            {
                let (type_part, init_opt) = match rhs.split_once(":=") {
                    Some((tp, init)) => (tp.trim(), Some(init.trim())),
                    None => (rhs.trim(), None),
                };
                let ty = parse_vhdl_type_info(type_part, &self.env.constants, &self.env);
                for raw_v in lhs.split(',') {
                    let vn = raw_v.trim();
                    if is_valid_vhdl_ident(vn) {
                        let vl = vn.to_ascii_lowercase();
                        let vspan = self.span_at(arch, d_abs, vn.len());
                        if self.outer_names.contains(&vl) {
                            self.emit_diag(
                                "ShadowValue",
                                DiagSeverity::Warning,
                                format!(
                                    "process variable '{vn}' shadows outer entity/architecture declaration"
                                ),
                                vspan.clone(),
                            );
                        }
                        let sid = self.alloc_sym_id(vn);
                        self.symbols.push(SymbolDef {
                            id: sid,
                            name: vn.to_string(),
                            kind: SymbolKind::Variable,
                            type_text: ty.type_text.clone(),
                            resolved_width: ty.width.max(1),
                            span: vspan.clone(),
                        });
                        if let Some(init_expr) = init_opt {
                            let init_deps = self.collect_expr_signal_deps(
                                init_expr,
                                &vspan,
                                loop_vars,
                                &local_vars,
                                &var_deps,
                                false,
                            );
                            if !init_deps.is_empty() {
                                let w = ty.width.max(1);
                                let direct_copy = is_direct_copy_expr(init_expr);
                                let entry = var_deps.entry(vl.clone()).or_default();
                                for dep in init_deps {
                                    entry.insert(VarBitDep {
                                        dst_lo: 0,
                                        dst_hi: w - 1,
                                        direct_copy,
                                        dep,
                                    });
                                }
                            }
                        }
                        local_vars.insert(vl, ty.clone());
                    }
                }
            } else if let Some(after_c) = strip_kw_prefix_ci(t, "constant") {
                parse_constant_decl(after_c.trim(), &mut self.env);
                if let Some((lhs, _)) = split_top_level_colon(after_c.trim()) {
                    for raw_c in lhs.split(',') {
                        let cn = raw_c.trim();
                        if is_valid_vhdl_ident(cn) {
                            let cl = cn.to_ascii_lowercase();
                            let cspan = self.span_at(arch, d_abs, cn.len());
                            if self.outer_names.contains(&cl) {
                                self.emit_diag(
                                    "ShadowValue",
                                    DiagSeverity::Warning,
                                    format!("process constant '{cn}' shadows outer declaration"),
                                    cspan,
                                );
                            }
                            self.known_consts.insert(cl);
                        }
                    }
                }
            }
        }

        // Classify sequential vs combinational process.
        let body_lower = proc_body.to_ascii_lowercase();
        let is_seq = find_kw(&body_lower, "rising_edge").is_some()
            || find_kw(&body_lower, "falling_edge").is_some()
            || body_lower.contains("'event");

        // Infer clock & reset roles on entity ports from sequential process conditions.
        if is_seq {
            self.extract_proc_clk_rst_roles(&body_lower);
        }

        let stmts = parse_proc_stmts(proc_body, proc_body_abs, arch);
        let proc_group = format!("proc#{proc_idx}");
        let proc_base_hier = format!("{}.p_{proc_idx}", self.ent.name);

        // Emit drivers, loads, references, and semantic checks via structured AST walk!
        let empty_ctrl = BTreeSet::new();
        self.walk_proc_stmts(
            &stmts,
            is_seq,
            &proc_group,
            &proc_base_hier,
            0,
            0,
            loop_vars,
            &local_vars,
            &empty_ctrl,
            &mut var_deps,
        );

        // Combinational process DFA: `InferredLatch` & `InferredComb`!
        if !is_seq {
            let any_assigned = collect_assigned_signals_any(&stmts, &self.signals, &local_vars);
            let all_assigned =
                collect_assigned_signals_all(&stmts, &self.signals, &local_vars, &self.env);
            let is_explicit_latch =
                label_opt.is_some_and(|l| l.to_ascii_lowercase().contains("latch"));

            let mut latched: Vec<String> = any_assigned
                .keys()
                .filter(|k| !all_assigned.contains(*k))
                .cloned()
                .collect();
            latched.sort();
            if !is_explicit_latch {
                for sig_l in latched {
                    if let Some((canon, sp)) = any_assigned.get(&sig_l) {
                        self.emit_diag(
                            "InferredLatch",
                            DiagSeverity::Warning,
                            format!(
                                "combinational process leaves '{canon}' unassigned on at least one control path (inferred latch)"
                            ),
                            sp.clone(),
                        );
                    }
                }
            } else if !any_assigned.is_empty() && latched.is_empty() {
                let first = any_assigned.values().next().cloned();
                if let Some((canon, sp)) = first {
                    self.emit_diag(
                        "InferredComb",
                        DiagSeverity::Warning,
                        format!(
                            "latch-labeled process assigns '{canon}' on all control paths (inferred combinational logic)"
                        ),
                        sp,
                    );
                }
            }
        }
    }

    fn extract_proc_clk_rst_roles(&mut self, body_lower: &str) {
        for fn_kw in ["rising_edge", "falling_edge"] {
            let mut pos = 0usize;
            while let Some(rel) = find_kw(&body_lower[pos..], fn_kw) {
                let p = pos + rel + fn_kw.len();
                let rest = body_lower[p..].trim_start();
                if rest.starts_with('(')
                    && let Some(close) = find_matching_paren(rest, 0)
                {
                    let sig_l = rest[1..close].trim();
                    if let Some(entry) = self.signals.get(sig_l) {
                        self.read_signals.insert(sig_l.to_string());
                        if entry.port_dir == Some(PortDirection::Input) {
                            self.clk_rst_roles
                                .insert(entry.canonical_name.clone(), ClkRstRole::Clock);
                        }
                    }
                }
                pos = p;
            }
        }
        let mut ev_pos = 0usize;
        while let Some(rel) = body_lower[ev_pos..].find("'event") {
            let tick = ev_pos + rel;
            let prefix = body_lower[..tick].trim_end();
            let sig_l: String = prefix
                .chars()
                .rev()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            if let Some(entry) = self.signals.get(&sig_l) {
                self.read_signals.insert(sig_l.clone());
                if entry.port_dir == Some(PortDirection::Input) {
                    self.clk_rst_roles
                        .insert(entry.canonical_name.clone(), ClkRstRole::Clock);
                }
            }
            ev_pos = tick + "'event".len();
        }
        // Async reset: `if <rst> = '0' then ... elsif rising_edge(...)`
        if let Some(if_rel) = find_kw(body_lower, "if")
            && let Some(then_rel) = find_kw(&body_lower[if_rel..], "then")
        {
            let cond = body_lower[if_rel + 2..if_rel + then_rel].trim();
            if let Some((lhs, rhs)) = cond.split_once('=') {
                let sig_l = lhs.trim().trim_matches(['(', ')']).trim();
                let val = rhs.trim().trim_matches(['(', ')']).trim();
                if let Some(entry) = self.signals.get(sig_l)
                    && entry.port_dir == Some(PortDirection::Input)
                    && !self.clk_rst_roles.contains_key(&entry.canonical_name)
                {
                    if val == "'0'" {
                        self.clk_rst_roles.insert(
                            entry.canonical_name.clone(),
                            ClkRstRole::AsyncResetActiveLow,
                        );
                    } else if val == "'1'" {
                        self.clk_rst_roles.insert(
                            entry.canonical_name.clone(),
                            ClkRstRole::AsyncResetActiveHigh,
                        );
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_proc_stmts(
        &mut self,
        stmts: &[ProcStmt],
        is_seq: bool,
        proc_group: &str,
        proc_base_hier: &str,
        cond_depth: usize,
        loop_depth: usize,
        loop_vars: &HashSet<String>,
        local_vars: &HashMap<String, VhdlTypeInfo>,
        ctrl_deps: &BTreeSet<SigBitDep>,
        var_deps: &mut HashMap<String, BTreeSet<VarBitDep>>,
    ) {
        let mut uncond_written_in_block: HashMap<String, (u32, u32, SourceSpan)> = HashMap::new();

        for stmt in stmts {
            match stmt {
                ProcStmt::Assign {
                    lhs,
                    rhs,
                    is_var,
                    span,
                } => {
                    let clean_rhs = strip_after_delay(rhs);
                    let (lhs_base, lhs_slice) = extract_base_and_slice(lhs, &self.env.constants);
                    let lhs_lower = lhs_base.to_ascii_lowercase();

                    let rhs_info = self.analyze_expr(clean_rhs, span, loop_vars, local_vars);

                    if *is_var && local_vars.contains_key(&lhs_lower) {
                        // Local process variable assignment: record reads, propagate bit/field
                        // signal dependencies (including combinational control dependencies),
                        // and run width checks!
                        self.record_expr_reads(clean_rhs, span, loop_vars);
                        let rhs_sig_deps = self.collect_expr_signal_deps(
                            clean_rhs, span, loop_vars, local_vars, var_deps, false,
                        );
                        if let Some(vty) = local_vars.get(&lhs_lower) {
                            let (vmsb, vlsb, lw) = resolve_vhdl_type_slice(lhs, vty, &self.env);
                            let (vlo, vhi) = (vlsb.min(vmsb), vlsb.max(vmsb));
                            let direct_copy = is_direct_copy_expr(clean_rhs);
                            let entry = var_deps.entry(lhs_lower.clone()).or_default();
                            if cond_depth == 0 && loop_depth == 0 {
                                entry.retain(|vd| !(vd.dst_lo >= vlo && vd.dst_hi <= vhi));
                            }
                            for dep in rhs_sig_deps {
                                entry.insert(VarBitDep {
                                    dst_lo: vlo,
                                    dst_hi: vhi,
                                    direct_copy,
                                    dep,
                                });
                            }
                            if !is_seq {
                                for cdep in ctrl_deps {
                                    entry.insert(VarBitDep {
                                        dst_lo: vlo,
                                        dst_hi: vhi,
                                        direct_copy: false,
                                        dep: cdep.clone(),
                                    });
                                }
                            }
                            if let Some(lw) = lw
                                && !rhs_info.is_polymorphic_agg
                                && !rhs_info.is_tristate_lit
                                && let Some(rw) = rhs_info.width
                                && rw != lw
                            {
                                let code = if rw > lw {
                                    "WidthTruncate"
                                } else {
                                    "WidthExpand"
                                };
                                self.emit_diag(
                                    code,
                                    DiagSeverity::Warning,
                                    format!(
                                        "assignment to variable '{lhs_base}' ({lw}-bit) from {rw}-bit expression"
                                    ),
                                    span.clone(),
                                );
                            }
                        }
                        continue;
                    }

                    let target_entry = self.signals.get(&lhs_lower).cloned();
                    if let Some(ref entry) = target_entry {
                        self.check_static_index_oob(lhs, entry, span);
                    } else if !local_vars.contains_key(&lhs_lower)
                        && !loop_vars.contains(&lhs_lower)
                        && !is_vhdl_keyword(&lhs_lower)
                        && is_valid_vhdl_ident(lhs_base)
                    {
                        self.emit_diag(
                            "ImplicitNet",
                            DiagSeverity::Warning,
                            format!(
                                "signal '{lhs_base}' is assigned without an explicit declaration"
                            ),
                            span.clone(),
                        );
                    }

                    self.stmt_seq += 1;
                    let base_consumer = format!("{proc_base_hier}@{}", self.stmt_seq);

                    // Emit loads for all signals read in RHS (expanding process-local variables)
                    // AND enclosing combinational control dependencies (`if`/`elsif`/`else`/`case`).
                    let rhs_deps = self.collect_expr_signal_deps(
                        clean_rhs, span, loop_vars, local_vars, var_deps, true,
                    );
                    let mut seen_load_keys = HashSet::new();
                    let rhs_read_sigs = self.emit_dep_loads(
                        &rhs_deps,
                        &base_consumer,
                        span,
                        false,
                        &mut seen_load_keys,
                    );
                    if !is_seq && !ctrl_deps.is_empty() {
                        self.emit_dep_loads(
                            ctrl_deps,
                            &base_consumer,
                            span,
                            true,
                            &mut seen_load_keys,
                        );
                    }

                    if let Some(entry) = target_entry {
                        let (drv_msb, drv_lsb, lhs_w) =
                            resolve_target_slice(lhs, &entry, &self.env);
                        let reads_self = rhs_read_sigs.contains(&lhs_lower);
                        let is_uncond_init =
                            !is_seq && cond_depth == 0 && loop_depth == 0 && !reads_self;
                        let driver_hier = if is_uncond_init {
                            format!("{base_consumer}!init")
                        } else {
                            base_consumer
                        };

                        // Check width/sign mismatch.
                        if let Some(lw) = lhs_w
                            && !rhs_info.is_polymorphic_agg
                            && !rhs_info.is_tristate_lit
                            && let Some(rw) = rhs_info.width
                            && rw != lw
                        {
                            let code = if rw > lw {
                                "WidthTruncate"
                            } else {
                                "WidthExpand"
                            };
                            self.emit_diag(
                                code,
                                DiagSeverity::Warning,
                                format!(
                                    "assignment to '{}' ({lw}-bit) from {rw}-bit expression",
                                    entry.canonical_name
                                ),
                                span.clone(),
                            );
                        }
                        if let Some(rs) = rhs_info.is_signed
                            && {
                                let tl = entry.ty.type_text.to_ascii_lowercase();
                                tl.starts_with("signed") || tl.starts_with("unsigned")
                            }
                            && rs != entry.ty.is_signed
                            && !rhs_info.is_polymorphic_agg
                        {
                            self.emit_diag(
                                "SignCompare",
                                DiagSeverity::Warning,
                                format!(
                                    "implicit signedness mismatch assigning to '{}'",
                                    entry.canonical_name
                                ),
                                span.clone(),
                            );
                        }

                        // Check duplicate unconditional write in the same block (ignoring distinct
                        // bit/field/element slices and default-before-conditional overrides).
                        let (lo, hi) = (drv_lsb.min(drv_msb), drv_lsb.max(drv_msb));
                        let has_sub_target =
                            lhs_slice.is_some() || lhs.contains('.') || lhs.contains('(');
                        if let Some(&(prev_lo, prev_hi, _)) =
                            uncond_written_in_block.get(&lhs_lower)
                            && lo <= prev_hi
                            && prev_lo <= hi
                            && !has_sub_target
                            && !reads_self
                        {
                            self.emit_diag(
                                "MultiWriteExpr",
                                DiagSeverity::Warning,
                                format!(
                                    "signal '{}' is unconditionally overwritten multiple times in the same block",
                                    entry.canonical_name
                                ),
                                span.clone(),
                            );
                        }
                        if !has_sub_target {
                            uncond_written_in_block
                                .insert(lhs_lower.clone(), (lo, hi, span.clone()));
                        }

                        self.driven_signals.insert(lhs_lower.clone());
                        if is_seq {
                            self.non_const_targets.insert(lhs_lower.clone());
                        } else if cond_depth == 0
                            && loop_depth == 0
                            && lhs_slice.is_none()
                            && let Some(cv) = parse_vhdl_const_rhs(clean_rhs)
                        {
                            self.const_out_candidates
                                .entry(lhs_lower.clone())
                                .or_insert(cv);
                        } else {
                            self.non_const_targets.insert(lhs_lower.clone());
                        }

                        self.drivers.push(BitDriverEdge {
                            driver_hier,
                            target_net: entry.canonical_name.clone(),
                            msb: drv_msb,
                            lsb: drv_lsb,
                            is_sequential: is_seq,
                            span: span.clone(),
                        });
                        self.driver_records
                            .entry(lhs_lower)
                            .or_default()
                            .push(DriverRecord {
                                group_id: proc_group.to_string(),
                                lo,
                                hi,
                                is_tristate: rhs_info.is_tristate_lit,
                                is_rtl: true,
                                symbolic_slice: extract_unresolved_symbolic_slice(
                                    lhs,
                                    &self.env.constants,
                                ),
                                span: span.clone(),
                            });
                        self.references.push(SymbolRef {
                            target_name: entry.canonical_name,
                            target_symbol_id: Some(entry.symbol_id),
                            context: RefContext::Write,
                            span: span.clone(),
                        });
                    }
                }
                ProcStmt::If {
                    branches,
                    else_stmts,
                    ..
                } => {
                    let base_vars = var_deps.clone();
                    let mut merged_vars = base_vars.clone();
                    let mut accum_ctrl = ctrl_deps.clone();
                    for (cond, body, bspan) in branches {
                        let _ = self.analyze_expr(cond, bspan, loop_vars, local_vars);
                        self.record_expr_reads(cond, bspan, loop_vars);
                        if !is_seq {
                            let cond_deps = self.collect_expr_signal_deps(
                                cond, bspan, loop_vars, local_vars, &base_vars, false,
                            );
                            accum_ctrl.extend(cond_deps);
                        }
                        let mut branch_vars = base_vars.clone();
                        self.walk_proc_stmts(
                            body,
                            is_seq,
                            proc_group,
                            proc_base_hier,
                            cond_depth + 1,
                            loop_depth,
                            loop_vars,
                            local_vars,
                            &accum_ctrl,
                            &mut branch_vars,
                        );
                        merge_var_deps(&mut merged_vars, branch_vars);
                    }
                    if let Some(ebody) = else_stmts {
                        let mut else_vars = base_vars;
                        self.walk_proc_stmts(
                            ebody,
                            is_seq,
                            proc_group,
                            proc_base_hier,
                            cond_depth + 1,
                            loop_depth,
                            loop_vars,
                            local_vars,
                            &accum_ctrl,
                            &mut else_vars,
                        );
                        merge_var_deps(&mut merged_vars, else_vars);
                    }
                    *var_deps = merged_vars;
                }
                ProcStmt::Case {
                    expr,
                    is_matching,
                    arms,
                    has_others,
                    span,
                } => {
                    let expr_info = self.analyze_expr(expr, span, loop_vars, local_vars);
                    self.record_expr_reads(expr, span, loop_vars);

                    // Case overlap & completeness checks!
                    self.check_case_hygiene(
                        expr,
                        &expr_info,
                        *is_matching,
                        arms,
                        *has_others,
                        span,
                    );

                    let base_vars = var_deps.clone();
                    let mut merged_vars = base_vars.clone();
                    let mut case_ctrl = ctrl_deps.clone();
                    if !is_seq {
                        let sel_deps = self.collect_expr_signal_deps(
                            expr, span, loop_vars, local_vars, &base_vars, false,
                        );
                        case_ctrl.extend(sel_deps);
                    }

                    for (_, body, _) in arms {
                        let mut arm_vars = base_vars.clone();
                        self.walk_proc_stmts(
                            body,
                            is_seq,
                            proc_group,
                            proc_base_hier,
                            cond_depth + 1,
                            loop_depth,
                            loop_vars,
                            local_vars,
                            &case_ctrl,
                            &mut arm_vars,
                        );
                        merge_var_deps(&mut merged_vars, arm_vars);
                    }
                    *var_deps = merged_vars;
                }
                ProcStmt::Loop { loop_var, body, .. } => {
                    let mut inner_loops = loop_vars.clone();
                    if let Some(lv) = loop_var {
                        inner_loops.insert(lv.to_ascii_lowercase());
                    }
                    self.walk_proc_stmts(
                        body,
                        is_seq,
                        proc_group,
                        proc_base_hier,
                        cond_depth,
                        loop_depth + 1,
                        &inner_loops,
                        local_vars,
                        ctrl_deps,
                        var_deps,
                    );
                }
                ProcStmt::Return { expr, span } => {
                    if let Some(e) = expr {
                        let _ = self.analyze_expr(e, span, loop_vars, local_vars);
                        self.record_expr_reads(e, span, loop_vars);
                    }
                }
                ProcStmt::Null => {}
            }
        }
    }

    fn check_case_hygiene(
        &mut self,
        case_expr: &str,
        expr_info: &ExprInfo,
        is_matching: bool,
        arms: &[(Vec<String>, Vec<ProcStmt>, SourceSpan)],
        has_others: bool,
        case_span: &SourceSpan,
    ) {
        let mut seen_choices: HashSet<String> = HashSet::new();
        let mut bit_patterns: Vec<(String, SourceSpan)> = Vec::new();
        let mut has_range_choice = false;

        for (choices, _, arm_span) in arms {
            for raw_choice in choices {
                let c = raw_choice.trim();
                let cl = c.to_ascii_lowercase();
                if cl == "others" || c.is_empty() {
                    continue;
                }
                if find_kw(&cl, "to").is_some() || find_kw(&cl, "downto").is_some() {
                    has_range_choice = true;
                }
                let norm = normalize_case_choice(c);
                if !seen_choices.insert(norm.clone()) {
                    self.emit_diag(
                        "CaseOverlap",
                        DiagSeverity::Warning,
                        format!("duplicate case choice '{c}' in case ({case_expr})"),
                        arm_span.clone(),
                    );
                }
                if is_matching && let Some(bits) = extract_bit_pattern(c) {
                    for (prev_pat, _) in &bit_patterns {
                        if bit_patterns_overlap(prev_pat, &bits) {
                            self.emit_diag(
                                "CaseOverlap",
                                DiagSeverity::Warning,
                                format!("overlapping case? pattern '{c}' in case ({case_expr})"),
                                arm_span.clone(),
                            );
                            break;
                        }
                    }
                    bit_patterns.push((bits, arm_span.clone()));
                }
            }
        }

        if !has_others && !has_range_choice {
            if let Some(enum_name) = &expr_info.enum_name
                && let Some(enum_vals) = self.env.enums.get(enum_name)
            {
                let covered = enum_vals
                    .iter()
                    .filter(|ev| seen_choices.contains(&ev.to_ascii_lowercase()))
                    .count();
                if covered < enum_vals.len() {
                    self.emit_diag(
                        "CaseIncomplete",
                        DiagSeverity::Warning,
                        format!(
                            "case ({case_expr}) covers {covered} of {} enum states without 'when others'",
                            enum_vals.len()
                        ),
                        case_span.clone(),
                    );
                }
            } else if let Some(w) = expr_info.width
                && (1..=8).contains(&w)
            {
                let total = 1usize << w;
                if seen_choices.len() < total {
                    self.emit_diag(
                        "CaseIncomplete",
                        DiagSeverity::Warning,
                        format!(
                            "case ({case_expr}) covers {} of {total} possible {w}-bit values without 'when others'",
                            seen_choices.len()
                        ),
                        case_span.clone(),
                    );
                }
            }
        }
    }

    fn check_static_index_oob(&mut self, expr: &str, entry: &SignalEntry, span: &SourceSpan) {
        let Some(open) = expr.find('(') else {
            return;
        };
        let Some(close) = find_matching_paren(expr, open) else {
            return;
        };
        // Skip record member indexing (`rec.field(0)`) handled separately.
        if expr[..open].contains('.') {
            return;
        }
        let inside = expr[open + 1..close].trim();

        let (lo_bound, hi_bound) = if let Some((alo, ahi, _)) = entry.ty.array_bounds {
            (alo.min(ahi), alo.max(ahi))
        } else if entry.ty.width_known && entry.ty.width > 1 {
            (
                entry.ty.msb.min(entry.ty.lsb),
                entry.ty.msb.max(entry.ty.lsb),
            )
        } else {
            return;
        };

        if let Some((a, b)) = parse_vhdl_range(inside, &self.env.constants) {
            if a < lo_bound || a > hi_bound || b < lo_bound || b > hi_bound {
                self.emit_diag(
                    "IndexOOB",
                    DiagSeverity::Error,
                    format!(
                        "slice ({a}..{b}) on '{}' is out of declared bounds [{lo_bound}..{hi_bound}]",
                        entry.canonical_name
                    ),
                    span.clone(),
                );
            }
        } else if let Some(idx) = eval_vhdl_int_expr(inside, &self.env.constants)
            && (idx < lo_bound || idx > hi_bound)
        {
            self.emit_diag(
                "IndexOOB",
                DiagSeverity::Error,
                format!(
                    "index ({idx}) on '{}' is out of declared bounds [{lo_bound}..{hi_bound}]",
                    entry.canonical_name
                ),
                span.clone(),
            );
        }
    }

    fn record_expr_reads(&mut self, expr: &str, span: &SourceSpan, loop_vars: &HashSet<String>) {
        for id in extract_vhdl_identifiers(expr) {
            let il = id.to_ascii_lowercase();
            if let Some(entry) = self.signals.get(&il).cloned() {
                self.read_signals.insert(il);
                self.references.push(SymbolRef {
                    target_name: entry.canonical_name,
                    target_symbol_id: Some(entry.symbol_id),
                    context: RefContext::Read,
                    span: span.clone(),
                });
            } else {
                let _ = loop_vars;
            }
        }
    }

    fn collect_expr_signal_deps(
        &mut self,
        expr: &str,
        span: &SourceSpan,
        loop_vars: &HashSet<String>,
        local_vars: &HashMap<String, VhdlTypeInfo>,
        var_deps: &HashMap<String, BTreeSet<VarBitDep>>,
        record_refs: bool,
    ) -> BTreeSet<SigBitDep> {
        let mut deps = BTreeSet::new();
        let mut seen_refs = HashSet::new();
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
                let is_member = i > 0 && bytes[i - 1] == b'.';
                let start = i;
                while i < bytes.len() && is_ident_byte(bytes[i]) {
                    i += 1;
                }
                if is_member || bytes.get(i) == Some(&b'"') {
                    continue;
                }
                let ident = &expr[start..i];
                let il = ident.to_ascii_lowercase();
                if is_vhdl_keyword(&il) || loop_vars.contains(&il) {
                    continue;
                }
                if let Some(vty) = local_vars.get(&il) {
                    if let Some(vdeps) = var_deps.get(&il) {
                        let acc_end = extract_ident_access_end(expr, i);
                        let (rmsb, rlsb, _) =
                            resolve_vhdl_type_slice(&expr[start..acc_end], vty, &self.env);
                        let (rlo, rhi) = (rlsb.min(rmsb), rlsb.max(rmsb));
                        for vd in vdeps {
                            if vd.dst_lo <= rhi && rlo <= vd.dst_hi {
                                if vd.direct_copy
                                    && vd.dep.msb >= vd.dep.lsb
                                    && (vd.dep.msb - vd.dep.lsb) == (vd.dst_hi - vd.dst_lo)
                                    && rlo >= vd.dst_lo
                                    && rhi <= vd.dst_hi
                                {
                                    deps.insert(SigBitDep {
                                        sig_lower: vd.dep.sig_lower.clone(),
                                        msb: vd.dep.lsb + (rhi - vd.dst_lo),
                                        lsb: vd.dep.lsb + (rlo - vd.dst_lo),
                                    });
                                } else {
                                    deps.insert(vd.dep.clone());
                                }
                            }
                        }
                    }
                    continue;
                }
                if let Some(entry) = self.signals.get(&il).cloned() {
                    let acc_end = extract_ident_access_end(expr, i);
                    let (msb, lsb, _) =
                        resolve_vhdl_type_slice(&expr[start..acc_end], &entry.ty, &self.env);
                    self.read_signals.insert(il.clone());
                    if record_refs && seen_refs.insert(format!("{il}:{msb}:{lsb}")) {
                        self.references.push(SymbolRef {
                            target_name: entry.canonical_name,
                            target_symbol_id: Some(entry.symbol_id),
                            context: RefContext::Read,
                            span: span.clone(),
                        });
                    }
                    deps.insert(SigBitDep {
                        sig_lower: il,
                        msb,
                        lsb,
                    });
                }
            } else {
                i += 1;
            }
        }
        deps
    }

    fn emit_dep_loads(
        &mut self,
        deps: &BTreeSet<SigBitDep>,
        consumer: &str,
        span: &SourceSpan,
        is_control: bool,
        seen_load_keys: &mut HashSet<String>,
    ) -> HashSet<String> {
        const MAX_CTRL_BIT_EXPAND: u32 = 8;
        let mut sigs = HashSet::new();
        for dep in deps {
            let Some(entry) = self.signals.get(&dep.sig_lower).cloned() else {
                continue;
            };
            self.read_signals.insert(dep.sig_lower.clone());
            sigs.insert(dep.sig_lower.clone());
            let (lo, hi) = (dep.lsb.min(dep.msb), dep.lsb.max(dep.msb));
            let w = hi - lo + 1;
            if is_control && w > 1 && w <= MAX_CTRL_BIT_EXPAND {
                // Expand small multi-bit control selectors (`if sel = "01"`, `case state`) into
                // 1-bit loads so every selector bit connects to every driven target bit (never
                // collapsing into lane-wise vector pairing when selector width == target width).
                for b in lo..=hi {
                    let key = format!("{}:{b}:{b}", dep.sig_lower);
                    if seen_load_keys.insert(key) {
                        self.loads.push(BitLoadEdge {
                            source_net: entry.canonical_name.clone(),
                            msb: b,
                            lsb: b,
                            consumer: consumer.to_string(),
                            span: span.clone(),
                        });
                    }
                }
            } else {
                let key = format!("{}:{}:{}", dep.sig_lower, dep.msb, dep.lsb);
                if seen_load_keys.insert(key) {
                    self.loads.push(BitLoadEdge {
                        source_net: entry.canonical_name,
                        msb: dep.msb,
                        lsb: dep.lsb,
                        consumer: consumer.to_string(),
                        span: span.clone(),
                    });
                }
            }
        }
        sigs
    }

    fn emit_loads_for_expr(
        &mut self,
        expr: &str,
        consumer: &str,
        span: &SourceSpan,
        loop_vars: &HashSet<String>,
        local_vars: &HashMap<String, VhdlTypeInfo>,
    ) -> HashSet<String> {
        let empty_var_deps = HashMap::new();
        let deps =
            self.collect_expr_signal_deps(expr, span, loop_vars, local_vars, &empty_var_deps, true);
        let mut seen_load_keys = HashSet::new();
        self.emit_dep_loads(&deps, consumer, span, false, &mut seen_load_keys)
    }

    /// Recursively evaluates VHDL expression width, signedness, and Group-A semantic diagnostics
    /// (`DivisionByZero`, `ShiftCountOverflow`/`SignedLogicalShift`/`UnsignedArithShift`,
    /// `UnsizedInConcat`, `SignCompare`, `ArithOpMismatch`, `IndexOOB`).
    fn analyze_expr(
        &mut self,
        raw_expr: &str,
        span: &SourceSpan,
        loop_vars: &HashSet<String>,
        local_vars: &HashMap<String, VhdlTypeInfo>,
    ) -> ExprInfo {
        let expr = strip_outer_parens(raw_expr.trim());
        if expr.is_empty() {
            return ExprInfo::default();
        }
        let lower = expr.to_ascii_lowercase();

        // Aggregate `(others => '0')` / `(others => 'Z')`
        let compact = lower.replace(' ', "");
        if compact.contains("others=>") {
            return ExprInfo {
                is_polymorphic_agg: true,
                is_tristate_lit: compact.contains("'z'"),
                ..ExprInfo::default()
            };
        }

        // Character literal: `'0'`, `'1'`, `'Z'`, `'X'`, `'U'`, `'-'`
        if expr.len() == 3 && expr.starts_with('\'') && expr.ends_with('\'') {
            let ch = expr.as_bytes()[1].to_ascii_lowercase();
            return ExprInfo {
                width: Some(1),
                is_tristate_lit: ch == b'z',
                const_int: match ch {
                    b'0' => Some(0),
                    b'1' => Some(1),
                    _ => None,
                },
                ..ExprInfo::default()
            };
        }

        // Bit-string literal `"1010"`, `x"FF"`, `o"77"`, `b"0101"`, `8x"F"`
        if let Some((w, is_z)) = parse_bit_string_width(expr) {
            return ExprInfo {
                width: Some(w),
                is_tristate_lit: is_z,
                ..ExprInfo::default()
            };
        }

        // Pure integer literal (e.g., `0`, `42`)
        let clean_num: String = expr.chars().filter(|&c| c != '_').collect();
        if let Ok(iv) = clean_num.parse::<i64>() {
            return ExprInfo {
                is_unsized_int: true,
                const_int: Some(iv),
                ..ExprInfo::default()
            };
        }

        // Unary `not <expr>`
        if let Some(after_not) = strip_kw_prefix_ci(expr, "not") {
            return self.analyze_expr(after_not.trim(), span, loop_vars, local_vars);
        }

        // 1. Relational / logical operators (`and`, `or`, `xor`, `nand`, `nor`, `xnor`)
        for op in ["or", "nor", "xor", "xnor", "and", "nand"] {
            if let Some(pos) = find_top_level_kw(&lower, op) {
                let l = self.analyze_expr(&expr[..pos], span, loop_vars, local_vars);
                let r = self.analyze_expr(&expr[pos + op.len()..], span, loop_vars, local_vars);
                self.check_binary_compat(op, &l, &r, span, false);
                return ExprInfo {
                    width: l.width.or(r.width),
                    is_signed: l.is_signed.or(r.is_signed),
                    ..ExprInfo::default()
                };
            }
        }

        // 2. Relational comparisons (`=`, `/=`, `<`, `<=`, `>`, `>=`)
        for op in ["/=", ">=", "<=", "=", ">", "<"] {
            if let Some(pos) = find_top_level_op(expr, op) {
                let l = self.analyze_expr(&expr[..pos], span, loop_vars, local_vars);
                let r = self.analyze_expr(&expr[pos + op.len()..], span, loop_vars, local_vars);
                self.check_binary_compat(op, &l, &r, span, true);
                return ExprInfo {
                    width: Some(1),
                    is_signed: Some(false),
                    ..ExprInfo::default()
                };
            }
        }

        // 3. Shift operators (`sll`, `srl`, `sla`, `sra`, `rol`, `ror`)
        for op in ["sll", "srl", "sla", "sra", "rol", "ror"] {
            if let Some(pos) = find_top_level_kw(&lower, op) {
                let l = self.analyze_expr(&expr[..pos], span, loop_vars, local_vars);
                let r = self.analyze_expr(&expr[pos + op.len()..], span, loop_vars, local_vars);
                self.check_shift_hazard(op, &l, &r, &expr[pos + op.len()..], span);
                return ExprInfo {
                    width: l.width,
                    is_signed: l.is_signed,
                    ..ExprInfo::default()
                };
            }
        }

        // 4. Concatenation (`&`)
        if find_top_level_op(expr, "&").is_some() {
            let parts = split_top_level(expr, b'&');
            let mut sum_w = 0u32;
            let mut all_known = true;
            for part in parts {
                let pinfo = self.analyze_expr(part, span, loop_vars, local_vars);
                if pinfo.is_unsized_int {
                    self.emit_diag(
                        "UnsizedInConcat",
                        DiagSeverity::Warning,
                        format!(
                            "unsized integer operand '{}' used inside '&' concatenation",
                            part.trim()
                        ),
                        span.clone(),
                    );
                    all_known = false;
                } else if let Some(w) = pinfo.width {
                    sum_w = sum_w.saturating_add(w);
                } else {
                    all_known = false;
                }
            }
            return ExprInfo {
                width: all_known.then_some(sum_w),
                ..ExprInfo::default()
            };
        }

        // 5. Additive (`+`, `-`)
        for op in ["+", "-"] {
            if let Some(pos) = find_top_level_arith_op(expr, op.as_bytes()[0]) {
                let l = self.analyze_expr(&expr[..pos], span, loop_vars, local_vars);
                let r = self.analyze_expr(&expr[pos + 1..], span, loop_vars, local_vars);
                self.check_binary_compat(op, &l, &r, span, false);
                let w = match (l.width, r.width) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    (Some(a), None) => Some(a),
                    (None, Some(b)) => Some(b),
                    (None, None) => None,
                };
                return ExprInfo {
                    width: w,
                    is_signed: l.is_signed.or(r.is_signed),
                    const_int: eval_vhdl_int_expr(expr, &self.env.constants),
                    ..ExprInfo::default()
                };
            }
        }

        // 6. Multiplicative (`*`, `/`, `mod`, `rem`)
        for op in ["/", "mod", "rem"] {
            let found = if op == "/" {
                find_top_level_op(expr, "/")
            } else {
                find_top_level_kw(&lower, op)
            };
            if let Some(pos) = found {
                let l = self.analyze_expr(&expr[..pos], span, loop_vars, local_vars);
                let rhs_str = expr[pos + op.len()..].trim();
                let r = self.analyze_expr(rhs_str, span, loop_vars, local_vars);
                let div_zero = r.const_int == Some(0)
                    || eval_vhdl_int_expr(rhs_str, &self.env.constants) == Some(0);
                if div_zero {
                    self.emit_diag(
                        "DivisionByZero",
                        DiagSeverity::Error,
                        format!("constant {op} by zero in expression '{expr}'"),
                        span.clone(),
                    );
                }
                return ExprInfo {
                    width: l.width,
                    is_signed: l.is_signed,
                    ..ExprInfo::default()
                };
            }
        }
        if let Some(pos) = find_top_level_mul(expr) {
            let l = self.analyze_expr(&expr[..pos], span, loop_vars, local_vars);
            let r = self.analyze_expr(&expr[pos + 1..], span, loop_vars, local_vars);
            let w = match (l.width, r.width) {
                (Some(a), Some(b)) => Some(a.saturating_add(b)),
                _ => None,
            };
            return ExprInfo {
                width: w,
                is_signed: l.is_signed.or(r.is_signed),
                const_int: eval_vhdl_int_expr(expr, &self.env.constants),
                ..ExprInfo::default()
            };
        }

        // 7. Function call / type conversion / indexed signal: `fn(args)` or `sig(idx)`
        if let Some(open) = expr.find('(')
            && find_matching_paren(expr, open) == Some(expr.len() - 1)
        {
            let head = expr[..open].trim();
            let head_l = head.to_ascii_lowercase();
            let args_str = &expr[open + 1..expr.len() - 1];

            // Standard numeric_std conversions & shifts!
            match head_l.as_str() {
                "to_unsigned" | "to_signed" | "resize" => {
                    let args = split_top_level(args_str, b',');
                    if let Some(a0) = args.first() {
                        let _ = self.analyze_expr(a0, span, loop_vars, local_vars);
                    }
                    let target_w = args
                        .get(1)
                        .and_then(|a| eval_vhdl_int_expr(a, &self.env.constants))
                        .and_then(|v| u32::try_from(v).ok());
                    return ExprInfo {
                        width: target_w,
                        is_signed: match head_l.as_str() {
                            "to_signed" => Some(true),
                            "to_unsigned" => Some(false),
                            _ => None,
                        },
                        ..ExprInfo::default()
                    };
                }
                "shift_left" | "shift_right" => {
                    let args = split_top_level(args_str, b',');
                    if args.len() == 2 {
                        let l = self.analyze_expr(args[0], span, loop_vars, local_vars);
                        let r = self.analyze_expr(args[1], span, loop_vars, local_vars);
                        self.check_shift_hazard(&head_l, &l, &r, args[1], span);
                        return ExprInfo {
                            width: l.width,
                            is_signed: l.is_signed,
                            ..ExprInfo::default()
                        };
                    }
                }
                "signed" | "u_signed" => {
                    let mut inner = self.analyze_expr(args_str, span, loop_vars, local_vars);
                    inner.is_signed = Some(true);
                    return inner;
                }
                "unsigned" | "u_unsigned" => {
                    let mut inner = self.analyze_expr(args_str, span, loop_vars, local_vars);
                    inner.is_signed = Some(false);
                    return inner;
                }
                "std_logic_vector" | "std_ulogic_vector" | "to_stdlogicvector"
                | "to_stdulogicvector" => {
                    let mut inner = self.analyze_expr(args_str, span, loop_vars, local_vars);
                    inner.is_signed = None;
                    return inner;
                }
                "to_integer" | "conv_integer" => {
                    let _ = self.analyze_expr(args_str, span, loop_vars, local_vars);
                    return ExprInfo {
                        is_unsized_int: true,
                        ..ExprInfo::default()
                    };
                }
                "rising_edge" | "falling_edge" => {
                    let _ = self.analyze_expr(args_str, span, loop_vars, local_vars);
                    return ExprInfo {
                        width: Some(1),
                        ..ExprInfo::default()
                    };
                }
                _ => {}
            }

            // Indexed signal or array: `sig(7 downto 0)` / `sig(3)` / `mem(idx)`
            if let Some(entry) = self.signals.get(&head_l).cloned() {
                let uses_loop_var = extract_vhdl_identifiers(args_str)
                    .iter()
                    .any(|id| loop_vars.contains(&id.to_ascii_lowercase()));
                if !uses_loop_var {
                    self.check_static_index_oob(expr, &entry, span);
                }
                let inside = args_str.trim();
                if let Some((_, _, elem_w)) = entry.ty.array_bounds {
                    return ExprInfo {
                        width: Some(elem_w),
                        is_signed: Some(entry.ty.is_signed),
                        ..ExprInfo::default()
                    };
                }
                if let Some((a, b)) = parse_vhdl_range(inside, &self.env.constants) {
                    let w = ((a - b).abs() + 1).clamp(1, 65_536) as u32;
                    return ExprInfo {
                        width: Some(w),
                        is_signed: explicit_sign_of_type(&entry.ty),
                        ..ExprInfo::default()
                    };
                }
                return ExprInfo {
                    width: Some(1),
                    ..ExprInfo::default()
                };
            }
            if let Some(vty) = local_vars.get(&head_l) {
                let inside = args_str.trim();
                if let Some((a, b)) = parse_vhdl_range(inside, &self.env.constants) {
                    let w = ((a - b).abs() + 1).clamp(1, 65_536) as u32;
                    return ExprInfo {
                        width: Some(w),
                        is_signed: explicit_sign_of_type(vty),
                        ..ExprInfo::default()
                    };
                }
                return ExprInfo {
                    width: Some(1),
                    ..ExprInfo::default()
                };
            }

            // Generic user function call: evaluate arguments cleanly.
            for arg in split_top_level(args_str, b',') {
                let _ = self.analyze_expr(arg, span, loop_vars, local_vars);
            }
            return ExprInfo::default();
        }

        // 8. Record member access `rec.field`
        if let Some((base, field)) = expr.split_once('.') {
            let bl = base.trim().to_ascii_lowercase();
            let fl = field.trim().to_ascii_lowercase();
            if let Some(entry) = self.signals.get(&bl)
                && let Some(rec_name) = &entry.ty.record_name
                && let Some(rec_info) = self.env.records.get(rec_name)
                && let Some(fty) = rec_info.fields.get(&fl)
            {
                return ExprInfo {
                    width: fty.width_known.then_some(fty.width),
                    is_signed: explicit_sign_of_type(fty),
                    is_unsized_int: fty.is_integer && !fty.width_known,
                    enum_name: fty.enum_name.clone(),
                    ..ExprInfo::default()
                };
            }
            return ExprInfo::default();
        }

        // 9. Plain identifier: signal, local variable, constant, or enum literal!
        if is_valid_vhdl_ident(expr) {
            if let Some(entry) = self.signals.get(&lower) {
                return ExprInfo {
                    width: entry.ty.width_known.then_some(entry.ty.width),
                    is_signed: explicit_sign_of_type(&entry.ty),
                    is_unsized_int: entry.ty.is_integer && !entry.ty.width_known,
                    enum_name: entry.ty.enum_name.clone(),
                    ..ExprInfo::default()
                };
            }
            if let Some(vty) = local_vars.get(&lower) {
                return ExprInfo {
                    width: vty.width_known.then_some(vty.width),
                    is_signed: explicit_sign_of_type(vty),
                    is_unsized_int: vty.is_integer && !vty.width_known,
                    enum_name: vty.enum_name.clone(),
                    ..ExprInfo::default()
                };
            }
            if let Some(&iv) = self.env.constants.get(&lower) {
                return ExprInfo {
                    const_int: Some(iv),
                    ..ExprInfo::default()
                };
            }
            if let Some(enum_name) = self.env.enum_literals.get(&lower) {
                return ExprInfo {
                    enum_name: Some(enum_name.clone()),
                    ..ExprInfo::default()
                };
            }
        }

        ExprInfo::default()
    }

    fn check_binary_compat(
        &mut self,
        op: &str,
        l: &ExprInfo,
        r: &ExprInfo,
        span: &SourceSpan,
        is_comparison: bool,
    ) {
        if l.is_polymorphic_agg || r.is_polymorphic_agg {
            return;
        }
        // Signed vs unsigned mismatch (`SignCompare`)
        if let (Some(ls), Some(rs)) = (l.is_signed, r.is_signed)
            && ls != rs
        {
            self.emit_diag(
                "SignCompare",
                DiagSeverity::Warning,
                format!("signed/unsigned mismatch across operator '{op}'"),
                span.clone(),
            );
        }
        // Width mismatch (`ArithOpMismatch`) when both sides have known vector widths.
        // Skip integer literal / `integer` overload (e.g., `cnt + 1` where `r.width == None`).
        if let (Some(lw), Some(rw)) = (l.width, r.width)
            && lw != rw
            && !(is_comparison
                && (lw == 1 || rw == 1)
                && (l.enum_name.is_some() || r.enum_name.is_some()))
        {
            self.emit_diag(
                "ArithOpMismatch",
                DiagSeverity::Warning,
                format!("operand width mismatch ({lw}-bit vs {rw}-bit) on operator '{op}'"),
                span.clone(),
            );
        }
    }

    fn check_shift_hazard(
        &mut self,
        op: &str,
        l: &ExprInfo,
        r: &ExprInfo,
        rhs_text: &str,
        span: &SourceSpan,
    ) {
        let shift_amt = r
            .const_int
            .or_else(|| eval_vhdl_int_expr(rhs_text, &self.env.constants));
        if let Some(k) = shift_amt {
            if k < 0 {
                self.emit_diag(
                    "ShiftCountNegative",
                    DiagSeverity::Warning,
                    format!("negative shift count ({k}) in '{op}'"),
                    span.clone(),
                );
            } else if let Some(w) = l.width
                && k >= i64::from(w)
            {
                self.emit_diag(
                    "ShiftCountOverflow",
                    DiagSeverity::Warning,
                    format!("shift count ({k}) >= operand width ({w}) in '{op}'"),
                    span.clone(),
                );
            }
        }
        if matches!(op, "sll" | "srl") && l.is_signed == Some(true) {
            self.emit_diag(
                "SignedLogicalShift",
                DiagSeverity::Warning,
                format!("logical shift '{op}' applied to signed operand"),
                span.clone(),
            );
        }
        if matches!(op, "sla" | "sra") && l.is_signed == Some(false) {
            self.emit_diag(
                "UnsignedArithShift",
                DiagSeverity::Warning,
                format!("arithmetic shift '{op}' applied to unsigned operand"),
                span.clone(),
            );
        }
    }

    fn finalize(mut self, has_architecture: bool) -> ExtractedVhdlEntity {
        // 1. Intra-module multi-driven check (`MultipleAlwaysAssigns` -> `VC-L2-MULTI-DRIVEN`).
        let mut multi_diags = Vec::new();
        for (sig_l, drvs) in &self.driver_records {
            let rtl_non_tri: Vec<&DriverRecord> =
                drvs.iter().filter(|d| d.is_rtl && !d.is_tristate).collect();
            if rtl_non_tri.len() < 2 {
                continue;
            }
            let mut has_conflict = false;
            let mut first_span = rtl_non_tri[0].span.clone();
            'outer: for i in 0..rtl_non_tri.len() {
                for j in (i + 1)..rtl_non_tri.len() {
                    if rtl_non_tri[i].group_id != rtl_non_tri[j].group_id
                        && rtl_non_tri[i].lo <= rtl_non_tri[j].hi
                        && rtl_non_tri[j].lo <= rtl_non_tri[i].hi
                    {
                        // Skip false collision when either driver targets an unresolved symbolic
                        // generic slice (e.g. `tag_o(TAG_WIDTH-1 downto 0)` vs `tag_o(31 downto TAG_WIDTH)`
                        // or `fail_ex(NUM_REGIONS)` vs `fail_ex(0)`) unless both target the EXACT same slice.
                        match (
                            &rtl_non_tri[i].symbolic_slice,
                            &rtl_non_tri[j].symbolic_slice,
                        ) {
                            (Some(sa), Some(sb)) if sa != sb => continue,
                            (Some(_), None) | (None, Some(_)) => continue,
                            _ => {}
                        }
                        has_conflict = true;
                        first_span = rtl_non_tri[j].span.clone();
                        break 'outer;
                    }
                }
            }
            if has_conflict && let Some(entry) = self.signals.get(sig_l) {
                multi_diags.push(Diagnostic {
                    code: "MultipleAlwaysAssigns".to_string(),
                    severity: DiagSeverity::Error,
                    message: format!(
                        "signal '{}' is driven by multiple conflicting processes or concurrent assignments",
                        entry.canonical_name
                    ),
                    span: first_span,
                    hier_path: Some(HierPath::new(&self.ent.name).join(&entry.canonical_name)),
                    source: "vericore-vhdl".to_string(),
                });
            }
        }
        self.diagnostics.extend(multi_diags);

        // 2. Unused / Undriven ports & signals (only when architecture body is present).
        if has_architecture {
            let mut usage_diags = Vec::new();
            for (sig_l, entry) in &self.signals {
                let is_read = self.read_signals.contains(sig_l);
                let is_driven = self.driven_signals.contains(sig_l);
                if entry.is_port {
                    match entry.port_dir {
                        Some(PortDirection::Input) if !is_read => {
                            usage_diags.push(Diagnostic {
                                code: "UnusedPort".to_string(),
                                severity: DiagSeverity::Warning,
                                message: format!(
                                    "input port '{}' is never read",
                                    entry.canonical_name
                                ),
                                span: entry.span.clone(),
                                hier_path: Some(
                                    HierPath::new(&self.ent.name).join(&entry.canonical_name),
                                ),
                                source: "vericore-vhdl".to_string(),
                            });
                        }
                        Some(PortDirection::Output) if !is_driven => {
                            usage_diags.push(Diagnostic {
                                code: "UndrivenPort".to_string(),
                                severity: DiagSeverity::Warning,
                                message: format!(
                                    "output port '{}' is never driven",
                                    entry.canonical_name
                                ),
                                span: entry.span.clone(),
                                hier_path: Some(
                                    HierPath::new(&self.ent.name).join(&entry.canonical_name),
                                ),
                                source: "vericore-vhdl".to_string(),
                            });
                        }
                        _ => {}
                    }
                } else {
                    if !is_read && !is_driven {
                        usage_diags.push(Diagnostic {
                            code: "UnusedNet".to_string(),
                            severity: DiagSeverity::Warning,
                            message: format!(
                                "internal signal '{}' is declared but never used",
                                entry.canonical_name
                            ),
                            span: entry.span.clone(),
                            hier_path: Some(
                                HierPath::new(&self.ent.name).join(&entry.canonical_name),
                            ),
                            source: "vericore-vhdl".to_string(),
                        });
                    } else if is_driven && !is_read {
                        usage_diags.push(Diagnostic {
                            code: "UnusedButSetNet".to_string(),
                            severity: DiagSeverity::Warning,
                            message: format!(
                                "internal signal '{}' is driven but never read",
                                entry.canonical_name
                            ),
                            span: entry.span.clone(),
                            hier_path: Some(
                                HierPath::new(&self.ent.name).join(&entry.canonical_name),
                            ),
                            source: "vericore-vhdl".to_string(),
                        });
                    } else if is_read && !is_driven {
                        usage_diags.push(Diagnostic {
                            code: "UndrivenNet".to_string(),
                            severity: DiagSeverity::Warning,
                            message: format!(
                                "internal signal '{}' is read but never driven",
                                entry.canonical_name
                            ),
                            span: entry.span.clone(),
                            hier_path: Some(
                                HierPath::new(&self.ent.name).join(&entry.canonical_name),
                            ),
                            source: "vericore-vhdl".to_string(),
                        });
                    }
                }
            }
            self.diagnostics.extend(usage_diags);
        }

        // 3. Build `LintIlm` (ports, clock/reset roles, const outputs, combinational feedthroughs).
        let mut ilm = LintIlm::new(&self.ent.name, 0);
        ilm.ports = self.ent.ports.clone();
        for (port_name, role) in self.clk_rst_roles {
            ilm.clock_reset_roles.push(PortClkRst { port_name, role });
        }
        for p in &self.ent.ports {
            if p.direction == PortDirection::Output {
                let pl = p.name.to_ascii_lowercase();
                if !self.non_const_targets.contains(&pl)
                    && let Some(val) = self.const_out_candidates.get(&pl)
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
        ilm.feedthroughs =
            compute_direct_comb_feedthroughs(&self.ent.ports, &self.drivers, &self.loads);
        ilm.compute_hashes();

        // For `ModuleStub` (used to emit SystemVerilog child stubs for Slang when SV instantiates
        // a VHDL entity), clear VHDL-specific `type_text` so `to_sv_stub()` renders clean SV types
        // (`input logic signed [11:0] a`), while preserving real VHDL `type_text` on `ilm` & `ir`.
        let stub_ports: Vec<PortSummary> = self
            .ent
            .ports
            .iter()
            .cloned()
            .map(|mut p| {
                p.type_text.clear();
                p
            })
            .collect();
        let stub = ModuleStub {
            module_name: self.ent.name.clone(),
            parameters: self.ent.generics.iter().map(|g| g.param.clone()).collect(),
            ports: stub_ports,
            raw_header_sv: None,
        };

        let ir = ModuleIr {
            module_name: self.ent.name.clone(),
            param_hash: 0,
            source_file: self.ent.source_file.clone(),
            span: self.ent.span.clone(),
            ilm: ilm.clone(),
            instances: self.instances,
            nets: self.nets,
            drivers: self.drivers,
            loads: self.loads,
            symbols: self.symbols,
            references: self.references,
            diagnostics: self.diagnostics,
        };

        ExtractedVhdlEntity {
            entity_name: self.ent.name.clone(),
            source_file: self.ent.source_file.clone(),
            ilm,
            stub,
            ir,
            child_entities: self.child_entities.into_iter().collect(),
        }
    }
}

pub(crate) fn build_entity_ir(
    ent: &ParsedEntity,
    archs: &[ParsedArchitecture],
    ws_env: &VhdlWorkspaceEnv,
    known_modules: &HashMap<String, ModuleStub>,
) -> ExtractedVhdlEntity {
    let mut builder = IrBuilder::new(ent, ws_env, known_modules);
    for arch in archs {
        builder.process_architecture(arch);
    }
    builder.finalize(!archs.is_empty())
}

fn compute_direct_comb_feedthroughs(
    ports: &[PortSummary],
    drivers: &[BitDriverEdge],
    loads: &[BitLoadEdge],
) -> Vec<BitFeedthrough> {
    const MAX_FT_BITS: u32 = 64;

    let mut loads_by_consumer: HashMap<&str, Vec<&BitLoadEdge>> = HashMap::new();
    for l in loads {
        loads_by_consumer
            .entry(l.consumer.as_str())
            .or_default()
            .push(l);
    }

    // Build bit-level combinational adjacency `(net_lower, bit) -> BTreeSet<(net_lower, bit)>`
    // so bit permutations (`y(0) <= a(1); y(1) <= a(0);`) and disjoint slices preserve exact
    // bit-to-bit dependencies instead of collapsing into false lane-wise full-port feedthroughs.
    let mut bit_adj: HashMap<(String, u32), BTreeSet<(String, u32)>> = HashMap::new();
    for drv in drivers {
        if drv.is_sequential {
            continue;
        }
        let clean = drv
            .driver_hier
            .strip_suffix("!init")
            .unwrap_or(&drv.driver_hier);
        let Some(ls) = loads_by_consumer.get(clean) else {
            continue;
        };
        let dst_l = drv.target_net.to_ascii_lowercase();
        let (d_lo, d_hi) = (
            drv.lsb.min(drv.msb),
            drv.lsb
                .max(drv.msb)
                .min(drv.lsb.min(drv.msb) + MAX_FT_BITS - 1),
        );
        let d_w = d_hi - d_lo + 1;

        for l in ls {
            let src_l = l.source_net.to_ascii_lowercase();
            let (s_lo, s_hi) = (
                l.lsb.min(l.msb),
                l.lsb.max(l.msb).min(l.lsb.min(l.msb) + MAX_FT_BITS - 1),
            );
            let s_w = s_hi - s_lo + 1;

            if s_w == d_w {
                for k in 0..s_w {
                    let sb = s_lo + k;
                    let db = d_lo + k;
                    if src_l != dst_l || sb != db {
                        bit_adj
                            .entry((src_l.clone(), sb))
                            .or_default()
                            .insert((dst_l.clone(), db));
                    }
                }
            } else if s_w == 1 {
                for db in d_lo..=d_hi {
                    if src_l != dst_l || s_lo != db {
                        bit_adj
                            .entry((src_l.clone(), s_lo))
                            .or_default()
                            .insert((dst_l.clone(), db));
                    }
                }
            } else if d_w == 1 {
                for sb in s_lo..=s_hi {
                    if src_l != dst_l || sb != d_lo {
                        bit_adj
                            .entry((src_l.clone(), sb))
                            .or_default()
                            .insert((dst_l.clone(), d_lo));
                    }
                }
            } else {
                for sb in s_lo..=s_hi {
                    for db in d_lo..=d_hi {
                        if src_l != dst_l || sb != db {
                            bit_adj
                                .entry((src_l.clone(), sb))
                                .or_default()
                                .insert((dst_l.clone(), db));
                        }
                    }
                }
            }
        }
    }

    let out_ports: HashMap<String, &PortSummary> = ports
        .iter()
        .filter(|p| matches!(p.direction, PortDirection::Output | PortDirection::Inout))
        .map(|p| (p.name.to_ascii_lowercase(), p))
        .collect();

    // Reachability per `(in_port, out_port)` -> list of `(b_in, b_out)` pairs.
    let mut pairs_by_ports: BTreeMap<(String, String), BTreeSet<(u32, u32)>> = BTreeMap::new();

    for in_p in ports {
        if !matches!(in_p.direction, PortDirection::Input | PortDirection::Inout) {
            continue;
        }
        let in_l = in_p.name.to_ascii_lowercase();
        let in_w = in_p.width.clamp(1, MAX_FT_BITS);

        for b_in in 0..in_w {
            let start = (in_l.clone(), b_in);
            if !bit_adj.contains_key(&start) {
                continue;
            }
            let mut visited: HashSet<(String, u32)> = HashSet::new();
            let mut queue: VecDeque<(String, u32)> = VecDeque::new();
            visited.insert(start.clone());
            queue.push_back(start);

            while let Some(u) = queue.pop_front() {
                if let Some(nbrs) = bit_adj.get(&u) {
                    for v in nbrs {
                        if visited.insert(v.clone()) {
                            if let Some(out_p) = out_ports.get(&v.0)
                                && out_p.name != in_p.name
                            {
                                pairs_by_ports
                                    .entry((in_p.name.clone(), out_p.name.clone()))
                                    .or_default()
                                    .insert((b_in, v.1));
                            }
                            queue.push_back(v.clone());
                        }
                    }
                }
            }
        }
    }

    let mut out = Vec::new();
    for ((in_port, out_port), bit_pairs) in pairs_by_ports {
        out.extend(coalesce_vhdl_bit_feedthroughs(
            &in_port, &out_port, &bit_pairs,
        ));
    }
    out
}

/// Coalesces `(b_in, b_out)` pairs into minimal [`BitFeedthrough`] slices without introducing
/// false lane-wise dependencies for bit permutations (`y(0)<=a(1); y(1)<=a(0);`) or many-to-many
/// fan-in (which keeps single-bit output slices so `comb_loop::add_bit_edges` preserves all edges).
fn coalesce_vhdl_bit_feedthroughs(
    in_port: &str,
    out_port: &str,
    pairs: &BTreeSet<(u32, u32)>,
) -> Vec<BitFeedthrough> {
    if pairs.is_empty() {
        return Vec::new();
    }
    let mut inputs_per_out: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for &(b_in, b_out) in pairs {
        inputs_per_out.entry(b_out).or_default().push(b_in);
    }

    // Fast path: 1-to-1 per output bit (e.g. `y <= a;` or shifted/permuted slices).
    // Only coalesce consecutive diagonal runs (`b_out == last.out_msb + 1 && b_in == last.in_msb + 1`).
    if inputs_per_out.values().all(|v| v.len() == 1) {
        let mut runs: Vec<BitFeedthrough> = Vec::new();
        for (&b_out, ins) in &inputs_per_out {
            let b_in = ins[0];
            if let Some(last) = runs.last_mut()
                && b_out == last.out_msb + 1
                && b_in == last.in_msb + 1
            {
                last.in_msb = b_in;
                last.out_msb = b_out;
                continue;
            }
            runs.push(BitFeedthrough {
                in_port: in_port.to_string(),
                in_msb: b_in,
                in_lsb: b_in,
                out_port: out_port.to_string(),
                out_msb: b_out,
                out_lsb: b_out,
            });
        }
        return runs;
    }

    // General path: group outputs sharing the exact same contiguous input slice `[in_lo..=in_hi]`.
    let mut out_groups: BTreeMap<(u32, u32), Vec<u32>> = BTreeMap::new();
    for (b_out, mut ins) in inputs_per_out {
        ins.sort_unstable();
        ins.dedup();
        let mut start = ins[0];
        let mut prev = ins[0];
        for &b in ins.iter().skip(1) {
            if b == prev + 1 {
                prev = b;
            } else {
                out_groups.entry((start, prev)).or_default().push(b_out);
                start = b;
                prev = b;
            }
        }
        out_groups.entry((start, prev)).or_default().push(b_out);
    }

    let mut out = Vec::new();
    for ((in_lo, in_hi), mut outs) in out_groups {
        outs.sort_unstable();
        outs.dedup();
        if in_hi > in_lo {
            // Multi-bit fan-in: emit 1-bit output slices (`out_msb == out_lsb`) so `add_bit_edges`
            // preserves all cross-bit dependencies.
            for b_out in outs {
                out.push(BitFeedthrough {
                    in_port: in_port.to_string(),
                    in_msb: in_hi,
                    in_lsb: in_lo,
                    out_port: out_port.to_string(),
                    out_msb: b_out,
                    out_lsb: b_out,
                });
            }
            continue;
        }
        let mut o_start = outs[0];
        let mut o_prev = outs[0];
        for &o in outs.iter().skip(1) {
            if o == o_prev + 1 {
                o_prev = o;
            } else {
                out.push(BitFeedthrough {
                    in_port: in_port.to_string(),
                    in_msb: in_hi,
                    in_lsb: in_lo,
                    out_port: out_port.to_string(),
                    out_msb: o_prev,
                    out_lsb: o_start,
                });
                o_start = o;
                o_prev = o;
            }
        }
        out.push(BitFeedthrough {
            in_port: in_port.to_string(),
            in_msb: in_hi,
            in_lsb: in_lo,
            out_port: out_port.to_string(),
            out_msb: o_prev,
            out_lsb: o_start,
        });
    }
    out
}

/// Replaces nested `component ... end component`, `record ... end record`, and
/// `function`/`procedure ... begin ... end ...;` bodies with spaces (preserving byte length & `\n`)
/// so top-level declarative `;` splitting never picks up local variables inside subprograms.
fn mask_nested_decl_blocks(decl: &str) -> String {
    let lower = decl.to_ascii_lowercase();
    let bytes = decl.as_bytes();
    let mut out = bytes.to_vec();
    let len = bytes.len();
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut in_quote = false;

    while i < len {
        let b = bytes[i];
        if in_quote {
            if b == b'"' {
                in_quote = false;
            }
            if depth > 0 && out[i] != b'\n' {
                out[i] = b' ';
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_quote = true;
            if depth > 0 {
                out[i] = b' ';
            }
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() {
            let start = i;
            while i < len && is_ident_byte(bytes[i]) {
                i += 1;
            }
            let word = &lower[start..i];
            let before = lower[..start].trim_end();
            let after = lower[i..].trim_start();
            let was_in = depth > 0;

            match word {
                "component" if !ends_with_kw(before, "end") && !before.ends_with(':') => {
                    depth += 1;
                }
                "record" if !ends_with_kw(before, "end") => {
                    depth += 1;
                }
                "function" | "procedure" if !ends_with_kw(before, "end") => {
                    // Check if it's a body (`is` before `;`)
                    let rest = &lower[i..];
                    if let Some(is_p) = find_kw(rest, "is")
                        && !rest[..is_p].contains(';')
                    {
                        depth += 1;
                    }
                }
                "end"
                    if depth > 0
                        && (strip_kw_prefix_ci(after, "component").is_some()
                            || strip_kw_prefix_ci(after, "record").is_some()
                            || strip_kw_prefix_ci(after, "function").is_some()
                            || strip_kw_prefix_ci(after, "procedure").is_some()
                            || (strip_kw_prefix_ci(after, "if").is_none()
                                && strip_kw_prefix_ci(after, "case").is_none()
                                && strip_kw_prefix_ci(after, "loop").is_none())) =>
                {
                    // Blank up to `;` (PRESERVING the trailing `;` itself so the following
                    // `signal ...;` declaration is never merged onto `type foo is `!).
                    let semi = lower[i..].find(';').map_or(len, |s| i + s);
                    for ch in &mut out[start..semi] {
                        if *ch != b'\n' {
                            *ch = b' ';
                        }
                    }
                    depth = depth.saturating_sub(1);
                    i = (semi + 1).min(len);
                    continue;
                }
                _ => {}
            }
            if was_in || depth > 0 {
                for ch in &mut out[start..i] {
                    if *ch != b'\n' {
                        *ch = b' ';
                    }
                }
            }
            continue;
        }
        if depth > 0 && out[i] != b'\n' {
            out[i] = b' ';
        }
        i += 1;
    }

    String::from_utf8(out).unwrap_or_else(|_| decl.to_string())
}

fn find_subprogram_end(lower_tail: &str, kind_kw: &str, name_lower: &str) -> Option<usize> {
    let mut pos = 0usize;
    while let Some(rel) = find_kw(&lower_tail[pos..], "end") {
        let p = pos + rel;
        let after = lower_tail[p + 3..].trim_start();
        if strip_kw_prefix_ci(after, kind_kw).is_some()
            || strip_kw_prefix_ci(after, name_lower).is_some()
            || after.starts_with(';')
        {
            return Some(p);
        }
        pos = p + 3;
    }
    None
}

fn parse_optional_label(s: &str) -> (Option<&str>, usize) {
    let trimmed = s.trim_start();
    let lead = s.len() - trimmed.len();
    let Some((ident, rest)) = take_ident(trimmed) else {
        return (None, 0);
    };
    if is_vhdl_keyword(&ident.to_ascii_lowercase()) {
        return (None, 0);
    }
    let after_ident = rest.trim_start();
    if after_ident.starts_with(':') && !after_ident.starts_with(":=") {
        let consumed = s.len() - after_ident[1..].len();
        // Skip whitespace right after `:`.
        let final_rest = s[consumed..].trim_start();
        let total = s.len() - final_rest.len();
        let _ = lead;
        return (Some(ident), total);
    }
    (None, 0)
}

fn find_end_process_after_semi(lower_slice: &str) -> Option<usize> {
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

fn is_generate_header(after_lbl_lower: &str) -> bool {
    if strip_kw_prefix_ci(after_lbl_lower, "if").is_none()
        && strip_kw_prefix_ci(after_lbl_lower, "for").is_none()
        && strip_kw_prefix_ci(after_lbl_lower, "case").is_none()
    {
        return false;
    }
    // Check that `generate` appears before the next `;` (or `then`/`loop`).
    let limit = after_lbl_lower.find(';').unwrap_or(after_lbl_lower.len());
    find_kw(&after_lbl_lower[..limit], "generate").is_some()
}

#[derive(Clone, Copy, Debug)]
enum GenRangeSpec {
    Concrete(i64, i64, bool),
    HalfKnown(i64),
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GenCmpOp {
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
}

fn parse_symbolic_gen_cmp(
    norm: &str,
    int_env: &BTreeMap<String, i64>,
) -> Option<(String, GenCmpOp, i64)> {
    let ops = [
        ("/=", GenCmpOp::Ne),
        (">=", GenCmpOp::Ge),
        ("<=", GenCmpOp::Le),
        ("=", GenCmpOp::Eq),
        (">", GenCmpOp::Gt),
        ("<", GenCmpOp::Lt),
    ];
    for (op_str, op) in ops {
        if let Some(pos) = find_top_level_op(norm, op_str) {
            let lhs = strip_outer_parens(norm[..pos].trim());
            let rhs = strip_outer_parens(norm[pos + op_str.len()..].trim());
            if let Some(v) = eval_vhdl_int_expr(rhs, int_env)
                && is_valid_vhdl_ident(lhs)
            {
                return Some((lhs.to_ascii_lowercase(), op, v));
            }
            if let Some(v) = eval_vhdl_int_expr(lhs, int_env)
                && is_valid_vhdl_ident(rhs)
            {
                let flipped = match op {
                    GenCmpOp::Eq => GenCmpOp::Eq,
                    GenCmpOp::Ne => GenCmpOp::Ne,
                    GenCmpOp::Gt => GenCmpOp::Lt,
                    GenCmpOp::Ge => GenCmpOp::Le,
                    GenCmpOp::Lt => GenCmpOp::Gt,
                    GenCmpOp::Le => GenCmpOp::Ge,
                };
                return Some((rhs.to_ascii_lowercase(), flipped, v));
            }
            // Also support boolean equality `FLAG = true` / `FLAG = false`.
            if op == GenCmpOp::Eq && is_valid_vhdl_ident(lhs) {
                if rhs.eq_ignore_ascii_case("true") {
                    return Some((lhs.to_ascii_lowercase(), GenCmpOp::Eq, 1));
                }
                if rhs.eq_ignore_ascii_case("false") {
                    return Some((lhs.to_ascii_lowercase(), GenCmpOp::Eq, 0));
                }
            }
        }
    }
    None
}

const fn gen_cmps_disjoint(a_op: GenCmpOp, a: i64, b_op: GenCmpOp, b: i64) -> bool {
    // Check whether there is NO integer `x` satisfying both `(x a_op a)` and `(x b_op b)`.
    match (a_op, b_op) {
        (GenCmpOp::Eq, GenCmpOp::Eq) => a != b,
        (GenCmpOp::Eq, GenCmpOp::Ne) | (GenCmpOp::Ne, GenCmpOp::Eq) => a == b,
        (GenCmpOp::Eq, GenCmpOp::Gt) => a <= b,
        (GenCmpOp::Gt, GenCmpOp::Eq) => b <= a,
        (GenCmpOp::Eq, GenCmpOp::Ge) => a < b,
        (GenCmpOp::Ge, GenCmpOp::Eq) => b < a,
        (GenCmpOp::Eq, GenCmpOp::Lt) => a >= b,
        (GenCmpOp::Lt, GenCmpOp::Eq) => b >= a,
        (GenCmpOp::Eq, GenCmpOp::Le) => a > b,
        (GenCmpOp::Le, GenCmpOp::Eq) => b > a,
        (GenCmpOp::Gt, GenCmpOp::Lt) => a + 1 >= b,
        (GenCmpOp::Lt, GenCmpOp::Gt) => b + 1 >= a,
        (GenCmpOp::Gt, GenCmpOp::Le) => a >= b,
        (GenCmpOp::Le, GenCmpOp::Gt) => b >= a,
        (GenCmpOp::Ge, GenCmpOp::Lt) => a >= b,
        (GenCmpOp::Lt, GenCmpOp::Ge) => b >= a,
        (GenCmpOp::Ge, GenCmpOp::Le) => a > b,
        (GenCmpOp::Le, GenCmpOp::Ge) => b > a,
        _ => false,
    }
}

fn extract_unresolved_symbolic_slice(lhs: &str, int_env: &BTreeMap<String, i64>) -> Option<String> {
    let t = strip_outer_parens(lhs.trim());
    let open = t.find('(')?;
    let close = find_matching_paren(t, open)?;
    let inside = t[open + 1..close].trim();
    if parse_vhdl_range(inside, int_env).is_some() || eval_vhdl_int_expr(inside, int_env).is_some()
    {
        return None;
    }
    Some(normalize_gen_cond(inside))
}

fn parse_gen_range_spec(expr: &str, int_env: &BTreeMap<String, i64>) -> GenRangeSpec {
    if let Some((a, b, is_downto)) = parse_vhdl_range_directional(expr, int_env) {
        return GenRangeSpec::Concrete(a, b, is_downto);
    }
    let lower = expr.to_ascii_lowercase();
    for kw in ["downto", "to"] {
        if let Some(pos) = find_kw(&lower, kw) {
            let l_val = eval_vhdl_int_expr(expr[..pos].trim(), int_env);
            let r_val = eval_vhdl_int_expr(expr[pos + kw.len()..].trim(), int_env);
            if let Some(v) = l_val.or(r_val) {
                return GenRangeSpec::HalfKnown(v);
            }
        }
    }
    GenRangeSpec::Unknown
}

/// Parses a `if ... generate ... end generate;` or `for i in <range> generate ... end generate;` block,
/// returning `(optional_decl_slice, decl_offset, body_slice, body_offset, next_pos, cond, loop_spec)`.
#[allow(clippy::type_complexity)]
fn parse_generate_block<'a>(
    slice: &'a str,
    lower: &str,
    gen_start: usize,
    base_offset: usize,
    int_env: &BTreeMap<String, i64>,
) -> Option<(
    Option<&'a str>,
    usize,
    &'a str,
    usize,
    usize,
    Option<String>,
    Option<(String, GenRangeSpec)>,
)> {
    let tail_l = &lower[gen_start..];
    let gen_kw_rel = find_kw(tail_l, "generate")?;
    let header = slice[gen_start..gen_start + gen_kw_rel].trim();

    let (cond_opt, loop_spec_opt) = if let Some(after_if) = strip_kw_prefix_ci(header, "if") {
        (Some(after_if.trim().to_string()), None)
    } else if let Some(after_for) = strip_kw_prefix_ci(header, "for") {
        let spec = take_ident(after_for.trim_start()).map(|(id, rest)| {
            let range_spec = strip_kw_prefix_ci(rest.trim_start(), "in")
                .map_or(GenRangeSpec::Unknown, |r| {
                    parse_gen_range_spec(r.trim(), int_env)
                });
            (id.to_string(), range_spec)
        });
        (None, spec)
    } else {
        (None, None)
    };

    let after_gen = gen_start + gen_kw_rel + "generate".len();
    // Find matching `end generate [lbl];` respecting nested `generate` blocks!
    let mut depth = 1usize;
    let mut pos = after_gen;
    let bytes = lower.as_bytes();
    let mut in_quote = false;
    let mut end_kw_abs = None;

    while pos < lower.len() {
        let b = bytes[pos];
        if in_quote {
            if b == b'"' {
                in_quote = false;
            }
            pos += 1;
            continue;
        }
        if b == b'"' {
            in_quote = true;
            pos += 1;
            continue;
        }
        if b.is_ascii_alphabetic() {
            let w_start = pos;
            while pos < lower.len() && is_ident_byte(bytes[pos]) {
                pos += 1;
            }
            let word = &lower[w_start..pos];
            if word == "generate" {
                let before = lower[..w_start].trim_end();
                if ends_with_kw(before, "end") {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        // Walk back to `end` keyword position.
                        let end_pos = before.len() - "end".len();
                        end_kw_abs = Some((end_pos, pos));
                        break;
                    }
                } else {
                    depth += 1;
                }
            }
            continue;
        }
        pos += 1;
    }

    let (body_end, after_end_gen_kw) = end_kw_abs?;
    let next_pos = lower[after_end_gen_kw..]
        .find(';')
        .map_or(lower.len(), |s| after_end_gen_kw + s + 1);

    // Handle optional VHDL-2008 declarative region (`signal ...; type ...; begin ...`) directly inside `generate`.
    let mut body_start = after_gen;
    let mut decl_opt: Option<&'a str> = None;
    let decl_off = base_offset + after_gen;
    let body_trim_l = lower[body_start..body_end].trim_start();
    if strip_kw_prefix_ci(body_trim_l, "signal").is_some()
        || strip_kw_prefix_ci(body_trim_l, "constant").is_some()
        || strip_kw_prefix_ci(body_trim_l, "type").is_some()
        || strip_kw_prefix_ci(body_trim_l, "subtype").is_some()
        || strip_kw_prefix_ci(body_trim_l, "shared").is_some()
    {
        if let Some(b_rel) = find_kw(&lower[body_start..body_end], "begin") {
            decl_opt = Some(&slice[after_gen..body_start + b_rel]);
            body_start = body_start + b_rel + "begin".len();
        }
    }

    Some((
        decl_opt,
        decl_off,
        &slice[body_start..body_end],
        base_offset + body_start,
        next_pos,
        cond_opt,
        loop_spec_opt,
    ))
}

fn parse_block_stmt<'a>(
    slice: &'a str,
    lower: &str,
    blk_start: usize,
    base_offset: usize,
) -> Option<(&'a str, usize, usize)> {
    let begin_rel = find_kw(&lower[blk_start..], "begin")?;
    let body_start = blk_start + begin_rel + "begin".len();
    let end_rel = find_end_keyword(&lower[body_start..], "block")?;
    let body_end = body_start + end_rel;
    let next_pos = lower[body_end..]
        .find(';')
        .map_or(lower.len(), |s| body_end + s + 1);
    Some((
        &slice[body_start..body_end],
        base_offset + body_start,
        next_pos,
    ))
}

fn find_next_top_level_semi(s: &str, from: usize) -> usize {
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    let mut in_quote = false;
    let mut i = from;
    while i < bytes.len() {
        let b = bytes[i];
        if in_quote {
            if b == b'"' {
                in_quote = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => in_quote = true,
            b'(' => depth += 1,
            b')' => depth = (depth - 1).max(0),
            b';' if depth == 0 => return i,
            _ => {}
        }
        i += 1;
    }
    bytes.len()
}

fn find_map_clause<'a>(s: &'a str, map_kind: &str) -> Option<(&'a str, usize)> {
    let lower = s.to_ascii_lowercase();
    let mut from = 0usize;
    while let Some(rel) = find_kw(&lower[from..], map_kind) {
        let pos = from + rel;
        let after_kind = s[pos + map_kind.len()..].trim_start();
        if let Some(after_map) = strip_kw_prefix_ci(after_kind, "map") {
            let after_ws = after_map.trim_start();
            if after_ws.starts_with('(') {
                let open_abs = s.len() - after_ws.len();
                let close_abs = find_matching_paren(s, open_abs)?;
                return Some((&s[open_abs + 1..close_abs], open_abs + 1));
            }
        }
        from = pos + map_kind.len();
    }
    None
}

/// Parses sequential/combinational process statements into a structured mini-AST.
fn parse_proc_stmts(body: &str, base_offset: usize, arch: &ParsedArchitecture) -> Vec<ProcStmt> {
    let mut pos = 0usize;
    parse_proc_stmt_list(
        body,
        &body.to_ascii_lowercase(),
        &mut pos,
        base_offset,
        arch,
        &[],
    )
}

fn parse_proc_stmt_list(
    body: &str,
    lower: &str,
    pos: &mut usize,
    base_offset: usize,
    arch: &ParsedArchitecture,
    stop_kws: &[&str],
) -> Vec<ProcStmt> {
    let mut out = Vec::new();
    let bytes = body.as_bytes();
    let len = body.len();

    while *pos < len {
        while *pos < len && (bytes[*pos].is_ascii_whitespace() || bytes[*pos] == b';') {
            *pos += 1;
        }
        if *pos >= len {
            break;
        }

        let tail_l = &lower[*pos..];
        // Check stop keywords (`elsif`, `else`, `end`, `when`).
        if stop_kws
            .iter()
            .any(|&kw| strip_kw_prefix_ci(tail_l, kw).is_some())
        {
            break;
        }

        let stmt_start = *pos;
        let (_, lbl_skip) = parse_optional_label(&body[*pos..]);
        let eff_start = stmt_start + lbl_skip;
        let eff_tail = &body[eff_start..];
        let eff_l = &lower[eff_start..];

        // 1. `if <cond> then ... [elsif ... then ...] [else ...] end if;`
        if strip_kw_prefix_ci(eff_l, "if").is_some() {
            let mut branches = Vec::new();
            let mut else_stmts = None;
            let mut cur = eff_start + 2;

            loop {
                let Some(then_rel) = find_kw(&lower[cur..], "then") else {
                    *pos = len;
                    break;
                };
                let cond = body[cur..cur + then_rel].trim().to_string();
                let bspan = span_from_arch(arch, base_offset + cur, cond.len().max(1));
                cur = cur + then_rel + "then".len();
                let b_stmts = parse_proc_stmt_list(
                    body,
                    lower,
                    &mut cur,
                    base_offset,
                    arch,
                    &["elsif", "else", "end"],
                );
                branches.push((cond, b_stmts, bspan));

                let rem_l = lower[cur..].trim_start();
                let trim_adv = lower[cur..].len() - rem_l.len();
                cur += trim_adv;

                if strip_kw_prefix_ci(rem_l, "elsif").is_some() {
                    cur += "elsif".len();
                    continue;
                }
                if strip_kw_prefix_ci(rem_l, "else").is_some() {
                    cur += "else".len();
                    let e_stmts =
                        parse_proc_stmt_list(body, lower, &mut cur, base_offset, arch, &["end"]);
                    else_stmts = Some(e_stmts);
                    let rem2 = lower[cur..].trim_start();
                    cur += lower[cur..].len() - rem2.len();
                }
                // Consume `end if;`
                if strip_kw_prefix_ci(&lower[cur..], "end").is_some() {
                    cur = lower[cur..].find(';').map_or(len, |s| cur + s + 1);
                }
                *pos = cur;
                break;
            }
            out.push(ProcStmt::If {
                branches,
                else_stmts,
            });
            continue;
        }

        // 2. `case[?] <expr> is when <choices> => ... end case;`
        if let Some(after_case) = strip_kw_prefix_ci(eff_l, "case") {
            let is_matching = after_case.starts_with('?');
            let case_span = span_from_arch(arch, base_offset + eff_start, 4);
            let mut cur = eff_start + "case".len() + usize::from(is_matching);
            let Some(is_rel) = find_kw(&lower[cur..], "is") else {
                *pos = len;
                break;
            };
            let expr = body[cur..cur + is_rel].trim().to_string();
            cur = cur + is_rel + 2;

            let mut arms = Vec::new();
            let mut has_others = false;

            loop {
                while cur < len && bytes[cur].is_ascii_whitespace() {
                    cur += 1;
                }
                if cur >= len {
                    *pos = len;
                    break;
                }
                if strip_kw_prefix_ci(&lower[cur..], "end").is_some() {
                    cur = lower[cur..].find(';').map_or(len, |s| cur + s + 1);
                    *pos = cur;
                    break;
                }
                if strip_kw_prefix_ci(&lower[cur..], "when").is_some() {
                    let when_off = cur;
                    cur += "when".len();
                    let Some(arrow_rel) = body[cur..].find("=>") else {
                        *pos = len;
                        break;
                    };
                    let choices_raw = body[cur..cur + arrow_rel].trim();
                    let arm_span =
                        span_from_arch(arch, base_offset + when_off, choices_raw.len() + 5);
                    let choices: Vec<String> = choices_raw
                        .split('|')
                        .map(|c| c.trim().to_string())
                        .filter(|c| !c.is_empty())
                        .collect();
                    if choices.iter().any(|c| c.eq_ignore_ascii_case("others")) {
                        has_others = true;
                    }
                    cur = cur + arrow_rel + 2;
                    let arm_stmts = parse_proc_stmt_list(
                        body,
                        lower,
                        &mut cur,
                        base_offset,
                        arch,
                        &["when", "end"],
                    );
                    arms.push((choices, arm_stmts, arm_span));
                } else {
                    // Unexpected token inside case; skip to next `when` or `end`.
                    cur += 1;
                }
            }
            out.push(ProcStmt::Case {
                expr,
                is_matching,
                arms,
                has_others,
                span: case_span,
            });
            continue;
        }

        // 3. `for <v> in <range> loop ... end loop;` / `while ... loop ... end loop;` / `loop ... end loop;`
        if strip_kw_prefix_ci(eff_l, "for").is_some()
            || strip_kw_prefix_ci(eff_l, "while").is_some()
            || strip_kw_prefix_ci(eff_l, "loop").is_some()
        {
            let loop_var = strip_kw_prefix_ci(eff_tail, "for")
                .and_then(|r| take_ident(r.trim_start()))
                .map(|(id, _)| id.to_string());
            if let Some(loop_rel) = find_kw(eff_l, "loop") {
                let mut cur = eff_start + loop_rel + "loop".len();
                let lbody =
                    parse_proc_stmt_list(body, lower, &mut cur, base_offset, arch, &["end"]);
                if strip_kw_prefix_ci(&lower[cur..], "end").is_some() {
                    cur = lower[cur..].find(';').map_or(len, |s| cur + s + 1);
                }
                *pos = cur;
                out.push(ProcStmt::Loop {
                    loop_var,
                    body: lbody,
                });
                continue;
            }
        }

        // 4. Simple semicolon-terminated statement (`lhs <= rhs;`, `lhs := rhs;`, `return expr;`, `null;`)
        let semi = find_next_top_level_semi(body, eff_start);
        let raw_stmt = body[eff_start..semi].trim();
        let stmt_span = span_from_arch(arch, base_offset + eff_start, raw_stmt.len().max(1));

        if let Some(after_ret) = strip_kw_prefix_ci(raw_stmt, "return") {
            let ret_expr = after_ret.trim();
            out.push(ProcStmt::Return {
                expr: (!ret_expr.is_empty()).then(|| ret_expr.to_string()),
                span: stmt_span,
            });
        } else if strip_kw_prefix_ci(raw_stmt, "null").is_some()
            || strip_kw_prefix_ci(raw_stmt, "assert").is_some()
            || strip_kw_prefix_ci(raw_stmt, "report").is_some()
            || strip_kw_prefix_ci(raw_stmt, "wait").is_some()
            || strip_kw_prefix_ci(raw_stmt, "exit").is_some()
            || strip_kw_prefix_ci(raw_stmt, "next").is_some()
        {
            out.push(ProcStmt::Null);
        } else if let Some(assign_pos) = find_top_level_op(raw_stmt, "<=") {
            out.push(ProcStmt::Assign {
                lhs: raw_stmt[..assign_pos].trim().to_string(),
                rhs: raw_stmt[assign_pos + 2..].trim().to_string(),
                is_var: false,
                span: stmt_span,
            });
        } else if let Some(assign_pos) = find_top_level_op(raw_stmt, ":=") {
            out.push(ProcStmt::Assign {
                lhs: raw_stmt[..assign_pos].trim().to_string(),
                rhs: raw_stmt[assign_pos + 2..].trim().to_string(),
                is_var: true,
                span: stmt_span,
            });
        }

        *pos = (semi + 1).min(len);
    }

    out
}

fn span_from_arch(arch: &ParsedArchitecture, abs_start: usize, len: usize) -> SourceSpan {
    let line = line_of_offset(&arch.full_stripped, abs_start);
    let col = col_of_offset(&arch.full_stripped, abs_start);
    let end_off = (abs_start + len.saturating_sub(1)).min(arch.full_stripped.len());
    let end_line = line_of_offset(&arch.full_stripped, end_off);
    let end_col = col_of_offset(&arch.full_stripped, end_off);
    SourceSpan::clamped(&arch.source_file, line, col, end_line, end_col)
}

/// Returns true iff every control path through `stmts` executes a `return` statement.
fn returns_on_all_paths(stmts: &[ProcStmt]) -> bool {
    for stmt in stmts {
        match stmt {
            ProcStmt::Return { .. } => return true,
            ProcStmt::If {
                branches,
                else_stmts,
                ..
            } => {
                if let Some(eb) = else_stmts
                    && branches.iter().all(|(_, b, _)| returns_on_all_paths(b))
                    && returns_on_all_paths(eb)
                {
                    return true;
                }
            }
            ProcStmt::Case {
                arms, has_others, ..
            } if *has_others
                && !arms.is_empty()
                && arms.iter().all(|(_, b, _)| returns_on_all_paths(b)) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

/// Collects every signal/port assigned on AT LEAST ONE path in `stmts` (`lower -> (canonical, span)`).
fn collect_assigned_signals_any(
    stmts: &[ProcStmt],
    signals: &BTreeMap<String, SignalEntry>,
    local_vars: &HashMap<String, VhdlTypeInfo>,
) -> BTreeMap<String, (String, SourceSpan)> {
    let mut out = BTreeMap::new();
    for stmt in stmts {
        match stmt {
            ProcStmt::Assign {
                lhs, is_var, span, ..
            } => {
                if *is_var {
                    continue;
                }
                let base = lhs.split(['(', '.']).next().unwrap_or(lhs).trim();
                let bl = base.to_ascii_lowercase();
                if !local_vars.contains_key(&bl)
                    && let Some(entry) = signals.get(&bl)
                {
                    out.entry(bl)
                        .or_insert_with(|| (entry.canonical_name.clone(), span.clone()));
                }
            }
            ProcStmt::If {
                branches,
                else_stmts,
                ..
            } => {
                for (_, b, _) in branches {
                    for (k, v) in collect_assigned_signals_any(b, signals, local_vars) {
                        out.entry(k).or_insert(v);
                    }
                }
                if let Some(eb) = else_stmts {
                    for (k, v) in collect_assigned_signals_any(eb, signals, local_vars) {
                        out.entry(k).or_insert(v);
                    }
                }
            }
            ProcStmt::Case { arms, .. } => {
                for (_, b, _) in arms {
                    for (k, v) in collect_assigned_signals_any(b, signals, local_vars) {
                        out.entry(k).or_insert(v);
                    }
                }
            }
            ProcStmt::Loop { body, .. } => {
                for (k, v) in collect_assigned_signals_any(body, signals, local_vars) {
                    out.entry(k).or_insert(v);
                }
            }
            ProcStmt::Return { .. } | ProcStmt::Null => {}
        }
    }
    out
}

/// Collects signals/ports guaranteed assigned on ALL control paths through `stmts`.
fn collect_assigned_signals_all(
    stmts: &[ProcStmt],
    signals: &BTreeMap<String, SignalEntry>,
    local_vars: &HashMap<String, VhdlTypeInfo>,
    env: &VhdlWorkspaceEnv,
) -> HashSet<String> {
    let mut guaranteed = HashSet::new();
    for stmt in stmts {
        match stmt {
            ProcStmt::Assign { lhs, is_var, .. } => {
                if *is_var {
                    continue;
                }
                let base = lhs.split(['(', '.']).next().unwrap_or(lhs).trim();
                let bl = base.to_ascii_lowercase();
                if !local_vars.contains_key(&bl) && signals.contains_key(&bl) {
                    guaranteed.insert(bl);
                }
            }
            ProcStmt::If {
                branches,
                else_stmts,
                ..
            } => {
                if let Some(eb) = else_stmts
                    && !branches.is_empty()
                {
                    let mut inter =
                        collect_assigned_signals_all(&branches[0].1, signals, local_vars, env);
                    for (_, b, _) in branches.iter().skip(1) {
                        let sub = collect_assigned_signals_all(b, signals, local_vars, env);
                        inter.retain(|s| sub.contains(s));
                    }
                    let esub = collect_assigned_signals_all(eb, signals, local_vars, env);
                    inter.retain(|s| esub.contains(s));
                    guaranteed.extend(inter);
                }
            }
            ProcStmt::Case {
                expr,
                arms,
                has_others,
                ..
            } => {
                let exhaustive =
                    *has_others || is_case_exhaustively_covered(expr, arms, signals, env);
                if exhaustive && !arms.is_empty() {
                    let mut inter =
                        collect_assigned_signals_all(&arms[0].1, signals, local_vars, env);
                    for (_, b, _) in arms.iter().skip(1) {
                        let sub = collect_assigned_signals_all(b, signals, local_vars, env);
                        inter.retain(|s| sub.contains(s));
                    }
                    guaranteed.extend(inter);
                }
            }
            ProcStmt::Loop { .. } | ProcStmt::Return { .. } | ProcStmt::Null => {}
        }
    }
    guaranteed
}

fn is_case_exhaustively_covered(
    expr: &str,
    arms: &[(Vec<String>, Vec<ProcStmt>, SourceSpan)],
    signals: &BTreeMap<String, SignalEntry>,
    env: &VhdlWorkspaceEnv,
) -> bool {
    let el = strip_outer_parens(expr.trim()).to_ascii_lowercase();
    let Some(entry) = signals.get(&el) else {
        return false;
    };
    let mut choices = HashSet::new();
    for (cs, _, _) in arms {
        for c in cs {
            choices.insert(normalize_case_choice(c));
        }
    }
    if let Some(enum_name) = &entry.ty.enum_name
        && let Some(vals) = env.enums.get(enum_name)
    {
        return vals
            .iter()
            .all(|v| choices.contains(&v.to_ascii_lowercase()));
    }
    if entry.ty.width_known && (1..=4).contains(&entry.ty.width) {
        return choices.len() >= (1usize << entry.ty.width);
    }
    false
}

fn split_concurrent_rhs(rhs: &str, is_with_select: bool) -> Vec<(&str, Option<&str>)> {
    if is_with_select {
        // `val1 when choice1, val2 when others`
        let mut out = Vec::new();
        for item in split_top_level(rhs, b',') {
            let t = item.trim();
            if t.is_empty() {
                continue;
            }
            let tl = t.to_ascii_lowercase();
            if let Some(wp) = find_top_level_kw(&tl, "when") {
                out.push((t[..wp].trim(), Some(t[wp + 4..].trim())));
            } else {
                out.push((t, None));
            }
        }
        return out;
    }

    // Conditional signal assignment: `v1 when c1 else v2 when c2 else v3`
    let mut out = Vec::new();
    let mut cur = rhs.trim();
    loop {
        let cur_l = cur.to_ascii_lowercase();
        if let Some(ep) = find_top_level_kw(&cur_l, "else") {
            let before = cur[..ep].trim();
            let before_l = before.to_ascii_lowercase();
            if let Some(wp) = find_top_level_kw(&before_l, "when") {
                out.push((before[..wp].trim(), Some(before[wp + 4..].trim())));
            } else {
                out.push((before, None));
            }
            cur = cur[ep + 4..].trim();
        } else {
            let last_l = cur.to_ascii_lowercase();
            if let Some(wp) = find_top_level_kw(&last_l, "when") {
                out.push((cur[..wp].trim(), Some(cur[wp + 4..].trim())));
            } else if !cur.is_empty() {
                out.push((cur, None));
            }
            break;
        }
    }
    out
}

fn strip_after_delay(expr: &str) -> &str {
    let lower = expr.to_ascii_lowercase();
    if let Some(pos) = find_top_level_kw(&lower, "after") {
        expr[..pos].trim()
    } else {
        expr.trim()
    }
}

fn extract_base_and_slice<'a>(
    expr: &'a str,
    int_env: &BTreeMap<String, i64>,
) -> (&'a str, Option<(u32, u32)>) {
    let t = strip_outer_parens(expr.trim());
    // Strip type-conversion wrapper on port map actual/formal (e.g. `std_logic_vector(sig)`).
    if let Some(open) = t.find('(')
        && find_matching_paren(t, open) == Some(t.len() - 1)
    {
        let head = t[..open].trim();
        let hl = head.to_ascii_lowercase();
        if matches!(
            hl.as_str(),
            "std_logic_vector" | "std_ulogic_vector" | "unsigned" | "signed"
        ) {
            return extract_base_and_slice(&t[open + 1..t.len() - 1], int_env);
        }
        let inside = t[open + 1..t.len() - 1].trim();
        if let Some((a, b)) = parse_vhdl_range(inside, int_env) {
            return (head, Some((a.max(0) as u32, b.max(0) as u32)));
        }
        if let Some(bit) = eval_vhdl_int_expr(inside, int_env) {
            let b = bit.max(0) as u32;
            return (head, Some((b, b)));
        }
        return (head, None);
    }
    // Record + array access `iodev_req(IODEV_BOOTROM).addr` or `bus_req.addr`
    if let Some((before_dot, _)) = t.split_once('.') {
        let btrim = before_dot.trim();
        if let Some(open) = btrim.find('(')
            && find_matching_paren(btrim, open) == Some(btrim.len() - 1)
        {
            let head = btrim[..open].trim();
            let inside = btrim[open + 1..btrim.len() - 1].trim();
            if let Some(idx) = eval_vhdl_int_expr(inside, int_env) {
                let b = idx.max(0) as u32;
                return (head, Some((b, b)));
            }
            return (head, None);
        }
        return (btrim, None);
    }
    (t, None)
}

fn is_simple_signal_expr(expr: &str, base: &str) -> bool {
    strip_outer_parens(expr.trim()).eq_ignore_ascii_case(base)
}

fn normalize_gen_cond(expr: &str) -> String {
    let trimmed = strip_outer_parens(expr.trim());
    let mut out = String::with_capacity(trimmed.len());
    let mut prev_ws = false;
    for ch in trimmed.chars() {
        if ch.is_ascii_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_ws = false;
        }
    }
    out.trim().to_string()
}

fn merge_var_deps(
    dst: &mut HashMap<String, BTreeSet<VarBitDep>>,
    src: HashMap<String, BTreeSet<VarBitDep>>,
) {
    for (k, v) in src {
        dst.entry(k).or_default().extend(v);
    }
}

/// Peeks past an identifier's chained `.field` / `(slice)` suffixes (without advancing the main
/// expression scanner, so signals inside dynamic index expressions like `vec(idx)` are still visited).
fn extract_ident_access_end(expr: &str, ident_end: usize) -> usize {
    let bytes = expr.as_bytes();
    let mut pos = ident_end;
    loop {
        let mut p = pos;
        while p < bytes.len() && bytes[p].is_ascii_whitespace() {
            p += 1;
        }
        if p < bytes.len() && bytes[p] == b'(' {
            if let Some(close) = find_matching_paren(expr, p) {
                pos = close + 1;
                continue;
            }
            break;
        }
        if p < bytes.len() && bytes[p] == b'.' {
            let mut q = p + 1;
            while q < bytes.len() && bytes[q].is_ascii_whitespace() {
                q += 1;
            }
            let fstart = q;
            while q < bytes.len() && is_ident_byte(bytes[q]) {
                q += 1;
            }
            if q > fstart {
                pos = q;
                continue;
            }
            break;
        }
        break;
    }
    pos
}

/// Returns `true` when `expr` is a direct signal/variable/slice reference (optionally wrapped in
/// balanced parens or a VHDL bit-preserving type conversion), without arithmetic/concat/logic ops.
fn is_direct_copy_expr(expr: &str) -> bool {
    let mut t = strip_outer_parens(expr.trim());
    while let Some(open) = t.find('(')
        && find_matching_paren(t, open) == Some(t.len() - 1)
    {
        let head = t[..open].trim().to_ascii_lowercase();
        if matches!(
            head.as_str(),
            "std_logic_vector" | "std_ulogic_vector" | "unsigned" | "signed"
        ) {
            t = strip_outer_parens(t[open + 1..t.len() - 1].trim());
        } else {
            break;
        }
    }
    let Some((_, rest)) = take_ident(t) else {
        return false;
    };
    let ident_len = t.len() - rest.len();
    extract_ident_access_end(t, ident_len) == t.len()
}

fn resolve_target_slice(
    lhs: &str,
    entry: &SignalEntry,
    env: &VhdlWorkspaceEnv,
) -> (u32, u32, Option<u32>) {
    resolve_vhdl_type_slice(lhs, &entry.ty, env)
}

fn resolve_vhdl_type_slice(
    lhs: &str,
    ty: &VhdlTypeInfo,
    env: &VhdlWorkspaceEnv,
) -> (u32, u32, Option<u32>) {
    // Handle array-of-records `arr(idx).field` and `arr(idx)`: allocate each array slot `k` a
    // dedicated `rec_stride`-bit window `[k*rec_stride .. (k+1)*rec_stride - 1]` so disjoint slots
    // AND disjoint fields within the same slot (e.g. `iodev_rsp(IODEV_BOOTROM).data`/`.ack`/`.err`)
    // never collide in intra-module or hierarchical `DesignGraph` multi-driver / comb-loop checks!
    if let Some((_, _, elem_w)) = ty.array_bounds
        && let Some(rec_name) = &ty.record_name
        && let Some(rec_info) = env.records.get(rec_name)
    {
        let rec_stride = rec_info
            .field_bits
            .values()
            .map(|&(_, m)| m + 1)
            .max()
            .unwrap_or(1)
            .max(1);
        let (before_dot, field_opt) = match lhs.split_once('.') {
            Some((b, f)) => (b.trim(), Some(f.trim())),
            None => (lhs.trim(), None),
        };
        if let Some(open) = before_dot.find('(')
            && let Some(close) = find_matching_paren(before_dot, open)
            && let Some(idx) =
                eval_vhdl_int_expr(before_dot[open + 1..close].trim(), &env.constants)
        {
            let base = (idx.max(0) as u32).saturating_mul(rec_stride);
            if let Some(field_part) = field_opt {
                let fname = field_part
                    .split('(')
                    .next()
                    .unwrap_or(field_part)
                    .trim()
                    .to_ascii_lowercase();
                if let Some(fty) = rec_info.fields.get(&fname) {
                    let (_, _, field_w) = resolve_type_slice(field_part, fty, env);
                    if let Some(&(flsb, fmsb)) = rec_info.field_bits.get(&fname) {
                        return (base + fmsb, base + flsb, field_w);
                    }
                }
            }
            return (base + rec_stride - 1, base, Some(elem_w));
        }
    }

    // Handle plain record field target `rec.field`: map to the field's exact non-overlapping packed
    // bit range inside `rec` while using the field's real VHDL width for width checks!
    if let Some((_, field_part)) = lhs.split_once('.')
        && let Some(rec_name) = &ty.record_name
        && let Some(rec_info) = env.records.get(rec_name)
    {
        let fname = field_part
            .split('(')
            .next()
            .unwrap_or(field_part)
            .trim()
            .to_ascii_lowercase();
        if let Some(fty) = rec_info.fields.get(&fname) {
            let (_, _, field_w) = resolve_type_slice(field_part, fty, env);
            if let Some(&(flsb, fmsb)) = rec_info.field_bits.get(&fname) {
                return (fmsb, flsb, field_w);
            }
            return (fty.width.saturating_sub(1), 0, field_w);
        }
    }
    resolve_type_slice(lhs, ty, env)
}

fn resolve_type_slice(
    lhs: &str,
    ty: &VhdlTypeInfo,
    env: &VhdlWorkspaceEnv,
) -> (u32, u32, Option<u32>) {
    if let Some(open) = lhs.find('(')
        && let Some(close) = find_matching_paren(lhs, open)
    {
        let inside = lhs[open + 1..close].trim();
        if let Some((_, _, elem_w)) = ty.array_bounds {
            // Map each distinct constant array slot `arr(k)` to its own bit slot `(k, k)` so
            // disjoint array elements never trigger false multi-driven or false comb loops!
            if let Some(idx) = eval_vhdl_int_expr(inside, &env.constants) {
                let b = idx.max(0) as u32;
                return (b, b, Some(elem_w));
            }
            return (elem_w.saturating_sub(1), 0, Some(elem_w));
        }
        if let Some((a, b)) = parse_vhdl_range(inside, &env.constants) {
            let w = ((a - b).abs() + 1).clamp(1, 65_536) as u32;
            return (a.max(0) as u32, b.max(0) as u32, Some(w));
        }
        if let Some(bit) = eval_vhdl_int_expr(inside, &env.constants) {
            let b = bit.max(0) as u32;
            return (b, b, Some(1));
        }
        // Dynamic single-bit index `vec(i)`
        return (ty.width.saturating_sub(1), 0, Some(1));
    }
    let w = ty.width.max(1);
    (w - 1, 0, ty.width_known.then_some(w))
}

fn explicit_sign_of_type(ty: &VhdlTypeInfo) -> Option<bool> {
    let tl = ty.type_text.to_ascii_lowercase();
    if tl.starts_with("signed") || tl.starts_with("u_signed") || tl.starts_with("sfixed") {
        Some(true)
    } else if tl.starts_with("unsigned") || tl.starts_with("u_unsigned") {
        Some(false)
    } else {
        None
    }
}

fn parse_bit_string_width(expr: &str) -> Option<(u32, bool)> {
    let t = expr.trim();
    if t.starts_with('"') && t.ends_with('"') && t.len() >= 2 {
        let inner = &t[1..t.len() - 1];
        if !inner.is_empty()
            && inner.bytes().all(|b| {
                matches!(
                    b.to_ascii_lowercase(),
                    b'0' | b'1' | b'x' | b'z' | b'u' | b'-' | b'w' | b'l' | b'h' | b'_'
                )
            })
        {
            let clean: String = inner.chars().filter(|&c| c != '_').collect();
            let is_z = clean.bytes().all(|b| b.eq_ignore_ascii_case(&b'z'));
            return Some((clean.len() as u32, is_z));
        }
        return None;
    }
    // Prefixed bit-string literal: `x"FF"`, `b"0101"`, `o"77"`, `12x"ABC"`, `ux"FF"`, `sx"FF"`
    let qpos = t.find('"')?;
    if !t.ends_with('"') || qpos == 0 {
        return None;
    }
    let prefix = t[..qpos].to_ascii_lowercase();
    let body = &t[qpos + 1..t.len() - 1];
    let clean: String = body.chars().filter(|&c| c != '_').collect();
    if clean.is_empty() {
        return None;
    }
    let digits_prefix: String = prefix.chars().take_while(char::is_ascii_digit).collect();
    let explicit_w = digits_prefix.parse::<u32>().ok();
    let base_part = &prefix[digits_prefix.len()..];
    let bits_per_digit = match base_part {
        "b" | "ub" | "sb" => 1u32,
        "o" | "uo" | "so" => 3u32,
        "x" | "ux" | "sx" => 4u32,
        _ => return None,
    };
    let w = explicit_w.unwrap_or_else(|| (clean.len() as u32) * bits_per_digit);
    let is_z = clean.bytes().all(|b| b.eq_ignore_ascii_case(&b'z'));
    Some((w, is_z))
}

fn strip_outer_parens(mut s: &str) -> &str {
    loop {
        let t = s.trim();
        if t.starts_with('(') && t.ends_with(')') && find_matching_paren(t, 0) == Some(t.len() - 1)
        {
            s = &t[1..t.len() - 1];
        } else {
            return t;
        }
    }
}

fn find_top_level_arith_op(s: &str, op: u8) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    let mut in_quote = false;
    for i in (1..bytes.len()).rev() {
        let b = bytes[i];
        if in_quote {
            if b == b'"' {
                in_quote = false;
            }
            continue;
        }
        match b {
            b'"' => in_quote = true,
            b')' => depth += 1,
            b'(' => depth -= 1,
            c if c == op && depth == 0 => {
                let prev = s[..i].trim_end().as_bytes().last().copied().unwrap_or(0);
                if matches!(
                    prev,
                    b'+' | b'-' | b'*' | b'/' | b'(' | b'=' | b'<' | b'>' | 0
                ) {
                    continue;
                }
                return Some(i);
            }
            _ => {}
        }
    }
    None
}

fn find_top_level_mul(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    let mut in_quote = false;
    for i in (1..bytes.len()).rev() {
        let b = bytes[i];
        if in_quote {
            if b == b'"' {
                in_quote = false;
            }
            continue;
        }
        match b {
            b'"' => in_quote = true,
            b')' => depth += 1,
            b'(' => depth -= 1,
            b'*' if depth == 0
                && bytes.get(i + 1) != Some(&b'*')
                && bytes.get(i - 1) != Some(&b'*') =>
            {
                return Some(i);
            }
            _ => {}
        }
    }
    None
}

fn normalize_case_choice(c: &str) -> String {
    let t = c.trim().to_ascii_lowercase();
    if t.starts_with('"') && t.ends_with('"') {
        t[1..t.len() - 1].replace('_', "")
    } else if t.starts_with('\'') && t.ends_with('\'') && t.len() == 3 {
        t[1..2].to_string()
    } else {
        t
    }
}

fn extract_bit_pattern(c: &str) -> Option<String> {
    let t = c.trim();
    if t.starts_with('"') && t.ends_with('"') && t.len() > 2 {
        Some(t[1..t.len() - 1].replace('_', "").to_ascii_lowercase())
    } else if t.starts_with('\'') && t.ends_with('\'') && t.len() == 3 {
        Some(t[1..2].to_ascii_lowercase())
    } else {
        None
    }
}

fn bit_patterns_overlap(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes()
        .zip(b.bytes())
        .all(|(x, y)| x == y || matches!(x, b'-' | b'x' | b'?') || matches!(y, b'-' | b'x' | b'?'))
}
