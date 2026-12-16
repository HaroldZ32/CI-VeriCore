#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use vericore_db::{DbConfig, VeriCoreDb};
use vericore_lsp::{
    CompletionKind, FormatOutcome, FormatterConfig, SymbolIndex, ToolchainSource,
    code_actions_for_range, complete_at, discover_formatter_with_inputs, document_symbols,
    find_references, format_document_with_status, goto_definition, hover_at, inlay_hints,
    rename_symbol, workspace_symbols,
};
use vericore_rules::{PolicyConfig, RuleEngine};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = env::temp_dir().join(format!(
        "vericore_lsp_{label}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn setup_multi_module_workspace(label: &str) -> (PathBuf, PathBuf, PathBuf, PathBuf, VeriCoreDb) {
    let dir = temp_dir(label);
    let pkg_path = dir.join("my_pkg.sv");
    let child_path = dir.join("child_alu.sv");
    let top_path = dir.join("top_core.sv");

    fs::write(
        &pkg_path,
        r#"package my_pkg;
    localparam int DATA_W = 8;
    typedef logic [DATA_W-1:0] word_t;
endpackage
"#,
    )
    .expect("write pkg");

    fs::write(
        &child_path,
        r#"import my_pkg::*;
module child_alu (
    input  logic  clk_i,
    input  word_t op_a,
    input  word_t op_b,
    output word_t sum_o
);
    always_ff @(posedge clk_i) begin
        sum_o <= op_a + op_b;
    end
endmodule
"#,
    )
    .expect("write child");

    fs::write(
        &top_path,
        r#"import my_pkg::*;
module top_core (
    input  logic  clk_i,
    input  word_t in_a,
    input  word_t in_b,
    output word_t out_sum
);
    localparam int EXTRA_W = my_pkg::DATA_W;
    word_t local_sum;
    child_alu u_alu (
        .clk_i(clk_i),
        .op_a(in_a),
        .op_b(in_b),
        .sum_o(local_sum)
    );
    assign out_sum = local_sum;
endmodule
"#,
    )
    .expect("write top");

    let cfg = DbConfig {
        root_dir: dir.clone(),
        cache_dir: dir.join(".cache"),
        source_files: vec![pkg_path.clone(), child_path.clone(), top_path.clone()],
        include_dirs: vec![],
        defines: vec![],
        ..DbConfig::default()
    };
    let (db, _report) = VeriCoreDb::build_cold(cfg).expect("build cold");
    (dir, pkg_path, child_path, top_path, db)
}

#[test]
fn lsp_definition_references_synchronized_port_rename_hover_and_inlay_hints() {
    let (dir, pkg_path, child_path, top_path, mut db) = setup_multi_module_workspace("nav");
    let open = BTreeMap::new();
    let index = SymbolIndex::build_from_db(&mut db, &open).expect("build index");
    let top_src = fs::read_to_string(&top_path).expect("read top");
    let child_src = fs::read_to_string(&child_path).expect("read child");

    // 1. Go to definition on `.op_a(in_a)` port name in top_core -> jumps to child_alu.sv port `op_a`.
    let op_a_line = top_src
        .lines()
        .position(|l| l.contains(".op_a(in_a)"))
        .expect("find .op_a") as u32
        + 1;
    let op_a_col = top_src
        .lines()
        .nth((op_a_line - 1) as usize)
        .unwrap()
        .find("op_a")
        .unwrap() as u32
        + 1;
    let defs = goto_definition(&index, &top_path, &top_src, op_a_line, op_a_col);
    assert_eq!(defs.len(), 1);
    assert!(defs[0].span.file.ends_with("child_alu.sv"));

    // 2. Go to definition on `my_pkg::DATA_W` -> jumps to my_pkg.sv.
    let pkg_line = top_src
        .lines()
        .position(|l| l.contains("my_pkg::DATA_W"))
        .expect("find pkg ref") as u32
        + 1;
    let pkg_col = top_src
        .lines()
        .nth((pkg_line - 1) as usize)
        .unwrap()
        .find("DATA_W")
        .unwrap() as u32
        + 1;
    let pkg_defs = goto_definition(&index, &top_path, &top_src, pkg_line, pkg_col);
    assert_eq!(pkg_defs.len(), 1);
    assert!(pkg_defs[0].span.file.ends_with("my_pkg.sv"));
    let _ = pkg_path;

    // 3. Synchronized port rename: renaming `op_a` in child_alu updates BOTH child_alu.sv AND `.op_a` in top_core.sv!
    let child_op_a_line = child_src
        .lines()
        .position(|l| l.contains("input  word_t op_a"))
        .expect("find op_a decl") as u32
        + 1;
    let child_op_a_col = child_src
        .lines()
        .nth((child_op_a_line - 1) as usize)
        .unwrap()
        .find("op_a")
        .unwrap() as u32
        + 1;

    let refs = find_references(
        &index,
        &child_path,
        &child_src,
        child_op_a_line,
        child_op_a_col,
        true,
    );
    assert!(refs.iter().any(|r| r.span.file.ends_with("child_alu.sv")));
    assert!(refs.iter().any(|r| r.span.file.ends_with("top_core.sv")));

    let rename_edit = rename_symbol(
        &index,
        &child_path,
        &child_src,
        child_op_a_line,
        child_op_a_col,
        "operand_a",
    )
    .expect("rename port");
    assert!(
        rename_edit
            .changes
            .keys()
            .any(|k| k.ends_with("child_alu.sv")),
        "rename must touch child_alu.sv: {:?}",
        rename_edit.changes
    );
    assert!(
        rename_edit
            .changes
            .keys()
            .any(|k| k.ends_with("top_core.sv")),
        "rename must synchronize .op_a binding in top_core.sv: {:?}",
        rename_edit.changes
    );

    // 4. EDA-enhanced hover on `clk_i` shows width, clock role, and topology.
    let clk_line = child_src
        .lines()
        .position(|l| l.contains("input  logic  clk_i"))
        .expect("find clk_i") as u32
        + 1;
    let clk_col = child_src
        .lines()
        .nth((clk_line - 1) as usize)
        .unwrap()
        .find("clk_i")
        .unwrap() as u32
        + 1;
    let hover = hover_at(&index, &child_path, &child_src, clk_line, clk_col).expect("hover info");
    assert!(hover.markdown.contains("1-bit"));
    assert!(hover.markdown.contains("Clock"));
    assert!(hover.markdown.contains("Topology"));

    // 5. Document symbols, workspace symbols, and inlay hints.
    let doc_syms = document_symbols(&index, &child_path);
    assert!(doc_syms.iter().any(|s| s.name == "sum_o"));
    let ws_syms = workspace_symbols(&index, "DATA_W");
    assert!(
        ws_syms
            .iter()
            .any(|s| s.name == "DATA_W" && s.container == "my_pkg")
    );
    let hints = inlay_hints(&index, &child_path, 1, 20);
    assert!(hints.iter().any(|h| h.label.contains("[7:0]")));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fault_tolerant_completion_works_under_5ms_on_broken_half_typed_syntax() {
    let (dir, _pkg, _child, top_path, mut db) = setup_multi_module_workspace("completion");
    let open = BTreeMap::new();
    let index = SymbolIndex::build_from_db(&mut db, &open).expect("build index");

    // Deliberately broken, unclosed instantiation mid-typing!
    let broken_buf = r#"import my_pkg::*;
module top_core (
    input  logic  clk_i,
    input  word_t in_a,
    input  word_t in_b,
    output word_t out_sum
);
    child_alu u_alu (
        .clk_i(clk_i),
        .op_a(in_a),
        .
"#;
    let cursor_line = broken_buf.lines().count() as u32;
    let cursor_col = broken_buf.lines().last().unwrap().len() as u32 + 1;

    let start = Instant::now();
    let items = complete_at(&index, &top_path, broken_buf, cursor_line, cursor_col);
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;

    assert!(
        elapsed_ms < 5.0,
        "fault-tolerant completion must stay under 5ms, took {elapsed_ms:.3}ms"
    );
    let labels: Vec<&str> = items.iter().map(|i| i.label.as_str()).collect();
    // Already-connected ports (`clk_i`, `op_a`) filtered out; remaining ports (`op_b`, `sum_o`) suggested!
    assert!(labels.contains(&"op_b"), "expected op_b in {labels:?}");
    assert!(labels.contains(&"sum_o"), "expected sum_o in {labels:?}");
    assert!(!labels.contains(&"clk_i"));
    assert!(!labels.contains(&"op_a"));
    assert!(items.iter().all(|i| i.kind == CompletionKind::Port));

    // Also test `my_pkg::` completion mid-typing.
    let pkg_broken = "module m; logic [7:0] x = my_pkg::D";
    let pkg_items = complete_at(
        &index,
        &top_path,
        pkg_broken,
        1,
        pkg_broken.len() as u32 + 1,
    );
    assert!(pkg_items.iter().any(|i| i.label == "DATA_W"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn code_actions_expose_quick_fix_and_waiver_snippet() {
    let dir = temp_dir("code_actions");
    let sv_path = dir.join("casex_mod.sv");
    let sv = "module casex_mod(input logic [1:0] s, output logic y);\n    always_comb begin\n        casex (s)\n            2'b01: y = 1'b1;\n            default: y = 1'b0;\n        endcase\n    end\nendmodule\n";
    fs::write(&sv_path, sv).expect("write sv");
    let engine = RuleEngine::new(PolicyConfig::default());
    let findings = engine.evaluate_file_tier0(&sv_path.to_string_lossy(), sv);
    let actions = code_actions_for_range(&findings, &sv_path, 3, 3);
    assert!(
        actions
            .iter()
            .any(|a| a.kind == "quickfix" && a.edit.is_some())
    );
    assert!(
        actions
            .iter()
            .any(|a| a.kind == "quickfix.waiver" && a.waiver_snippet.is_some())
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn external_formatter_handles_missing_ok_epipe_and_timeout_gracefully() {
    let dir = temp_dir("formatter");

    // 1. Missing optional formatter -> Unavailable (graceful degradation, never error/panic).
    let missing_status = discover_formatter_with_inputs(None, None, Some(&dir), None, None, None);
    assert!(!missing_status.available);
    assert_eq!(missing_status.source, ToolchainSource::Missing);
    let outcome = format_document_with_status(
        "a.sv",
        "module a; endmodule\n",
        &missing_status,
        &FormatterConfig::default(),
    );
    assert!(matches!(outcome, FormatOutcome::Unavailable(_)));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        // 2. Working mock formatter -> returns replacement TextEdit.
        let ok_bin = dir.join("mock_fmt_ok.sh");
        fs::write(
            &ok_bin,
            "#!/bin/sh\ncat >/dev/null\necho 'module a; // formatted'\necho 'endmodule'\n",
        )
        .expect("write ok_bin");
        fs::set_permissions(&ok_bin, fs::Permissions::from_mode(0o755)).expect("chmod");
        let ok_cfg = FormatterConfig {
            explicit_bin: Some(ok_bin.clone()),
            timeout: Duration::from_secs(2),
            ..FormatterConfig::default()
        };
        let ok_status = discover_formatter_with_inputs(Some(&ok_bin), None, None, None, None, None);
        assert!(ok_status.available);
        assert_eq!(ok_status.source, ToolchainSource::Explicit);
        match format_document_with_status("a.sv", "module a; endmodule\n", &ok_status, &ok_cfg) {
            FormatOutcome::Formatted(edits) => {
                assert_eq!(edits.len(), 1);
                assert!(edits[0].replacement.contains("// formatted"));
            }
            other => panic!("expected Formatted, got {other:?}"),
        }

        // 3. Crashing / EPIPE formatter (exits immediately without reading stdin) -> Degraded, no panic!
        let epipe_bin = dir.join("mock_fmt_epipe.sh");
        fs::write(&epipe_bin, "#!/bin/sh\nexit 1\n").expect("write epipe_bin");
        fs::set_permissions(&epipe_bin, fs::Permissions::from_mode(0o755)).expect("chmod");
        let epipe_status =
            discover_formatter_with_inputs(Some(&epipe_bin), None, None, None, None, None);
        let big_payload =
            "module m;\n".to_string() + &"  // padding line\n".repeat(20_000) + "endmodule\n";
        let epipe_out = format_document_with_status(
            "m.sv",
            &big_payload,
            &epipe_status,
            &FormatterConfig::default(),
        );
        assert!(
            matches!(epipe_out, FormatOutcome::Degraded(_)),
            "expected Degraded on broken pipe / crash, got {epipe_out:?}"
        );

        // 4. Hanging formatter -> cleanly terminated after timeout -> Degraded, no hang!
        let hang_bin = dir.join("mock_fmt_hang.sh");
        fs::write(&hang_bin, "#!/bin/sh\nexec sleep 30\n").expect("write hang_bin");
        fs::set_permissions(&hang_bin, fs::Permissions::from_mode(0o755)).expect("chmod");
        let hang_cfg = FormatterConfig {
            explicit_bin: Some(hang_bin.clone()),
            timeout: Duration::from_millis(120),
            ..FormatterConfig::default()
        };
        let hang_status =
            discover_formatter_with_inputs(Some(&hang_bin), None, None, None, None, None);
        let t0 = Instant::now();
        let hang_out =
            format_document_with_status("a.sv", "module a; endmodule\n", &hang_status, &hang_cfg);
        assert!(
            matches!(hang_out, FormatOutcome::Degraded(ref msg) if msg.contains("timed out")),
            "expected timeout Degraded, got {hang_out:?}"
        );
        assert!(t0.elapsed() < Duration::from_secs(2));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn changed_rhs_ranges_and_header_references_match_rebuilt_index() {
    let dir = temp_dir("leaf_rewire");
    let path = dir.join("leaf.sv");
    fs::write(dir.join("inputs.svh"), "wire from_header = b;\n").unwrap();
    let text = |header: bool, rhs: &str| {
        format!(
            "module leaf(input logic a,b,output logic y);\n{}wire x = {rhs};\nassign y = x;\nendmodule\n",
            if header {
                "`include \"inputs.svh\"\n"
            } else {
                ""
            }
        )
    };
    fs::write(&path, text(false, "a & b")).unwrap();
    let cfg = DbConfig {
        root_dir: dir.clone(),
        cache_dir: dir.join("cache"),
        source_files: vec![path.clone()],
        include_dirs: vec![dir.clone()],
        ..Default::default()
    };
    let (mut db, _) = VeriCoreDb::build_cold(cfg).unwrap();
    let mut index = SymbolIndex::build_from_db(&mut db, &BTreeMap::new()).unwrap();
    for (header, rhs) in [
        (false, "a   | a"),
        (false, "b"),
        (true, "from_header"),
        (true, "from_header ^ a"),
        (false, "b & a"),
    ] {
        let source = text(header, rhs);
        let report = db.apply_buffer_edit(&path, &source).unwrap();
        index
            .update_modules_from_db(&mut db, &path, &source, &report.reelaborated_modules)
            .unwrap();
        let rebuilt =
            SymbolIndex::build_from_db(&mut db, &BTreeMap::from([(path.clone(), source)])).unwrap();
        assert_eq!(index.irs, rebuilt.irs);
        assert_eq!(index.symbols, rebuilt.symbols);
        assert_eq!(index.file_symbols, rebuilt.file_symbols);
        assert_eq!(index.file_refs, rebuilt.file_refs);
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn leaf_splices_match_fresh_index_for_paste_reorder_and_undo() {
    let root = temp_dir("leaf_splice");
    let path = root.join("leaf.sv");
    let source = |ports: &str, middle: &str, rhs: &str| {
        format!(
            "module leaf({ports}, output logic y);\nwire x = a;\n{middle}wire tail = {rhs};\nassign y = tail;\nendmodule\n"
        )
    };
    let ports = "input logic a, b";
    let original = source(ports, "", "x ^ b");
    let mut block = "wire head = x & b;\n".to_owned();
    for i in 0..300 {
        block.push_str(&format!("wire extra_{i} = head ^ x;\n"));
    }
    let paste = source(ports, &block, "extra_298 | extra_299");
    fs::write(&path, &original).unwrap();
    let (mut db, _) = VeriCoreDb::build_cold(DbConfig {
        root_dir: root.clone(),
        cache_dir: root.join("cache"),
        source_files: vec![path.clone()],
        ..Default::default()
    })
    .unwrap();
    let mut index = SymbolIndex::build_from_db(&mut db, &BTreeMap::new()).unwrap();
    for text in [
        paste.clone(),
        original.clone(),
        paste
            .replace("extra_298", "swapped")
            .replace("extra_299", "extra_298")
            .replace("swapped", "extra_299"),
        source(
            "input bit b, input logic a",
            "wire signed [3:0] wider = {4{x}};\n",
            "wider[0]",
        ),
        source(ports, "wire head = x;\n", "head"),
        original,
    ] {
        let edit = db.apply_buffer_edit(&path, &text).unwrap();
        index
            .update_modules_from_db(&mut db, &path, &text, &edit.reelaborated_modules)
            .unwrap();
        let cold =
            SymbolIndex::build_from_db(&mut db, &BTreeMap::from([(path.clone(), text)])).unwrap();
        assert_eq!(index.module_spans, cold.module_spans);
        assert_eq!(index.ilms, cold.ilms);
        assert!(index.irs == cold.irs);
        assert!(index.symbols == cold.symbols);
        assert!(index.file_symbols == cold.file_symbols);
        assert!(index.file_refs == cold.file_refs);
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn verified_prefix_and_suffix_edits_keep_port_counts_and_hover_in_sync() {
    let root = temp_dir("leaf_counts");
    let path = root.join("leaf.sv");
    for (case, newline) in ["\n", "\r\n"].into_iter().enumerate() {
        let source = format!(
            "module leaf(\ninput logic a, b,\noutput logic y\n)\n;\nwire x = a;\nwire z = x ^ b;\nwire tail = z ^ a;\nassign y = tail;\n{}\nendmodule\n",
            " ".repeat(64 * 1024)
        );
        // The prefix gains two reads of a while the suffix loses one.
        let paste = source
            .replace("wire x", "wire extra = a & a;\nwire x")
            .replace("z ^ a", "z ^ b");
        let original = source.replace('\n', newline);
        fs::write(&path, &original).unwrap();
        let (mut db, _) = VeriCoreDb::build_cold(DbConfig {
            root_dir: root.clone(),
            cache_dir: root.join(format!("cache{case}")),
            source_files: vec![path.clone()],
            ..Default::default()
        })
        .unwrap();
        let mut index = SymbolIndex::build_from_db(&mut db, &BTreeMap::new()).unwrap();
        for (text, reads) in [(paste.replace('\n', newline), 3), (original, 2)] {
            let edit = db.prepare_leaf_edit(&path, &text).expect("verified leaf");
            assert!(edit.prefix_shift().is_some());
            assert_eq!(edit.references().count(), 1);
            assert!(!edit.preview().contains('\r'));
            db.accept_leaf_edit(&path, &text, &edit, false)
                .unwrap()
                .unwrap();
            index
                .file_texts
                .insert(edit.file().to_owned(), text.clone());
            assert!(index.update_leaf(&edit));
            let port = &index.symbols[&("leaf".into(), "a".into())];
            assert_eq!((port.driver_count, port.load_count), (0, reads));
            let hover = hover_at(&index, &path, &text, 2, 13).unwrap();
            assert!(
                hover
                    .markdown
                    .contains(&format!("`0` driver(s), `{reads}` load(s)"))
            );
            let rebuilt =
                SymbolIndex::build_from_db(&mut db, &BTreeMap::from([(path.clone(), text)]))
                    .unwrap();
            assert_eq!(index.symbols, rebuilt.symbols);
            assert_eq!(index.file_symbols, rebuilt.file_symbols);
            assert_eq!(index.file_refs, rebuilt.file_refs);
        }
    }
    fs::remove_dir_all(root).unwrap();
}
