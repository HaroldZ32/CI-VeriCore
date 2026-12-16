#![forbid(unsafe_code)]

use serde_json::{Value, json};
use std::env;
use std::fs;
use std::io::{BufReader, BufWriter};
use std::net::{TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Instant;
use vericore_rpc::{
    ServerConfig, ServerHandle, path_to_uri, read_frame, serve_stream, write_frame,
};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = env::temp_dir().join(format!(
        "vericore_rpc_{label}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn unified_lsp_and_vericore_rpc_end_to_end_over_tcp_and_unix_socket() {
    let dir = temp_dir("e2e");
    let child_path = dir.join("alu.sv");
    let top_path = dir.join("top.sv");
    let waiver_path = dir.join("waivers.vcw.toml");
    let sarif_path = dir.join("report.sarif.json");

    fs::write(
        &child_path,
        r#"module alu (
    input  logic [7:0] a,
    output logic [3:0] y
);
    assign y = a;
endmodule
"#,
    )
    .expect("write alu");

    fs::write(
        &top_path,
        r#"module top (
    input  logic [7:0] din,
    output logic [3:0] dout
);
    alu u_alu (
        .a(din),
        .y(dout)
    );
endmodule
"#,
    )
    .expect("write top");

    let server = ServerHandle::spawn(ServerConfig::default()).expect("spawn server");

    // Bind an ephemeral loopback TCP port (verifies remote/SSH-tunnel transport!).
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind tcp");
    let addr = listener.local_addr().expect("local addr");
    let srv_bg = server.clone();
    let tcp_thread = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept client");
        let reader = stream.try_clone().expect("clone stream");
        serve_stream(reader, stream, srv_bg).expect("serve tcp");
    });

    let client = TcpStream::connect(addr).expect("connect tcp");
    let mut reader = BufReader::new(client.try_clone().expect("clone client"));
    let mut writer = BufWriter::new(client);

    let send_req = |w: &mut BufWriter<TcpStream>,
                    r: &mut BufReader<TcpStream>,
                    id: u64,
                    method: &str,
                    params: Value|
     -> Value {
        write_frame(
            w,
            &json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }),
        )
        .expect("write req");
        loop {
            let msg = read_frame(r).expect("read resp").expect("eof");
            if msg.get("id").and_then(Value::as_u64) == Some(id) {
                return msg;
            }
        }
    };

    // 1. LSP initialize
    let init_resp = send_req(
        &mut writer,
        &mut reader,
        1,
        "initialize",
        json!({ "rootUri": path_to_uri(&dir) }),
    );
    assert!(init_resp["result"]["capabilities"]["definitionProvider"] == true);

    // 2. Configure workspace & build index
    let cfg_resp = send_req(
        &mut writer,
        &mut reader,
        2,
        "vericore/workspace/configure",
        json!({
            "root_dir": dir.to_string_lossy(),
            "cache_dir": dir.join(".cache").to_string_lossy(),
            "source_files": [child_path.to_string_lossy(), top_path.to_string_lossy()],
            "waiver_path": waiver_path.to_string_lossy(),
        }),
    );
    assert_eq!(cfg_resp["result"]["ok"], true);

    let idx_resp = send_req(
        &mut writer,
        &mut reader,
        3,
        "vericore/workspace/buildIndex",
        json!({}),
    );
    assert_eq!(idx_resp["result"]["total_modules"], 2);
    assert!(idx_resp["result"]["active_findings"].as_u64().unwrap() >= 1);

    // 3. Query diagnostics & add object-anchored waiver -> active findings drop!
    let diags_resp = send_req(
        &mut writer,
        &mut reader,
        4,
        "vericore/analysis/getDiagnostics",
        json!({ "rule_id": "VC-L2-WIDTH-TRUNC" }),
    );
    let items = diags_resp["result"]["items"].as_array().expect("items");
    assert_eq!(items.len(), 1);
    let fp = items[0]["finding"]["ast_fingerprint"]
        .as_str()
        .expect("fp")
        .to_string();
    let hier = items[0]["finding"]["hier_path"]
        .as_str()
        .expect("hier")
        .to_string();

    let add_w_resp = send_req(
        &mut writer,
        &mut reader,
        5,
        "vericore/waiver/add",
        json!({
            "id": "WVR-RPC-1",
            "rule_id": "VC-L2-WIDTH-TRUNC",
            "hier_path": hier,
            "ast_fingerprint": fp,
            "author": "rpc-test",
            "reason": "Verified truncation"
        }),
    );
    assert_eq!(add_w_resp["result"]["waived_findings"], 1);
    assert!(waiver_path.exists());

    // 4. Export SARIF 2.1.0 & check toolchainStatus (missing optional tools != error)
    let sarif_resp = send_req(
        &mut writer,
        &mut reader,
        6,
        "vericore/analysis/exportSarif",
        json!({ "output_path": sarif_path.to_string_lossy() }),
    );
    assert_eq!(sarif_resp["result"]["ok"], true);
    let sarif_json: Value =
        serde_json::from_str(&fs::read_to_string(&sarif_path).expect("read sarif"))
            .expect("parse sarif");
    assert_eq!(sarif_json["version"], "2.1.0");

    let tc_resp = send_req(
        &mut writer,
        &mut reader,
        7,
        "vericore/workspace/toolchainStatus",
        json!({}),
    );
    assert_eq!(tc_resp["result"]["tools"].as_array().unwrap().len(), 3);

    // 5. Incremental didOpen + didChange (introducing casex) -> pushes publishDiagnostics!
    let top_uri = path_to_uri(&top_path);
    let alu_uri = path_to_uri(&child_path);
    let edited_alu = "module alu (\n    input  logic [7:0] a,\n    output logic [3:0] y\n);\n    assign y = a[3:0];\nendmodule\n";
    let t0 = Instant::now();
    write_frame(
        &mut writer,
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didChange",
            "params": {
                "textDocument": { "uri": alu_uri, "version": 2 },
                "contentChanges": [{ "text": edited_alu }]
            }
        }),
    )
    .expect("send didChange");

    // Read pushed publishDiagnostics notification.
    let mut got_pub = false;
    for _ in 0..4 {
        let msg = read_frame(&mut reader).expect("read notif").expect("eof");
        if msg.get("method").and_then(Value::as_str) == Some("textDocument/publishDiagnostics") {
            got_pub = true;
            break;
        }
    }
    assert!(got_pub);
    assert!(t0.elapsed().as_millis() < 300);

    // 6. Standard LSP definition + completion + hierarchy tree
    let def_resp = send_req(
        &mut writer,
        &mut reader,
        8,
        "textDocument/definition",
        json!({
            "textDocument": { "uri": top_uri },
            "position": { "line": 5, "character": 9 }
        }),
    );
    assert!(
        def_resp["result"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["uri"].as_str().unwrap().ends_with("alu.sv"))
    );

    let tree_resp = send_req(
        &mut writer,
        &mut reader,
        9,
        "vericore/hierarchy/getTree",
        json!({}),
    );
    assert_eq!(tree_resp["result"]["modules"].as_array().unwrap().len(), 2);

    let ilm_resp = send_req(
        &mut writer,
        &mut reader,
        10,
        "vericore/hierarchy/getIlmSummary",
        json!({ "module": "alu" }),
    );
    assert_eq!(ilm_resp["result"]["module_name"], "alu");

    let comp_resp = send_req(
        &mut writer,
        &mut reader,
        11,
        "textDocument/completion",
        json!({
            "textDocument": { "uri": top_uri },
            "position": { "line": 5, "character": 9 }
        }),
    );
    assert!(comp_resp["result"]["items"].is_array());

    // Formatting with no external formatter configured must degrade gracefully to [] (no error).
    let fmt_resp = send_req(
        &mut writer,
        &mut reader,
        12,
        "textDocument/formatting",
        json!({ "textDocument": { "uri": top_uri } }),
    );
    assert!(fmt_resp["result"].is_array());

    // M2 RPC extensions: compileLibdb, getRootCauseClusters, getConeOfInfluence, resolveSymbol.
    let tmp_lib = dir.join("mini.lib");
    let tmp_libdb = dir.join("mini.libdb");
    fs::write(
        &tmp_lib,
        "library (mini) { cell (INV1) { pin (A) { direction : input; } pin (ZN) { direction : output; function : \"!A\"; } } }\n",
    )
    .expect("write tmp lib");
    let lib_resp = send_req(
        &mut writer,
        &mut reader,
        13,
        "vericore/workspace/compileLibdb",
        json!({
            "lib_files": [tmp_lib.to_string_lossy()],
            "output_path": tmp_libdb.to_string_lossy(),
        }),
    );
    assert_eq!(lib_resp["result"]["ok"], true);
    assert_eq!(lib_resp["result"]["stats"]["cells"], 1);
    assert!(tmp_libdb.exists());

    let rca_resp = send_req(
        &mut writer,
        &mut reader,
        14,
        "vericore/analysis/getRootCauseClusters",
        json!({}),
    );
    assert!(rca_resp["result"]["clusters"].is_array());

    let cone_resp = send_req(
        &mut writer,
        &mut reader,
        15,
        "vericore/analysis/getConeOfInfluence",
        json!({ "hier_path": "top.dout", "direction": "fanin", "max_depth": 4 }),
    );
    assert!(!cone_resp["result"]["nodes"].as_array().unwrap().is_empty());

    let sym_resp = send_req(
        &mut writer,
        &mut reader,
        16,
        "vericore/hierarchy/resolveSymbol",
        json!({ "hier_path": "top.dout" }),
    );
    assert_eq!(sym_resp["result"]["hier_path"], "top.dout");

    // 7. Clean shutdown + exit
    let _ = send_req(&mut writer, &mut reader, 17, "shutdown", Value::Null);
    write_frame(&mut writer, &json!({ "jsonrpc": "2.0", "method": "exit" })).expect("exit");
    tcp_thread.join().expect("tcp thread join");

    // 8. Verify Unix Domain Socket transport shares the SAME hot server state!
    #[cfg(unix)]
    {
        let sock_path = dir.join("vericore.sock");
        let ulistener = UnixListener::bind(&sock_path).expect("bind unix");
        let srv_u = server.clone();
        let u_thread = thread::spawn(move || {
            let (ustream, _) = ulistener.accept().expect("accept unix");
            let ureader = ustream.try_clone().expect("clone unix");
            serve_stream(ureader, ustream, srv_u).expect("serve unix");
        });

        let uclient = UnixStream::connect(&sock_path).expect("connect unix");
        let mut ur = BufReader::new(uclient.try_clone().expect("clone uclient"));
        let mut uw = BufWriter::new(uclient);

        write_frame(
            &mut uw,
            &json!({ "jsonrpc": "2.0", "id": 100, "method": "vericore/waiver/audit", "params": {} }),
        )
        .expect("write unix audit");
        let audit_resp = read_frame(&mut ur).expect("read audit").expect("eof");
        // After editing alu.sv to fix truncation, WVR-RPC-1 must now be reported as stale!
        assert_eq!(
            audit_resp["result"]["stale_waivers"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        write_frame(&mut uw, &json!({ "jsonrpc": "2.0", "method": "exit" })).expect("unix exit");
        u_thread.join().expect("unix thread join");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hierarchy_counts_and_diagnostic_pages_follow_waiver_changes() {
    let dir = temp_dir("rpc_pages");
    let mut files = Vec::new();
    for module in ["alu", "alu2", "alu3"] {
        let path = dir.join(format!("{module}.sv"));
        fs::write(
            &path,
            format!("module {module}(input logic [7:0] a, output logic [3:0] y);\nassign y = a;\nendmodule\n"),
        )
        .unwrap();
        files.push(path);
    }
    let mut server = vericore_rpc::VeriCoreServer::new(ServerConfig {
        root_dir: Some(dir.clone()),
        source_files: files,
        ..ServerConfig::default()
    });
    server.build_index().unwrap();
    let mut call = |method: &str, params: Value| {
        let (mut replies, _) = server.handle_message(json!({
            "jsonrpc": "2.0", "id": 1, "method": method, "params": params,
        }));
        assert!(replies[0].get("error").is_none(), "{replies:?}");
        replies[0]["result"].take()
    };
    let tree = "vericore/hierarchy/getTree";
    let diagnostics = "vericore/analysis/getDiagnostics";
    let before = call(tree, json!({}));
    let modules = before["modules"].as_array().unwrap();
    assert_eq!(modules.len(), 3);
    assert_eq!(modules[0]["module"], "alu");
    assert_eq!(
        call(tree, json!({"module": "alu"}))["modules"],
        json!([modules[0]])
    );
    assert_eq!(call(tree, json!({"module": "al"}))["modules"], json!([]));

    let widths = json!({"rule_id": "VC-L2-WIDTH-TRUNC", "hier_prefix": "alu"});
    let all_widths = call(diagnostics, widths.clone());
    assert_eq!(all_widths["total"], 3);
    let first = &all_widths["items"][0]["finding"];
    let action_params = |name: &str| {
        json!({
            "textDocument":{"uri":path_to_uri(&dir.join(format!("{name}.sv")))},
            "range":{"start":{"line":0,"character":0},"end":{"line":2,"character":0}}
        })
    };
    let actions = "textDocument/codeAction";
    let fixes = call(actions, action_params("alu"));
    assert!(fixes.to_string().contains("VC-L2-WIDTH-TRUNC"));
    assert!(!fixes.to_string().contains("alu2"));
    let audit = call(
        "vericore/waiver/add",
        json!({
            "id": "ignore-first", "rule_id": first["rule_id"], "hier_path": first["hier_path"],
            "ast_fingerprint": first["ast_fingerprint"], "author": "test", "reason": "intentional",
        }),
    );
    assert_eq!(audit["waived_findings"], 1);
    assert!(
        !call(actions, action_params("alu"))
            .to_string()
            .contains("VC-L2-WIDTH-TRUNC")
    );
    assert!(
        call(actions, action_params("alu2"))
            .to_string()
            .contains("VC-L2-WIDTH-TRUNC")
    );
    let after = call(tree, json!({}));
    assert_eq!(
        after["modules"][0]["active_findings"].as_u64().unwrap() + 1,
        modules[0]["active_findings"].as_u64().unwrap()
    );
    assert_eq!(after["modules"][1], modules[1]);
    let all = call(diagnostics, json!({"include_waived": true}));
    let active: Vec<_> = all["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["waived_by"].is_null())
        .collect();
    assert_eq!(active.len() + 1, all["total"]);
    assert_eq!(
        after["modules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["active_findings"].as_u64().unwrap())
            .sum::<u64>(),
        active.len() as u64
    );
    let page = call(diagnostics, json!({"offset": 1, "limit": 1}));
    assert_eq!(page["total"], active.len());
    assert_eq!(page["items"], json!([active[1]]));
    let mut query = widths;
    query["offset"] = json!(1);
    query["limit"] = json!(1);
    let filtered = call(diagnostics, query);
    assert_eq!(filtered["total"], 2);
    assert_eq!(filtered["items"], json!([all_widths["items"][2]]));
    for params in [json!({"limit": 0}), json!({"offset": u64::MAX})] {
        let empty = call(diagnostics, params);
        assert_eq!(empty["total"], active.len());
        assert_eq!(empty["items"], json!([]));
    }
    call("vericore/waiver/remove", json!({"id": "ignore-first"}));
    assert_eq!(call(actions, action_params("alu")), fixes);
    assert_eq!(call(tree, json!({})), before);
    assert_eq!(call(diagnostics, json!({}))["total"], all["total"]);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn tier1_did_change_updates_l1_l2_fast_and_did_save_refreshes_l3() {
    let dir = temp_dir("tier1_save");
    let child_path = dir.join("leaf.sv");
    let top_path = dir.join("top.sv");

    fs::write(
        &child_path,
        r#"module leaf (
    input  logic [7:0] a,
    output logic [3:0] y
);
    assign y = a[3:0];
endmodule
"#,
    )
    .expect("write leaf");
    fs::write(
        &top_path,
        r#"module top (
    input  logic [7:0] din,
    output logic [3:0] dout
);
    leaf u_leaf (.a(din), .y(dout));
endmodule
"#,
    )
    .expect("write top");

    let mut srv = vericore_rpc::VeriCoreServer::new(ServerConfig {
        root_dir: Some(dir.clone()),
        cache_dir: Some(dir.join(".cache")),
        source_files: vec![child_path.clone(), top_path.clone()],
        ..ServerConfig::default()
    });
    let summary = srv.build_index().expect("build index");
    assert_eq!(summary["total_modules"], 2);

    // 1. Tier-1 body-only `didChange` (preserving `leaf` ILM feedthrough `a[3:0] -> y[3:0]`)
    //    introduces both an internal L2 width truncation AND an internal L3 comb loop.
    //    Fast Tier-1 `didChange` must immediately publish L2 truncation while deferring L3 rebuild.
    let edited = r#"module leaf (
    input  logic [7:0] a,
    output logic [3:0] y
);
    logic [3:0] trunc_w;
    logic loop_w;
    assign trunc_w = 8'hAA;
    assign loop_w = ~loop_w;
    assign y = a[3:0];
endmodule
"#;
    let leaf_uri = path_to_uri(&child_path);
    let (pub_msgs, _) = srv.handle_message(json!({
        "jsonrpc": "2.0",
        "method": "textDocument/didChange",
        "params": {
            "textDocument": { "uri": leaf_uri, "version": 2 },
            "contentChanges": [{ "text": edited }]
        }
    }));
    assert!(!pub_msgs.is_empty());
    let diags = pub_msgs[0]["params"]["diagnostics"]
        .as_array()
        .expect("diags");
    assert!(
        diags.iter().any(|d| d["code"] == "VC-L2-WIDTH-TRUNC"),
        "Tier-1 didChange must immediately update L2 diagnostics: {diags:?}"
    );
    assert!(
        !diags.iter().any(|d| d["code"] == "VC-L3-COMB-LOOP"),
        "Tier-1 didChange must defer full L3 DesignGraph rebuild until didSave"
    );

    // 2. `didSave` refreshes full L3 `DesignGraph` so `VC-L3-COMB-LOOP` now appears!
    let (save_msgs, _) = srv.handle_message(json!({
        "jsonrpc": "2.0",
        "method": "textDocument/didSave",
        "params": {
            "textDocument": { "uri": leaf_uri },
            "text": edited
        }
    }));
    let save_diags = save_msgs[0]["params"]["diagnostics"]
        .as_array()
        .expect("save diags");
    assert!(
        save_diags.iter().any(|d| d["code"] == "VC-L3-COMB-LOOP"),
        "didSave must rebuild L3 DesignGraph and publish VC-L3-COMB-LOOP: {save_diags:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn formal_rpc_async_dispatch_and_toolchain_status() {
    let dir = temp_dir("formal_rpc");
    let dut_path = dir.join("oob_dut.sv");
    let vcd_dir = dir.join("vcd");

    fs::write(
        &dut_path,
        r#"module oob_dut (
    input  logic       clk,
    input  logic       rst_n,
    input  logic [3:0] idx,
    output logic [7:0] out_q
);
    logic [7:0] mem [0:5];
    assign out_q = mem[idx];
endmodule
"#,
    )
    .expect("write dut");

    let fake_yosys = dir.join("yosys");
    fs::write(
        &fake_yosys,
        "#!/bin/sh\ncase \"$*\" in\n  *-s*)\n    cat << 'EOF' > model.btor2\n1 sort bitvec 1\n2 sort bitvec 4\n3 input 1 clk\n4 input 1 rst_n\n5 input 2 idx\nEOF\n    exit 0\n    ;;\n  *)\n    exit 1\n    ;;\nesac\n",
    )
    .expect("write fake yosys");
    let fake_ric3 = dir.join("rIC3");
    fs::write(
        &fake_ric3,
        "#!/bin/sh\ncat << 'EOF'\nsat\nb0\n@0\n0 0 clk\n1 0 rst_n\n2 0000 idx\n@1\n0 1 clk\n1 1 rst_n\n2 1011 idx\n.\nEOF\nexit 0\n",
    )
    .expect("write fake ric3");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in [&fake_yosys, &fake_ric3] {
            let mut perms = fs::metadata(p).expect("meta").permissions();
            perms.set_mode(0o755);
            fs::set_permissions(p, perms).expect("chmod");
        }
    }

    let mut srv = vericore_rpc::VeriCoreServer::new(ServerConfig::default());

    // 1. Configure workspace + explicit formal tools.
    let (cfg_resp, _) = srv.handle_message(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "vericore/workspace/configure",
        "params": {
            "root_dir": dir.to_string_lossy(),
            "cache_dir": dir.join(".cache").to_string_lossy(),
            "source_files": [dut_path.to_string_lossy()],
            "yosys_bin": fake_yosys.to_string_lossy(),
            "formal_solver_bin": fake_ric3.to_string_lossy(),
            "formal_max_depth": 12,
            "formal_artifact_dir": vcd_dir.to_string_lossy()
        }
    }));
    assert_eq!(cfg_resp[0]["result"]["ok"], true);

    // 2. Build index & verify live `toolchainStatus` reports `formal_worker` available.
    let (idx_resp, _) = srv.handle_message(json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "vericore/workspace/buildIndex",
        "params": {}
    }));
    assert_eq!(idx_resp[0]["result"]["total_modules"], 1);

    let (tc_resp, _) = srv.handle_message(json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "vericore/workspace/toolchainStatus",
        "params": {}
    }));
    let tools = tc_resp[0]["result"]["tools"].as_array().expect("tools");
    assert_eq!(tools.len(), 3);
    assert_eq!(tools[1]["tool"], "formal_worker");
    assert_eq!(tools[1]["available"], true);
    assert_eq!(tools[1]["source"], "explicit");

    // 3. Asynchronous background dispatch via `vericore/analysis/runFormal`.
    let (submit_resp, _) = srv.handle_message(json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "vericore/analysis/runFormal",
        "params": { "module": "oob_dut" }
    }));
    let job_id = submit_resp[0]["result"]["job_id"]
        .as_str()
        .expect("job_id")
        .to_string();

    // Poll until background formal job finishes cleanly with VC-L4-DYNAMIC-OOB + VCD artifact.
    let mut final_snap = Value::Null;
    for _ in 0..80 {
        let (poll_resp, _) = srv.handle_message(json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "vericore/analysis/runFormal",
            "params": { "job_id": job_id }
        }));
        let state = poll_resp[0]["result"]["state"].as_str().unwrap_or("");
        if state == "completed" {
            final_snap = poll_resp[0]["result"].clone();
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    assert_eq!(final_snap["state"], "completed");
    let findings = final_snap["report"]["findings"]
        .as_array()
        .expect("findings");
    assert!(
        findings.iter().any(|f| f["rule_id"] == "VC-L4-DYNAMIC-OOB"),
        "expected VC-L4-DYNAMIC-OOB in RPC formal report: {final_snap}"
    );
    let vcd_p = PathBuf::from(
        final_snap["report"]["vcd_artifacts"][0]["vcd_path"]
            .as_str()
            .expect("vcd_path"),
    );
    assert!(vcd_p.is_file());

    // 4. `list_jobs: true` lists the completed job.
    let (list_resp, _) = srv.handle_message(json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "vericore/analysis/runFormal",
        "params": { "list_jobs": true }
    }));
    assert_eq!(list_resp[0]["result"]["total"], 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn m4_rpc_export_ilm_vcilm_load_and_vhdl_toolchain_status() {
    use vericore_rpc::VeriCoreServer;

    let dir = temp_dir("rpc_m4_vcilm_vhdl");
    let fix = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/m4-vcilm-vhdl");
    let vcilm_path = dir.join("subsys_top.vcilm");

    // 1. Server A: configure & index subsystem, then export `.vcilm` via `vericore/workspace/exportIlm`.
    let mut sub_srv = VeriCoreServer::default();
    let (cfg_a, _) = sub_srv.handle_message(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "vericore/workspace/configure",
        "params": {
            "filelist": fix.join("subsys/subsys.f").to_string_lossy(),
            "cache_dir": dir.join("cache_sub").to_string_lossy(),
            "waiver_path": fix.join("subsys/subsys.vcw.toml").to_string_lossy()
        }
    }));
    assert_eq!(cfg_a[0]["result"]["ok"], true);

    let (idx_a, _) = sub_srv.handle_message(json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "vericore/workspace/buildIndex",
        "params": {}
    }));
    assert_eq!(idx_a[0]["result"]["total_modules"], 2);

    let (exp_a, _) = sub_srv.handle_message(json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "vericore/workspace/exportIlm",
        "params": {
            "module": "subsys_top",
            "output_path": vcilm_path.to_string_lossy(),
            "include_waivers": true
        }
    }));
    assert_eq!(exp_a[0]["result"]["ok"], true);
    assert_eq!(exp_a[0]["result"]["abstracted_module_count"], 2);
    assert_eq!(exp_a[0]["result"]["embedded_waivers"], 1);
    assert!(vcilm_path.is_file());

    // 2. Server B: load `top_clean.f` (SV + VHDL) + `subsys_top.vcilm`, verify live `vhdl_detail`
    //    in `toolchainStatus` and `getIlmSummary` for both `.vcilm` and VHDL entities!
    let mut top_srv = VeriCoreServer::default();
    let (cfg_b, _) = top_srv.handle_message(json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "vericore/workspace/configure",
        "params": {
            "filelist": fix.join("top/top_clean.f").to_string_lossy(),
            "cache_dir": dir.join("cache_top").to_string_lossy(),
            "vcilm_files": [vcilm_path.to_string_lossy()]
        }
    }));
    assert_eq!(cfg_b[0]["result"]["ok"], true);

    let (idx_b, _) = top_srv.handle_message(json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "vericore/workspace/buildIndex",
        "params": {}
    }));
    // `top_clean` (SV) + `vhdl_filter` (VHDL full IR) = 2 elaborated modules; `subsys_top` comes from `.vcilm`.
    assert_eq!(idx_b[0]["result"]["total_modules"], 2);
    assert_eq!(idx_b[0]["result"]["abstracted_modules"], 1);
    assert_eq!(idx_b[0]["result"]["vhdl_entities"], 1);

    let (tc_b, _) = top_srv.handle_message(json!({
        "jsonrpc": "2.0",
        "id": 12,
        "method": "vericore/workspace/toolchainStatus",
        "params": {}
    }));
    assert_eq!(tc_b[0]["result"]["tools"].as_array().unwrap().len(), 3);
    assert_eq!(tc_b[0]["result"]["tools"][2]["tool"], "vhdl_worker");
    assert_eq!(
        tc_b[0]["result"]["vhdl_detail"]["builtin_interface_parser"],
        true
    );

    let (ilm_sub, _) = top_srv.handle_message(json!({
        "jsonrpc": "2.0",
        "id": 13,
        "method": "vericore/hierarchy/getIlmSummary",
        "params": { "module": "subsys_top" }
    }));
    assert_eq!(ilm_sub[0]["result"]["module_name"], "subsys_top");
    assert!(
        !ilm_sub[0]["result"]["feedthroughs"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let (ilm_vhdl, _) = top_srv.handle_message(json!({
        "jsonrpc": "2.0",
        "id": 14,
        "method": "vericore/hierarchy/getIlmSummary",
        "params": { "module": "vhdl_filter" }
    }));
    assert_eq!(ilm_vhdl[0]["result"]["module_name"], "vhdl_filter");
    assert!(
        !ilm_vhdl[0]["result"]["ports"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn skipped_source_warning_is_published_and_cleared_on_rebuild() {
    let dir = temp_dir("opaque_ip");
    let ip = dir.join("ip.v");
    let filelist = dir.join("chip.f");
    fs::write(&ip, [0xff, 0x00]).unwrap();
    fs::write(dir.join("top.sv"), "module top; ip u_ip(); endmodule\n").unwrap();
    fs::write(&filelist, "ip.v\ntop.sv\n").unwrap();
    let mut server = vericore_rpc::VeriCoreServer::new(ServerConfig {
        filelist: Some(filelist),
        ..ServerConfig::default()
    });
    for (modules, warnings) in [(1, 1), (2, 0)] {
        let (messages, _) = server.handle_message(json!({
            "jsonrpc": "2.0", "id": 1, "method": "vericore/workspace/buildIndex"
        }));
        assert_eq!(messages[0]["result"]["total_modules"], modules);
        let published = messages
            .iter()
            .find(|m| m["params"]["uri"] == path_to_uri(&ip))
            .unwrap();
        let diagnostics = published["params"]["diagnostics"].as_array().unwrap();
        assert_eq!(diagnostics.len(), warnings);
        if warnings > 0 {
            assert_eq!(diagnostics[0]["code"], "VC-L1-SOURCE-SKIPPED");
            assert_eq!(diagnostics[0]["severity"], 2);
        }
        let (results, _) = server.handle_message(json!({
            "jsonrpc": "2.0", "id": 2, "method": "vericore/analysis/getDiagnostics",
            "params": {"rule_id": "VC-L1-SOURCE-SKIPPED"}
        }));
        assert_eq!(results[0]["result"]["total"], warnings);
        fs::write(&ip, "module ip; endmodule\n").unwrap();
    }
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn editor_events_restore_skipped_ip_without_rebuilding_workspace() {
    let dir = temp_dir("restore_ip");
    let ip = dir.join("ip.v");
    let top = dir.join("top.sv");
    fs::write(&top, "module top; ip u_ip(); endmodule\n").unwrap();
    let uri = path_to_uri(&ip);
    let doc = json!({"uri": uri});
    let stub = "module ip; endmodule\n";
    for event in ["didOpen", "didChange", "didSave"] {
        fs::write(&ip, [0xff, 0x00]).unwrap();
        let mut server = vericore_rpc::VeriCoreServer::new(ServerConfig {
            root_dir: Some(dir.clone()),
            source_files: vec![ip.clone(), top.clone()],
            ..ServerConfig::default()
        });
        assert_eq!(server.build_index().unwrap()["total_modules"], 1);
        let params = match event {
            "didOpen" => json!({"textDocument": {"uri": uri, "text": stub}}),
            "didChange" => {
                server.handle_message(json!({
                    "jsonrpc": "2.0", "method": "textDocument/didOpen",
                    "params": {"textDocument": {"uri": uri, "text": "\0binary"}}
                }));
                json!({"textDocument": doc, "contentChanges": [{"text": stub}]})
            }
            _ => {
                fs::write(&ip, stub).unwrap();
                json!({"textDocument": doc})
            }
        };
        let (updates, _) = server.handle_message(json!({
            "jsonrpc": "2.0", "method": format!("textDocument/{event}"), "params": params
        }));
        for file in [&ip, &top] {
            assert!(
                updates
                    .iter()
                    .any(|m| m["params"]["uri"] == path_to_uri(file)
                        && m["params"]["diagnostics"] == json!([])),
                "{event}: {updates:?}"
            );
        }
        let (ilm, _) = server.handle_message(json!({
            "jsonrpc": "2.0", "id": 1, "method": "vericore/hierarchy/getIlmSummary",
            "params": {"module": "ip"}
        }));
        assert_eq!(ilm[0]["result"]["module_name"], "ip", "{event}");
        let (diags, _) = server.handle_message(json!({
            "jsonrpc": "2.0", "id": 2, "method": "vericore/analysis/getDiagnostics"
        }));
        assert_eq!(diags[0]["result"]["total"], 0, "{event}");
    }
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn multi_module_edits_preserve_sibling_diagnostics_and_flush_latest_version() {
    let dir = temp_dir("multi_edit");
    let path = dir.join("pipeline.sv");
    let uri = path_to_uri(&path);
    let clean = "module child(input logic a, output logic y);\nassign y = a;\nendmodule\n\
                 module parent(input logic b, output logic z);\nchild u(.a(b), .y(z));\nendmodule\n\
                 module sibling(input logic [7:0] d, output logic q);\nassign q = d;\nendmodule\n";
    fs::write(&path, clean).unwrap();
    let mut server = vericore_rpc::VeriCoreServer::new(ServerConfig {
        root_dir: Some(dir.clone()),
        source_files: vec![path.clone()],
        ..ServerConfig::default()
    });
    let broken = clean.replace("= a;", "= a");
    // Editors can open a dirty buffer before the workspace is built.
    let (open, _) = server.handle_message(json!({
        "method":"textDocument/didOpen",
        "params":{"textDocument":{"uri":uri, "version":1, "text":broken}}
    }));
    assert!(open[0].to_string().contains("expected ';'"));
    server.build_index().unwrap();
    let mut change = |version, text: &str, expected: Option<(&str, u64)>| {
        let sibling_line = text
            .lines()
            .position(|line| line == "assign q = d;")
            .unwrap();
        let (push, _) = server.handle_message(json!({
            "method":"textDocument/didChange",
            "params":{"textDocument":{"uri":uri, "version":version}, "contentChanges":[{"text":text}]}
        }));
        assert_eq!(push[0]["params"]["version"], version);
        let diags = push[0]["params"]["diagnostics"].as_array().unwrap();
        assert!(
            diags
                .iter()
                .any(|d| d["code"] == "VC-L2-WIDTH-TRUNC"
                    && d["range"]["start"]["line"] == sibling_line),
            "{diags:?}"
        );
        let errors: Vec<_> = diags.iter().filter(|d| d["severity"] == 1).collect();
        if let Some((msg, line)) = expected {
            assert!(
                errors
                    .iter()
                    .any(|d| d["message"].as_str().unwrap().contains(msg)
                        && d["range"]["start"]["line"] == line),
                "{errors:?}"
            );
        } else {
            assert!(errors.is_empty(), "{errors:?}");
        }
    };
    change(2, &clean.replace("assign y", "// note\nassign y"), None);
    change(3, clean, None);
    change(
        4,
        &clean.replace("a, output", "a output"),
        Some(("expected ','", 0)),
    );
    change(
        5,
        &clean.replace("= a;", "= missing;"),
        Some(("missing", 1)),
    );
    change(
        6,
        &clean.replace(".y(z));", ".y(z))"),
        Some(("expected ';'", 4)),
    );
    let (results, _) = server.handle_message(json!({
        "id":10,"method":"vericore/analysis/getDiagnostics","params":{"rule_id":"VC-L1-SYNTAX-ERR"}
    }));
    let items = results[0]["result"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{items:?}");
    assert_eq!(items[0]["finding"]["span"]["start_line"], 5);
    let (saved, _) = server.handle_message(json!({
        "method":"textDocument/didSave","params":{"textDocument":{"uri":uri},"text":clean}
    }));
    assert!(!saved[0].to_string().contains("VC-L1-SYNTAX-ERR"));
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn macro_edits_paste_save_and_discard_match_cold_diagnostics() {
    use vericore_rpc::VeriCoreServer;
    let dir = temp_dir("macro_paste");
    let file = dir.join("blocks.sv");
    let uri = path_to_uri(&file);
    let original = "`define SIGNAL a\nmodule z(input logic a,b, output logic y);\nassign y = `SIGNAL & b;\nendmodule\nmodule other(input logic [7:0] d, output logic q);\nassign q = d;\nendmodule\n";
    fs::write(&file, original).unwrap();
    let build = |cache: &str| {
        let mut server = VeriCoreServer::new(ServerConfig {
            root_dir: Some(dir.clone()),
            source_files: vec![file.clone()],
            cache_dir: Some(dir.join(cache)),
            ..ServerConfig::default()
        });
        server.build_index().unwrap();
        server
    };
    let mut srv = build("live");
    let snapshot = |server: &mut VeriCoreServer| {
        let (messages, _) = server.handle_message(
            json!({"method":"vericore/analysis/getDiagnostics", "id":1, "params":{}}),
        );
        messages[0]["result"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["finding"].clone())
            .collect::<Vec<_>>()
    };
    let edit = |server: &mut VeriCoreServer, version: u32, text: &str| {
        let (push, _) = server.handle_message(json!({"method":"textDocument/didChange","params":{
            "textDocument":{"uri":uri,"version":version},"contentChanges":[{"text":text}]
        }}));
        assert_eq!(push[0]["params"]["version"], version);
        push[0]["params"]["diagnostics"].clone()
    };
    let changed = original.replace(" & b;", " ^ b;\t");
    let broken = original.replace(" & b;", " & b");
    assert!(
        edit(&mut srv, 2, &broken)
            .to_string()
            .contains("expected ';'")
    );
    let diags = edit(&mut srv, 3, &changed);
    assert!(!diags.to_string().contains("expected ';'"));
    let _ = srv.handle_message(json!({"id":3, "method":"textDocument/hover", "params":{"textDocument":{"uri":uri},"position":{"line":2,"character":7}}}));
    fs::write(&file, &changed).unwrap();
    srv.handle_message(
        json!({"method":"textDocument/didSave", "params":{"textDocument":{"uri":uri}}}),
    );
    assert_eq!(snapshot(&mut srv), snapshot(&mut build("cold_valid")));
    let pasted = changed.replace("assign y", "wire loop;\nassign loop = ~loop;\nassign y");
    let push = edit(&mut srv, 4, &pasted);
    assert!(
        push.as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "VC-L2-WIDTH-TRUNC" && d["range"]["start"]["line"] == 7)
    );
    fs::write(&file, &pasted).unwrap();
    srv.handle_message(
        json!({"method":"textDocument/didSave", "params":{"textDocument":{"uri":uri}}}),
    );
    let live = snapshot(&mut srv);
    assert!(live.iter().any(|f| f["rule_id"] == "VC-L3-COMB-LOOP"));
    assert_eq!(live, snapshot(&mut build("cold_paste")));
    let modified = pasted.replace("SIGNAL a", "SIGNAL missing_macro_input");
    assert!(
        edit(&mut srv, 5, &modified)
            .to_string()
            .contains("missing_macro_input")
    );
    srv.handle_message(
        json!({"method":"textDocument/didClose", "params":{"textDocument":{"uri":uri}}}),
    );
    assert_eq!(snapshot(&mut srv), live);
    let _ = fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn stream_publishes_versioned_complete_diagnostics_while_idle_and_matches_cold() {
    use std::time::Duration;
    let dir = temp_dir("batches");
    let file = dir.join("unit.sv");
    let uri = path_to_uri(&file);
    let src = "module z(input logic a,b, output logic y);\nassign y = a & b;\nendmodule\nmodule other(input logic [7:0] d, output logic q);\nassign q = d;\nendmodule\n";
    fs::write(&file, src).unwrap();
    let cfg = ServerConfig {
        root_dir: Some(dir.clone()),
        source_files: vec![file.clone()],
        cache_dir: Some(dir.join("live")),
        ..Default::default()
    };
    let handle = ServerHandle::spawn(cfg.clone()).unwrap();
    let (server, mut writer) = UnixStream::pair().unwrap();
    writer
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut reader = BufReader::new(writer.try_clone().unwrap());
    let task =
        thread::spawn(move || serve_stream(server.try_clone().unwrap(), server, handle).unwrap());
    let mut send = |msg| write_frame(&mut writer, &msg).unwrap();
    let mut next = || read_frame(&mut reader).unwrap().unwrap();
    send(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}));
    assert_eq!(
        next()["result"]["capabilities"]["textDocumentSync"]["change"],
        2
    );
    send(json!({"id":2,"method":"vericore/workspace/buildIndex","params":{}}));
    while next()["id"] != 2 {}
    send(
        json!({"method":"textDocument/didOpen","params":{"textDocument":{"uri":uri,"text":src,"version":1}}}),
    );
    while next()["params"]["version"] != 1 {}
    let paste = "wire loop;\nassign loop = ~loop;\n";
    let pos = json!({"line":1,"character":0});
    send(
        json!({"method":"textDocument/didChange","params":{"textDocument":{"uri":uri,"version":2},
        "contentChanges":[{"range":{"start":pos,"end":pos},"text":paste}]}}),
    );
    let quick = next();
    assert_eq!(quick["params"]["version"], 2);
    assert!(!quick.to_string().contains("VC-L3-COMB-LOOP"));
    assert!(quick.to_string().contains("VC-L2-WIDTH-TRUNC"));
    // No save or additional request should be necessary to receive L3.
    loop {
        let push = next();
        assert_eq!(push["params"]["version"], 2);
        if push.to_string().contains("VC-L3-COMB-LOOP") {
            assert!(
                push["params"]["diagnostics"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|d| d["code"] == "VC-L2-WIDTH-TRUNC" && d["range"]["start"]["line"] == 6)
            );
            break;
        }
    }
    let text = src.replace("assign y", &format!("{paste}assign y"));
    fs::write(&file, &text).unwrap();
    let mut cold = vericore_rpc::VeriCoreServer::new(ServerConfig {
        cache_dir: Some(dir.join("cold")),
        ..cfg
    });
    cold.build_index().unwrap();
    for (i, method) in [
        "vericore/analysis/getDiagnostics",
        "vericore/hierarchy/getTree",
        "textDocument/definition",
        "textDocument/references",
    ]
    .into_iter()
    .enumerate()
    {
        let msg = json!({"id":10+i,"method":method,"params":{"textDocument":{"uri":uri},"position":{"line":6,"character":11},"context":{"includeDeclaration":true}}});
        send(msg.clone());
        let actual = next();
        let expected = cold.handle_message(msg).0;
        assert_eq!(actual["id"], 10 + i);
        assert!(actual.get("error").is_none());
        if i == 0 {
            assert_eq!(actual["result"]["items"], expected[0]["result"]["items"]);
        } else {
            assert_eq!(actual["result"], expected[0]["result"]);
        }
    }
    send(
        json!({"method":"textDocument/didChange","params":{"textDocument":{"uri":uri,"version":3},"contentChanges":[{"text":src.replace(" & b;"," & missing;")}]}}),
    );
    send(
        json!({"method":"textDocument/didChange","params":{"textDocument":{"uri":uri,"version":4},"contentChanges":[{"text":src}]}}),
    );
    send(json!({"method":"textDocument/didSave","params":{"textDocument":{"uri":uri}}}));
    send(json!({"id":20,"method":"vericore/analysis/getDiagnostics","params":{}}));
    let mut newest = false;
    loop {
        let msg = next();
        if msg["id"] == 20 {
            assert!(newest);
            assert!(!msg.to_string().contains("VC-L3-COMB-LOOP"));
            break;
        }
        newest |= msg["params"]["version"] == 4;
        if newest {
            assert_eq!(msg["params"]["version"], 4);
            assert!(!msg.to_string().contains("missing"));
        }
    }
    send(json!({"method":"exit"}));
    task.join().unwrap();
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn parameter_graph_survives_unrelated_edits_and_tracks_override_removal() {
    use vericore_rpc::{VeriCoreServer, serve_stream_local};
    let dir = temp_dir("parameter_graph");
    let child = dir.join("pipe.sv");
    let top = dir.join("top.sv");
    let other = dir.join("other.sv");
    let pipe = "module pipe #(parameter bit BYPASS=1)(input logic clk,a,output logic y);\nif (BYPASS) assign y=a; else always_ff @(posedge clk) y<=a;\nendmodule\n";
    let source = "module top(input logic clk,a,output logic y);\nwire x; assign x = a ^ y;\npipe #(.BYPASS(0)) u(.clk(clk),.a(x),.y(y));\nendmodule\n";
    let unrelated = "module other(input logic a,b,output logic y);\nassign y = a;\nendmodule\n";
    fs::write(&child, pipe).unwrap();
    fs::write(&top, source).unwrap();
    fs::write(&other, unrelated).unwrap();
    let config = ServerConfig {
        root_dir: Some(dir.clone()),
        source_files: vec![child.clone(), top.clone(), other.clone()],
        cache_dir: Some(dir.join("live")),
        ..Default::default()
    };
    let mut live = VeriCoreServer::new(config.clone());
    live.build_stream_index().unwrap();
    let request =
        json!({"id":7,"method":"vericore/analysis/getDiagnostics","params":{"limit":1000}});
    for (index, (path, text, has_loop)) in [
        (&other, unrelated.replace("= a;", "= b;"), false),
        (&top, source.replace("BYPASS(0)", "BYPASS(1)"), true),
        (&other, unrelated.to_string(), true),
        (&child, pipe.replace("if (BYPASS)", "if (!BYPASS)"), false),
        (&child, pipe.to_string(), true),
        (&top, source.replace(" #(.BYPASS(0))", ""), true),
        (&other, unrelated.replace("= a;", "= b;"), true),
        (&top, source.to_string(), false),
    ]
    .into_iter()
    .enumerate()
    {
        fs::write(path, &text).unwrap();
        let mut input = Vec::new();
        write_frame(&mut input,&json!({"method":"textDocument/didChange","params":{
            "textDocument":{"uri":path_to_uri(path),"version":index+1},"contentChanges":[{"text":text}]
        }})).unwrap();
        write_frame(&mut input, &request).unwrap();
        let mut output = Vec::new();
        serve_stream_local(std::io::Cursor::new(input), &mut output, &mut live).unwrap();
        let mut frames = &output[..];
        let actual = loop {
            let msg = read_frame(&mut frames).unwrap().unwrap();
            if msg["id"] == 7 {
                break msg["result"]["items"].clone();
            }
        };
        let mut cold = VeriCoreServer::new(ServerConfig {
            cache_dir: Some(dir.join(format!("cold{index}"))),
            ..config.clone()
        });
        cold.build_index().unwrap();
        let expected = cold.handle_message(request.clone()).0;
        assert_eq!(actual, expected[0]["result"]["items"], "edit {index}");
        assert_eq!(
            actual.to_string().contains("VC-L3-COMB-LOOP"),
            has_loop,
            "edit {index}"
        );
    }
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn full_analysis_jobs_and_atomic_policy_reload() {
    let dir = temp_dir("policy_jobs");
    let source = dir.join("top.sv");
    let policy = dir.join(".vericore.toml");
    fs::write(
        &source,
        "module top(input logic [7:0] a,output logic [3:0] y); assign y=a; endmodule\n",
    )
    .unwrap();
    fs::write(
        &policy,
        r#"profile="LINT_RTL"
[analysis]
rpc_wait_ms=0
[rules.VC-L2-WIDTH-TRUNC]
severity="error"
"#,
    )
    .unwrap();
    let handle = ServerHandle::spawn(ServerConfig::default()).unwrap();
    let call = |method: &str, params: Value| {
        let mut input = vec![];
        write_frame(
            &mut input,
            &json!({"jsonrpc":"2.0","method":method,"id":1,"params":params}),
        )
        .unwrap();
        let mut out = vec![];
        serve_stream(std::io::Cursor::new(input), &mut out, handle.clone()).unwrap();
        let mut slice = &out[..];
        let mut frames = vec![];
        while let Some(msg) = read_frame(&mut slice).unwrap() {
            frames.push(msg);
        }
        assert_eq!(frames.iter().filter(|m| m.get("id").is_some()).count(), 1);
        frames
    };
    assert_eq!(
        call(
            "vericore/workspace/configure",
            json!({"root_dir":dir,"source_files":[source]})
        )[0]["result"]["ok"],
        true
    );
    let get_policy = || call("vericore/workspace/getPolicy", json!({}))[0]["result"].clone();
    let before = get_policy();
    assert_eq!(before["policy"]["profile"], "LINT_RTL");
    let built = call("vericore/workspace/buildIndex", json!({}));
    assert_eq!(built[0]["result"]["state"], "running");
    assert_eq!(built[1]["method"], "vericore/workspace/analysisFinished");
    assert_eq!(built[1]["params"]["state"], "completed");
    assert_eq!(built[1]["params"]["job_id"], built[0]["result"]["job_id"]);
    assert_eq!(built[2]["params"]["diagnostics"][0]["severity"], 1);
    let diagnostics = || {
        call(
            "vericore/analysis/getDiagnostics",
            json!({"rule_id":"VC-L2-WIDTH-TRUNC"}),
        )[0]["result"]
            .clone()
    };
    let first = diagnostics();
    assert_eq!(first["items"][0]["finding"]["severity"], "Error");
    fs::write(&policy, "[rules.VC-L2-TYPO]\nenabled=false\n").unwrap();
    let failure = call("vericore/workspace/reloadConstraints", json!({}));
    assert_eq!(failure[1]["params"]["state"], "failed");
    assert_eq!(failure[1]["params"]["error"]["code"], -32602);
    assert_eq!(get_policy(), before);
    assert_eq!(diagnostics(), first);
    fs::write(&policy, "[categories.ExpressionWidth]\nenabled=false\n").unwrap();
    let reload = call(
        "vericore/workspace/reloadConstraints",
        json!({"wait_ms":null}),
    );
    assert_eq!(reload[0]["result"]["ok"], true);
    assert_eq!(diagnostics()["total"], 0);
    assert_eq!(get_policy()["policy"]["profile"], "LINT_RTL_ENHANCED");
    fs::remove_file(&policy).unwrap();
    let run = call("vericore/analysis/runLint", json!({}));
    assert_eq!(run[0]["result"]["total_modules"], 1);
    assert_eq!(diagnostics()["items"][0]["finding"]["severity"], "Warning");
    let status = call("vericore/workspace/analysisStatus", json!({}));
    assert_eq!(status[0]["result"]["state"], "completed");
    assert_eq!(status[0]["result"]["result"], run[0]["result"]);
    assert_eq!(
        call("vericore/workspace/buildIndex", json!({"wait_ms":-1}))[0]["error"]["code"],
        -32602
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn large_module_early_errors_and_completed_snapshots_match_cold() {
    use vericore_rpc::{VeriCoreServer, serve_stream_local};
    let dir = temp_dir("large_unit");
    let path = dir.join("unit.sv");
    let src = format!(
        "module unit(input logic a,b,output logic y);\nwire c; assign c=a;\n{}wire x = a & b;\nassign y = x;\nendmodule\n",
        "    \n".repeat(13_999)
    );
    fs::write(&path, &src).unwrap();
    let cfg = ServerConfig {
        root_dir: Some(dir.clone()),
        source_files: vec![path.clone()],
        cache_dir: Some(dir.join("live")),
        ..Default::default()
    };
    let mut live = VeriCoreServer::new(cfg.clone());
    live.build_stream_index().unwrap();
    let uri = path_to_uri(&path);
    let queries = [
        json!({"id":1,"method":"vericore/analysis/getDiagnostics","params":{}}),
        json!({"id":2,"method":"vericore/hierarchy/resolveSymbol","params":{"hier_path":"unit.x"}}),
        json!({"id":3,"method":"vericore/analysis/getConeOfInfluence","params":{"hier_path":"unit.x"}}),
        json!({"id":4,"method":"textDocument/references","params":{"textDocument":{"uri":uri},"position":{"line":14001,"character":9},"context":{"includeDeclaration":true}}}),
        json!({"id":5,"method":"textDocument/hover","params":{"textDocument":{"uri":uri},"position":{"line":14001,"character":9}}}),
    ];
    for (v, (text, expected)) in [
        (src.replace("a & b;", "a & b"), "expected ';'"),
        (src.replace("a & b;", "a & unknown_name;"), "unknown_name"),
        (src.clone(), ""),
        (src.replace("a & b;", "b & b;"), ""),
        (src.replace("a & b;", "b & y;"), ""),
        (src.replace("wire x", "/* multiline\n */ wire x"), ""),
        (src.clone(), ""),
    ]
    .into_iter()
    .enumerate()
    {
        fs::write(&path, &text).unwrap();
        let mut input = Vec::new();
        write_frame(
            &mut input,
            &json!({"method":"textDocument/didChange","params":{
            "textDocument":{"uri":uri,"version":v+1},"contentChanges":[{"text":text}]}}),
        )
        .unwrap();
        write_frame(
            &mut input,
            &json!({"method":"textDocument/didSave","params":{"textDocument":{"uri":uri}}}),
        )
        .unwrap();
        // Drain a complete snapshot before navigation.
        write_frame(&mut input, &queries[0]).unwrap();
        let mut output = Vec::new();
        serve_stream_local(std::io::Cursor::new(input), &mut output, &mut live).unwrap();
        let mut frames = &output[..];
        let mut batches = Vec::new();
        let actual = loop {
            let frame = read_frame(&mut frames).unwrap().unwrap();
            if frame["id"] == 1 {
                break frame["result"]["items"].clone();
            }
            assert_eq!(frame["params"]["version"], v + 1);
            batches.push(frame);
        };
        if !expected.is_empty() {
            assert!(batches.len() >= 2, "missing preview for edit {v}");
            assert!(batches[0].to_string().contains(expected));
            assert_eq!(
                batches[0]["params"]["diagnostics"][0]["range"]["start"]["line"],
                14001
            );
        }
        let mut cold = VeriCoreServer::new(ServerConfig {
            cache_dir: Some(dir.join(format!("cold{v}"))),
            ..cfg.clone()
        });
        cold.build_index().unwrap();
        assert_eq!(
            actual,
            cold.handle_message(queries[0].clone()).0[0]["result"]["items"],
            "edit {v}"
        );
        for query in &queries[1..] {
            let expected = cold.handle_message(query.clone()).0;
            let observed = live.handle_message(query.clone()).0;
            assert_eq!(observed, expected, "edit {v} {}", query["method"]);
        }
    }
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn unsaved_header_updates_consumers_and_close_restores_disk() {
    let dir = temp_dir("header");
    let header = dir.join("w.svh");
    let file = dir.join("demo.sv");
    fs::write(&header, "`define WIDTH 4\n").unwrap();
    fs::write(&file,"`include \"w.svh\"\nmodule demo(input logic [`WIDTH-1:0] x, output logic [3:0] y); assign y=x; endmodule\n").unwrap();
    let mut live = vericore_rpc::VeriCoreServer::new(ServerConfig {
        root_dir: Some(dir.clone()),
        source_files: vec![file.clone()],
        include_dirs: vec![dir.clone()],
        cache_dir: Some(dir.join("cache")),
        ..Default::default()
    });
    live.build_index().unwrap();
    let uri = path_to_uri(&header);
    let snapshot = |s: &mut vericore_rpc::VeriCoreServer| {
        s.handle_message(json!({"id":1,"method":"vericore/analysis/getDiagnostics","params":{}}))
            .0[0]["result"]["items"]
            .clone()
    };
    let initial = snapshot(&mut live);
    let notices = live.handle_message(json!({"method":"textDocument/didOpen","params":{"textDocument":{"uri":uri,"text":"`define WIDTH 8\n","version":1}}})).0;
    assert!(
        notices
            .iter()
            .any(|m| m["params"]["uri"] == path_to_uri(&file)
                && m.to_string().contains("VC-L2-WIDTH-TRUNC"))
    );
    assert_ne!(initial, snapshot(&mut live));
    live.handle_message(
        json!({"method":"textDocument/didClose","params":{"textDocument":{"uri":uri}}}),
    );
    assert_eq!(initial, snapshot(&mut live));
    let _ = fs::remove_dir_all(dir);
}
