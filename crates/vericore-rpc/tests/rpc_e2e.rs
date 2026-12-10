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
