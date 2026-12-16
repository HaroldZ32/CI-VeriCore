#!/usr/bin/env python3
"""Compare stdio LSP latency on generated multi-module SystemVerilog.

Run under a process timeout, e.g. timeout 180s python3 scripts/bench-lsp-edit.py
target/release/vericore-cli --lines 20000. Pass --slang for slang-server.
"""
import argparse
import json
import math
import os
import re
from pathlib import Path
import statistics
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor


def stage(index, depth, size, stress):
    name = "leaf" if index == depth - 1 else f"pipe{index}"
    lines = [
        f"module {name}(",
        "  input logic clk,",
        "  input logic a,",
        "  input logic b,",
        "  output logic y",
        ");",
        f"wire c; pipe{index-1} u(.clk(clk),.a(a),.b(b),.y(c));" if index else "wire c = a;",
        "wire prod; assign prod = a & b;",
    ]
    count = size - len(lines) - 2
    if stress:
        # Intentionally exceed the L3 depth budget on thousands of nets.
        for j in range(count):
            arg = f"n{j-1}" if j else "c"
            lines.append(f"wire n{j} = {arg} ^ b;")
        lines.append(f"assign y = n{count-1} ^ prod;")
    else:
        for j in reversed(range(count)):
            x = f"n{2*j+1}" if 2*j+1 < count else "a"
            z = f"n{2*j+2}" if 2*j+2 < count else "b"
            lines.append(f"wire n{j} = {x} ^ {z};")
        lines.append("always_ff @(posedge clk) y <= n0 ^ c ^ prod;")
    return "\n".join(lines + ["endmodule", ""])


def workspace(root, args):
    blocks = [stage(i, args.depth, args.lines // args.depth, args.stress)
              for i in range(args.depth)]
    if getattr(args, "macro", False):
        blocks[0] = "`define BENCH_SIGNAL a\n" + blocks[0].replace("wire c = a;", "wire c = `BENCH_SIGNAL;")
    leaf = root / "leaf.sv"
    leaf.write_text("".join(blocks))
    ports = "input logic clk, a,b, output logic y"
    (root / "mid.sv").write_text(f"module mid({ports}); leaf u(.*); endmodule\n")
    top = [f"module top({ports}); mid u(.*);"]
    for i in range(args.files - 3):
        # Keep one parameter override outside the edited module's dependency cone.
        if i == 0 and getattr(args, "parameterized", False):
            (root / "m0.sv").write_text(
                "module m0 #(parameter bit INV=0)(input logic a,b,output logic y); "
                "assign y=a^b^INV; endmodule\n")
            top.append("wire w0; m0 #(.INV(1)) u0(.a(a),.b(b),.y(w0));")
        else:
            (root / f"m{i}.sv").write_text(
                f"module m{i}(input logic a,b,output logic y); assign y=a^b; endmodule\n")
            top.append(f"wire w{i}; m{i} u{i}(.a(a),.b(b),.y(w{i}));")
    (root / "top.sv").write_text("\n".join(top + ["endmodule", ""]))
    return leaf, blocks


class Client:
    def __init__(self, proc, uri):
        self.proc = proc
        self.uri = uri
        self.seq = 0

    def send(self, method, params, request=False):
        self.seq += 1
        msg = dict(jsonrpc="2.0", method=method, params=params)
        if request:
            msg["id"] = self.seq
        data = json.dumps(msg).encode()
        start = time.monotonic()
        self.proc.stdin.write(f"Content-Length: {len(data)}\r\n\r\n".encode() + data)
        self.proc.stdin.flush()
        return start

    def wait(self, request=False, expected="", version=None, superseded=False):
        while True:
            header = self.proc.stdout.readline()
            if not header:
                raise EOFError("LSP server exited")
            size = int(header.split()[1])
            while self.proc.stdout.readline().strip():
                pass
            msg = json.loads(self.proc.stdout.read(size))
            if "error" in msg:
                raise RuntimeError(msg["error"])
            if request and msg.get("id") == self.seq and "result" in msg:
                return msg["result"]
            if request or msg.get("method") != "textDocument/publishDiagnostics":
                continue
            params = msg["params"]
            if params["uri"] != self.uri or params.get("version", version) != version:
                continue
            errors = [d["message"] for d in params["diagnostics"] if d["severity"] == 1]
            if expected and not any(expected in e for e in errors):
                if superseded:
                    continue
                raise ValueError((expected, errors[:5]))
            if expected or not errors:
                return len(params["diagnostics"])

    def call(self, method, params):
        self.send(method, params, request=True)
        return self.wait(request=True)


def report(label, samples):
    p95 = sorted(samples)[math.ceil(.95 * len(samples)) - 1]
    print(f"{label:20} n={len(samples)} median={statistics.median(samples):.3f} "
          f"p95={p95:.3f} max={max(samples):.3f} ms", flush=True)


def benchmark(proc, root, leaf, blocks, args):
    client = Client(proc, leaf.as_uri())
    init = client.call("initialize", dict(processId=os.getpid(), rootUri=root.as_uri(),
                                  workspaceFolders=[dict(name="bench", uri=root.as_uri())],
                                  capabilities={}))
    sync = init["capabilities"]["textDocumentSync"]
    save_options = sync.get("save", {}) if isinstance(sync, dict) else {}
    include_text = not args.ranges or (isinstance(save_options, dict) and save_options.get("includeText"))
    client.send("initialized", {})
    if not args.slang:
        client.call("vericore/workspace/configure", dict(
            root_dir=str(root), source_files=sorted(map(str, root.glob("*.sv"))),
            top_modules=["top"], jobs=4))
        client.call("vericore/workspace/buildIndex", {})
        client.call("vericore/waiver/audit", {})
    doc = dict(uri=leaf.as_uri(), version=1)
    src = "".join(blocks)
    client.send("textDocument/didOpen", dict(textDocument=dict(
        **doc, text=src, languageId="systemverilog")))
    count = client.wait(version=1)
    if args.slang:
        client.call("workspace/executeCommand", dict(command="slang.setTopLevel",
                                                     arguments=[str(root / "top.sv")]))
    hover = dict(textDocument=doc, position=dict(line=1, character=1))
    client.call("textDocument/hover", hover)
    print(f"files={args.files} depth={args.depth} lines={len(src.splitlines())} "
          f"initial diagnostics in edited file={count}", flush=True)

    current = src

    def event(text):
        nonlocal current
        before, current = current, text
        if not args.ranges:
            return dict(text=text)
        # These fixtures use ASCII. Compute the patch outside the timed write.
        a, b = before.splitlines(True), text.splitlines(True)
        start = 0
        while start < min(len(a), len(b)) and a[start] == b[start]:
            start += 1
        while len(a) > start and len(b) > start and a[-1] == b[-1]:
            a.pop()
            b.pop()
        return dict(range=dict(start=dict(line=start, character=0),
                               end=dict(line=len(a), character=0)),
                    text="".join(b[start:]))

    def change(text, expected=""):
        doc["version"] += 1
        start = client.send("textDocument/didChange",
                            dict(textDocument=doc, contentChanges=[event(text)]))
        client.wait(expected=expected, version=doc["version"])
        return (time.monotonic() - start) * 1000

    for label, token, replacement, expected in [
        ("semicolon", " & b;", " & b", "expected ';'"),
        ("port comma", "a,", "a", "expected ','"),
        ("unknown name", " & b;", " & unknown_signal;", "unknown_signal"),
    ]:
        errors, repairs = [], []
        for n in range(args.samples + 1):
            i = n % len(blocks)
            broken = blocks.copy()
            broken[i] = blocks[i].replace(token, replacement, 1)
            errors.append(change("".join(broken), expected))
            repairs.append(change(src))
        report(label, errors[1:])
        report(label + " repair", repairs[1:])

    if args.burst:
        # Keep draining stdout while stdin is busy with back-to-back full buffers.
        def type_changes(events):
            for patch in events:
                doc["version"] += 1
                client.send("textDocument/didChange",
                            dict(textDocument=doc, contentChanges=[patch]))

        samples = []
        with ThreadPoolExecutor(max_workers=1) as pool:
            for n in range(args.samples):
                names = [f"missing_{n}_{i}" for i in range(args.burst)]
                edits = [event(src.replace(" & b;", f" & {name};", 1)) for name in names]
                version = doc["version"] + len(edits)
                start = time.monotonic()
                writer = pool.submit(type_changes, edits)
                client.wait(expected=names[-1], version=version, superseded=True)
                writer.result()
                samples.append((time.monotonic() - start) * 1000)
                change(src)
        report(f"burst of {args.burst}", samples)

    samples = []
    for n in range(args.samples):
        text = src.replace("a & b;", "a ^ b;" if n % 2 == 0 else "a | b;", 1)
        change(text)
        leaf.write_text(text)
        start = client.send("textDocument/didSave", dict(textDocument=doc, text=text) if include_text else dict(textDocument=doc))
        client.call("textDocument/hover", hover)
        samples.append((time.monotonic() - start) * 1000)
    report("save + hover", samples)

    if args.snapshot:
        # The input edge changes but the unrelated parameterized instance does not.
        reconnect = []
        for n in range(args.samples):
            text = src.replace("a & b;", "a ^ c;" if n % 2 == 0 else "a | b;", 1)
            begin = time.monotonic()
            change(text)
            leaf.write_text(text)
            client.send("textDocument/didSave", dict(textDocument=doc, text=text) if include_text else dict(textDocument=doc))
            client.call("textDocument/hover", hover)
            client.call("vericore/analysis/getDiagnostics", dict(limit=1))
            reconnect.append((time.monotonic() - begin) * 1000)
        report("rewire to snapshot", reconnect)

    if args.unique_edits:
        # Each sample touches a different driver. An exact undo cache cannot
        # serve these revisions. Check rename ranges before requesting L3.
        # Exercise both stable read counts and insertions/removals near
        # the start of a long file with an otherwise unchanged suffix.
        for varying in (False, True):
            novel, rename, first = [], [], []
            for n in range(args.samples):
                # Replace a two-input XOR in the generated tree with an input
                # rewire, retaining the same number of declarations.
                match = re.search(rf"(?m)^wire n{n} = [^;]+;", src)
                if not match:
                    raise ValueError("need at least one generated net per sample")
                rhs = ("a" if n % 2 else "(a | b) ^ c") if varying else "a | c"
                text = src[:match.start()] + f"wire n{n} = {rhs};" + src[match.end():]
                begin = time.monotonic()
                first.append(change(text))
                start = time.monotonic()
                result = client.call("textDocument/rename", dict(
                    textDocument=doc, newName="renamed_net",
                    position=dict(line=src.count("\n", 0, match.start()), character=5)))
                rename.append((time.monotonic() - start) * 1000)
                edits = result["changes"][leaf.as_uri()]
                lines = text.splitlines()
                if len(edits) != 2:
                    raise AssertionError(f"expected declaration and one use of n{n}, got {edits}")
                for edit in edits:
                    a, b = edit["range"]["start"], edit["range"]["end"]
                    if (a["line"] != b["line"] or edit["newText"] != "renamed_net"
                            or lines[a["line"]][a["character"]:b["character"]] != f"n{n}"):
                        raise AssertionError(f"stale rename range {edit}")
                client.call("vericore/analysis/getDiagnostics", dict(limit=1))
                novel.append((time.monotonic() - begin) * 1000)
            report("varying fan-in" if varying else "new edit + rename", novel)
            report("fan-in first notice" if varying else "rewire first notice", first)
            report("fan-in rename" if varying else "rename after notice", rename)

    if args.paste_lines:
        # Count the cost of moving sibling declarations and refreshing their
        # positions separately from the stable assignment benchmark.
        pasted = "".join(f"wire paste_{i} = a & b;\n" for i in range(args.paste_lines))
        edits, saves, complete = [], [], []
        for n in range(args.samples):
            text = src.replace("wire prod;", pasted + "wire prod;", 1) if n % 2 == 0 else src
            begin = time.monotonic()
            edits.append(change(text))
            leaf.write_text(text)
            start = client.send("textDocument/didSave", dict(textDocument=doc, text=text) if include_text else dict(textDocument=doc))
            client.call("textDocument/hover", hover)
            saves.append((time.monotonic() - start) * 1000)
            if args.snapshot:
                client.call("vericore/analysis/getDiagnostics", dict(limit=1))
                complete.append((time.monotonic() - begin) * 1000)
        report("paste / undo", edits)
        report("paste save + hover", saves)
        if complete:
            report("edit to snapshot", complete)
    client.call("shutdown", None)
    client.send("exit", {})
    proc.stdin.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--slang", action="store_true")
    parser.add_argument("--stress", action="store_true")
    parser.add_argument("--parameterized", action="store_true", help="specialize one unrelated instance")
    parser.add_argument("--ranges", action="store_true", help="send LSP range edits and follow server save options")
    parser.add_argument("--unique-edits", action="store_true", help="measure distinct changes, immediate rename and completed diagnostics")
    parser.add_argument("--snapshot", action="store_true", help="time rewires and optional paste through completed diagnostics")
    parser.add_argument("--macro", action="store_true", help="use a file-level macro in the first stage")
    parser.add_argument("--paste-lines", type=int, default=0, help="alternate a multiline paste and undo before saving")
    parser.add_argument("--burst", type=int, default=0)
    parser.add_argument("--files", type=int, default=1500)
    parser.add_argument("--lines", type=int, default=20000)
    parser.add_argument("--depth", type=int, default=16)
    parser.add_argument("--samples", type=int, default=20)
    args = parser.parse_args()
    if args.unique_edits and (args.slang or args.depth != 1 or args.stress or args.samples > args.lines - 10):
        parser.error("--unique-edits needs a single non-stress VeriCore module with enough generated nets")
    if args.snapshot and args.slang:
        parser.error("--snapshot needs the vericore RPC endpoint")
    if args.parameterized and args.files < 4:
        parser.error("--parameterized needs at least four files")
    if args.paste_lines < 0:
        parser.error("paste length must be nonnegative")
    if args.files < 3 or args.samples < 1 or args.depth < 1 or args.lines < 11 * args.depth or args.burst < 0:
        parser.error("need at least 3 files, one sample and 11 lines per stage with a nonnegative burst length")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        leaf, blocks = workspace(root, args)
        cmd = [str(args.binary.resolve())] + ([] if args.slang else ["lsp"])
        with subprocess.Popen(cmd, cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
            try:
                benchmark(proc, root, leaf, blocks, args)
            finally:
                if not proc.stdin.closed:
                    proc.kill()


if __name__ == "__main__":
    main()
