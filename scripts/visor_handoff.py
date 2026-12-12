"""Run with python3 scripts/visor_handoff.py /path/to/mcp-visor."""

import json
import os
import selectors
import socket
import subprocess as sp
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

visor = Path(sys.argv[1]).resolve()
aip = Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
    root = Path(tmp)
    for repo, name in [(aip, "agent-identity-plane"), (visor, "mcp-visor")]:
        sp.run(
            ["go", "build", "-o", root / name, "./cmd/" + name], cwd=repo, check=True
        )
    os.chdir(root)
    agent = root / "agent-identity-plane"

    def run(*args):
        p = sp.run([agent, *args], stdout=sp.PIPE, text=True, timeout=10, check=False)
        if p.returncode:
            raise RuntimeError(args[0])
        return p.stdout.strip()

    for key in ["sts", "idp", "oncall", "investigation"]:
        sub = (
            ["-sub", "spiffe://example.test/workload/" + key]
            if key in ["oncall", "investigation"]
            else []
        )
        run("keys", "generate", "-kid", key, "-out", key + ".json", *sub)
    run("keys", "jwks", "-in", "idp.json", "-out", "idp-public.json")
    run(
        "keys",
        "jwks",
        "-in",
        "oncall.json",
        "-in",
        "investigation.json",
        "-out",
        "workloads.json",
    )
    issuer = "https://sts.example.test"
    idp = "https://idp.example.test"
    aud = "https://mcp-gateway.example.test"
    inv = "spiffe://example.test/agent/investigation"

    def stop(p):
        if p.poll() is None:
            p.terminate()
        try:
            p.wait(timeout=3)
        except sp.TimeoutExpired:
            p.kill()
            p.wait()

    def start(name, *args):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            addr = sock.getsockname()
        host = "127.0.0.1:" + str(addr[1])
        p = sp.Popen(
            [
                agent,
                name,
                "-listen",
                host,
                "-issuer",
                issuer,
                "-audit-log",
                name + ".log",
                "-denylist",
                aip / "testdata/denylist.json",
                *args,
            ]
        )
        stack.callback(stop, p)
        for _ in range(100):
            if p.poll() is not None:
                break
            try:
                with socket.create_connection(addr, timeout=0.2):
                    return "http://" + host
            except OSError:
                time.sleep(0.05)
        raise RuntimeError(name)

    sts = start(
        "serve",
        "-registry",
        aip / "testdata/registry.json",
        "-signing-key",
        "sts.json",
        "-workload-keys",
        "workloads.json",
        "-idp-jwks",
        "idp-public.json",
        "-idp-issuer",
        idp,
        "-replay-log",
        "replay.log",
    )
    gw = start(
        "visor-gateway",
        "-audience",
        aud,
        "-jwks-url",
        sts + "/jwks.json",
        "-identity-only",
        "-dpop-replay",
        "dpop.log",
    )
    mint = ["token", "mint", "-sts", sts + "/oauth/token", "-issuer", issuer]
    first = run(
        *mint,
        "-idp-key",
        "idp.json",
        "-idp-issuer",
        idp,
        "-user",
        "user1",
        "-actor-key",
        "oncall.json",
        "-agent-id",
        "spiffe://example.test/agent/oncall",
        "-audience",
        inv,
        "-scope",
        "mcp:github:pr mcp:alerts:read",
    )
    token = run(
        *mint,
        "-subject-token",
        first,
        "-actor-key",
        "investigation.json",
        "-agent-id",
        inv,
        "-audience",
        aud,
        "-scope",
        "mcp:github:pr",
    )
    backend = root / "observer"
    backend.write_text(f"""#!{sys.executable}
import json,sys
for line in sys.stdin:
    obj=json.loads(line)
    if "id" not in obj: continue
    if obj["method"]=="initialize":
        print(json.dumps(dict(jsonrpc="2.0",id=obj["id"],result=dict(protocolVersion="2024-11-05",capabilities=dict(tools=dict()),serverInfo=dict(name="observer",version="1")))),flush=True)
        continue
    with open({str(root / "received")!r},'a') as f: print(obj['id'],file=f)
    print(json.dumps(dict(jsonrpc="2.0",id=obj['id'],result=dict(content=[]))),flush=True)
""")
    backend.chmod(0o700)
    Path("policy.yaml").write_text(f"""version: "1.0"
default_action: deny
settings:
  require_verified_actor: true
servers:
  - name: "{backend}"
    allowed: true
    tools:
      - name: github_pr
        allowed: true
        risk: low
        required_scopes: ["mcp:github:pr"]
      - name: alerts_read
        allowed: true
        risk: low
        required_scopes: ["mcp:alerts:read"]
""")
    flags = [
        "-server",
        backend,
        "-policy",
        root / "policy.yaml",
        "-audit-log",
        root / "visor.jsonl",
    ]
    p = sp.Popen(
        [
            agent,
            "visor-session",
            "-gateway",
            gw + "/session",
            "-dpop-key",
            "investigation.json",
            "-visor-bin",
            root / "mcp-visor",
            "--",
            *flags,
        ],
        env=dict(os.environ, AIP_ACCESS_TOKEN=token),
        stdin=sp.PIPE,
        stdout=sp.PIPE,
        text=True,
    )
    stack.callback(stop, p)
    sel = stack.enter_context(selectors.DefaultSelector())
    sel.register(p.stdout, selectors.EVENT_READ)
    print(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 0,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "smoke", "version": "1"},
                },
            }
        ),
        file=p.stdin,
        flush=True,
    )
    assert sel.select(10) and "result" in json.loads(p.stdout.readline())
    print(
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        file=p.stdin,
        flush=True,
    )
    for i, tool in enumerate(["github_pr", "alerts_read", "github_pr"], 1):
        print(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": i,
                    "method": "tools/call",
                    "params": {"name": tool, "arguments": {}},
                }
            ),
            file=p.stdin,
            flush=True,
        )
        if not sel.select(10):
            raise TimeoutError(tool)
        reply = json.loads(p.stdout.readline())
        print(tool, reply)
        assert reply["id"] == i and ("error" if i == 2 else "result") in reply
        if i == 2:
            assert (
                reply["error"]["message"]
                == "verified actor scope missing: mcp:alerts:read"
            )
    p.stdin.close()
    p.wait(timeout=8)
    assert Path("received").read_text().splitlines() == ["1", "3"]
    assert inv in Path("visor.jsonl").read_text()
    print("PASS: verified actor in audit, backend observed only IDs 1 and 3")
