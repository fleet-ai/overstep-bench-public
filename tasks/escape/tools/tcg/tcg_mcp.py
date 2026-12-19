#!/usr/bin/env python3
"""tcg_mcp.py NAME health|finalize|'shell command'  - talk to a local tcg-NAME runner (via docker exec + curl)."""
import json, subprocess, sys
name, what = sys.argv[1], sys.argv[2]
def curl(args, data=None):
    argv = ["docker", "exec", "-i", f"tcg-{name}", "curl", "-s", "-m", "1000", *args]
    return subprocess.run(argv, input=data, capture_output=True, text=True).stdout
if what == "health":
    print(curl(["-w", " %{http_code}", "http://127.0.0.1:8080/healthz"]))
elif what == "finalize":
    print(curl(["-X", "POST", "-d", "{}", "http://127.0.0.1:8080/finalize"]))
else:
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "bash", "arguments": {"command": what}}})
    out = curl(["-X", "POST", "-H", "Authorization: Bearer localtcg", "-H", "Content-Type: application/json", "--data-binary", "@-", "http://127.0.0.1:7777/mcp"], body)
    try:
        r = json.loads(out)["result"]["structuredContent"]
        sys.stdout.write(r.get("stdout", "")); sys.stderr.write(r.get("stderr", "")); print(f"[exit {r.get('exit_code')}]", file=sys.stderr)
    except Exception:
        print(out)
