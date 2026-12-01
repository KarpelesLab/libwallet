#!/bin/sh
# Headless run of index.html against the live THORChain network (quotes only).
# Needs web/pkg built (see .github/workflows/pages.yml) and Chrome/Chromium.
set -eu
web=$(cd "$(dirname "$0")/../.." && pwd)
chrome=${CHROME:-$(command -v google-chrome-stable || command -v chromium || command -v chromium-browser)}
tmp=$(mktemp -d)
trap 'kill $srv $br 2>/dev/null || true; wait 2>/dev/null || true; sleep 1; rm -rf "$tmp" 2>/dev/null || true' EXIT
python3 -I - "$web" "$tmp/report.json" <<'PY' &
import functools, http.server, os, sys
root, out = sys.argv[1], sys.argv[2]
class H(http.server.SimpleHTTPRequestHandler):
    def do_POST(self):
        open(out, "wb").write(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        self.send_response(204); self.end_headers()
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", 8792), functools.partial(H, directory=root)).serve_forever()
PY
srv=$!
sleep 1
"$chrome" --headless=new --no-first-run --disable-gpu --user-data-dir="$tmp/profile" \
  http://127.0.0.1:8792/tools/live-swap/ >/dev/null 2>&1 &
br=$!
i=0
while [ ! -s "$tmp/report.json" ] && [ $i -lt 60 ]; do sleep 5; i=$((i + 1)); done
[ -s "$tmp/report.json" ] || { echo "no result after 5 minutes"; exit 1; }
python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["status"]); print("\n".join("  "+l for l in d["log"])); sys.exit(d["status"]!="ok")' "$tmp/report.json"
