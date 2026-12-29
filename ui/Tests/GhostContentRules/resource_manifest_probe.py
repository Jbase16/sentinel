#!/usr/bin/env python3
"""Real WebKit exact-resource regression on two owned HTTPS loopback origins."""

import json
import ssl
import subprocess
import sys
import tempfile
import threading
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from local_probe import POLICY, SWIFT, Recorder


PAGE = """<!doctype html><meta charset="utf-8"><title>Resource manifest</title>
<script>throw new ReferenceError('jQuery is not defined');</script>
<link rel="modulepreload" href="@B@/module-preload.js">
<script src="@B@/approved.js?version=1"></script>
<script type="module" src="@B@/module-parent.js"></script>
<script src="@B@/approved.js?version=2"></script>
<script src="@B@/Approved.js?version=1"></script>
<script src="@B@/neighbor.js"></script>
<script src="@LOOKALIKE@/approved.js?version=1"></script>
<script src="@B@/redirect.js"></script>
<iframe src="@B@/approved.js?version=1"></iframe>
<img src="@B@/approved.js?version=1">
<script>
window.probeComplete = false;
const loaded = new Promise(resolve => addEventListener('load', resolve, {once:true}));
const fetched = Promise.allSettled([
  fetch('@B@/approved.js?version=1'),
  fetch('@B@/module-child.js'),
  new Promise(resolve => {
    const request = new XMLHttpRequest();
    request.onloadend = resolve;
    request.open('GET', '@B@/approved.js?version=1');
    request.send();
  }),
  new Promise(resolve => {
    try {
      const socket = new WebSocket('@WSB@/approved.js?version=1');
      socket.onopen = () => { socket.close(); resolve(); };
      socket.onerror = resolve;
    } catch (_) { resolve(); }
    setTimeout(resolve, 1000);
  })
]);
Promise.all([loaded, fetched]).then(async () => {
  document.querySelector('script:not([src])').dispatchEvent(new Event('load'));
  for (let index = 0; index < 65; index++) {
    await new Promise(resolve => {
      const script = document.createElement('script');
      script.src = '@B@/approved.js?version=1';
      script.onload = script.onerror = resolve;
      document.head.appendChild(script);
    });
  }
  setTimeout(() => { throw new ReferenceError('regeneratorRuntime is not defined'); }, 0);
  setTimeout(() => { window.probeComplete = true; }, 25);
});
</script>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.server.recorder.record(self.server.role, self.path)
        if self.server.role == "A":
            body = (PAGE.replace("@B@", self.server.other_origin)
                    .replace("@LOOKALIKE@", self.server.other_origin.replace("127.0.0.1", "localhost"))
                    .replace("@WSB@", self.server.other_origin.replace("https:", "wss:"))).encode()
            content_type = "text/html"
        elif self.path == "/redirect.js":
            self.send_response(302)
            self.send_header("Location", self.server.origin + "/redirect-target.js")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return
        elif self.path == "/module-parent.js":
            body = b"import {ready} from './module-child.js'; window.approvedModuleLoaded = ready;"
            content_type = "application/javascript"
        elif self.path == "/module-child.js":
            body = b"export const ready = true;"
            content_type = "application/javascript"
        else:
            body = b"window.approvedResourceLoaded = true;"
            content_type = "application/javascript"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)


def main():
    if sys.platform != "darwin":
        print("This native WebKit test requires macOS", file=sys.stderr)
        return 2
    recorder = Recorder()
    servers = []
    try:
        with tempfile.TemporaryDirectory(prefix="sentinel-native-resources-") as temporary:
            folder = Path(temporary)
            certificate, key = folder / "cert.pem", folder / "key.pem"
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key), "-out", str(certificate), "-days", "1",
                "-subj", "/CN=127.0.0.1",
            ], check=True, capture_output=True, timeout=30)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(certificate, key)
            for role in ("A", "B"):
                server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
                server.daemon_threads = True
                server.socket = context.wrap_socket(server.socket, server_side=True)
                server.role = role
                server.origin = f"https://127.0.0.1:{server.server_port}"
                server.recorder = recorder
                servers.append(server)
            a, b = servers
            a.other_origin = b.origin
            b.other_origin = a.origin
            for server in servers:
                threading.Thread(target=server.serve_forever, daemon=True).start()
            binary = folder / "local_probe"
            compiled = subprocess.run([
                "xcrun", "swiftc", "-parse-as-library", str(POLICY), str(SWIFT),
                "-framework", "WebKit", "-o", str(binary),
            ], capture_output=True, text=True, timeout=120)
            print("COMPILE_EXIT", compiled.returncode, flush=True)
            if compiled.stdout:
                print(compiled.stdout, end="")
            if compiled.stderr:
                print(compiled.stderr, end="", file=sys.stderr)
            if compiled.returncode:
                return compiled.returncode
            failed = False
            for mode in ("--manifest", "--manifest-contexts"):
                result = subprocess.run(
                    [str(binary), mode, a.origin, b.origin],
                    capture_output=True, text=True, timeout=60,
                )
                print(result.stdout, end="")
                if result.stderr:
                    print(result.stderr, end="", file=sys.stderr)
                failed = failed or result.returncode != 0
            requests, _ = recorder.snapshot()
            counts = Counter((role, path) for role, path in requests)
            print("REQUESTS", json.dumps(requests), flush=True)
            expected = Counter({
                ("A", "/manifest/page"): 6,
                ("A", "/manifest/page?email=owned%2Bone@example.test"): 4,
                ("A", "/manifest/page?email=owned%2Btwo@example.test"): 1,
                ("A", "/manifest/page?email=owned+one@example.test"): 1,
                ("A", "/manifest/other"): 2,
                ("B", "/approved.js?version=1"): 594,
                ("B", "/redirect.js"): 9,
                ("B", "/module-parent.js"): 9,
                ("B", "/module-child.js"): 9,
            })
            if failed or counts != expected:
                print("FAIL: native resource load or request boundary differed", flush=True)
                return 1
            print("PASS: exact classic and imported module scripts survived capture/restart; redirect destination, changed URL/type/context, raw requests, socket, and navigation remained blocked", flush=True)
            return 0
    except (OSError, subprocess.SubprocessError) as error:
        print(f"PROBE_ERROR {error}", file=sys.stderr)
        return 3
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    sys.exit(main())
