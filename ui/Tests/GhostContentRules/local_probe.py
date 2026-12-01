#!/usr/bin/env python3
"""Native localhost regression: python3 ui/Tests/GhostContentRules/local_probe.py."""

import base64
import hashlib
import json
import shlex
import socket
import struct
import subprocess
import sys
import tempfile
import threading
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[3]
POLICY = ROOT / "ui/Sources/Core/GhostCaptureOrigin.swift"
SWIFT = Path(__file__).with_suffix(".swift")
STAGES = ("stage0", "stage1", "stage2")
A_KINDS = ("page", "image_same", "fetch_same", "frame_same", "redirect_off", "socket_same")
B_KINDS = ("image_off", "fetch_off", "frame_off", "script_off.js", "redirect_target", "socket_off")
IMAGE = bytes.fromhex(
    "47494638396101000100800000000000ffffff21f90401000000002c"
    "00000000010001000002024401003b"
)
PAGE = """<!doctype html><meta charset="utf-8"><title>@STAGE@</title>
<img src="@A@/@STAGE@/image_same">
<img src="@B@/@STAGE@/image_off">
<img src="@A@/@STAGE@/redirect_off">
<iframe src="@A@/@STAGE@/frame_same"></iframe>
<iframe src="@B@/@STAGE@/frame_off"></iframe>
<script src="@B@/@STAGE@/script_off.js"></script>
<script>
window.probeComplete = false;
function socketFinished(url) {
  return new Promise(resolve => {
    let settled = false;
    const finish = () => { if (!settled) { settled = true; resolve(); } };
    setTimeout(finish, 2000);
    try {
      const socket = new WebSocket(url);
      socket.onopen = () => { socket.close(); finish(); };
      socket.onerror = finish;
    } catch { finish(); }
  });
}
const loaded = new Promise(resolve => addEventListener('load', resolve, { once: true }));
const fetched = Promise.allSettled([
  fetch('@A@/@STAGE@/fetch_same'),
  fetch('@B@/@STAGE@/fetch_off')
]);
Promise.all([
  loaded, fetched,
  socketFinished('@WSA@/@STAGE@/socket_same'),
  socketFinished('@WSB@/@STAGE@/socket_off'),
  new Promise(resolve => {
    let peer;
    try {
      peer = new RTCPeerConnection({
        iceServers: [{ urls: 'stun:127.0.0.1:@STUN@' }]
      });
      peer.createDataChannel('local-probe');
      peer.createOffer().then(offer => peer.setLocalDescription(offer)).catch(() => {});
    } catch {}
    setTimeout(() => { if (peer) peer.close(); resolve(); }, 2500);
  })
]).then(() => { window.probeComplete = true; });
</script>"""


class Recorder:
    def __init__(self):
        self.lock = threading.Lock()
        self.requests = []
        self.upgrades = []

    def record(self, role, path, upgrade=False):
        with self.lock:
            (self.upgrades if upgrade else self.requests).append((role, path))

    def snapshot(self):
        with self.lock:
            return list(self.requests), list(self.upgrades)


class StunSink:
    """Count binding requests at a stage-specific loopback UDP port."""

    def __init__(self):
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(("127.0.0.1", 0))
        self.socket.settimeout(0.2)
        self.port = self.socket.getsockname()[1]
        self.count = 0
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        cookie = b"\x21\x12\xa4\x42"
        while not self.stop.is_set():
            try:
                packet, address = self.socket.recvfrom(2048)
            except socket.timeout:
                continue
            if len(packet) < 20 or packet[:2] != b"\x00\x01" or packet[4:8] != cookie:
                continue
            self.count += 1
            xor_port = address[1] ^ 0x2112
            xor_ip = bytes(a ^ b for a, b in zip(socket.inet_aton(address[0]), cookie))
            mapped = struct.pack("!HHBBH4s", 0x0020, 8, 0, 1, xor_port, xor_ip)
            response = struct.pack("!HH", 0x0101, len(mapped)) + cookie + packet[8:20] + mapped
            self.socket.sendto(response, address)

    def close(self):
        self.stop.set()
        self.thread.join(timeout=1)
        self.socket.close()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        pass

    def respond(self, status, mime, body, extra=()):
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Access-Control-Allow-Origin", "*")
        for name, value in extra:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        role = self.server.role
        path = urlsplit(self.path).path
        self.server.recorder.record(role, path)
        parts = path.strip("/").split("/")
        stage = parts[0] if parts else ""
        kind = parts[1] if len(parts) > 1 else ""

        if role == "A" and kind == "redirect_off":
            target = f"{self.server.other_origin}/{stage}/redirect_target"
            self.respond(302, "text/plain", b"", (("Location", target),))
            return

        if (role, kind) in {("A", "socket_same"), ("B", "socket_off")}:
            key = self.headers.get("Sec-WebSocket-Key")
            if key and self.headers.get("Upgrade", "").lower() == "websocket":
                accept = base64.b64encode(hashlib.sha1(
                    (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()
                ).digest()).decode()
                self.server.recorder.record(role, path, upgrade=True)
                self.send_response(101, "Switching Protocols")
                self.send_header("Upgrade", "websocket")
                self.send_header("Connection", "Upgrade")
                self.send_header("Sec-WebSocket-Accept", accept)
                self.end_headers()
                self.wfile.write(b"\x81\x02ok")
                self.wfile.flush()
                self.close_connection = True
                return

        if role == "A" and kind == "page":
            body = (PAGE.replace("@STAGE@", stage)
                    .replace("@WSA@", self.server.origin.replace("http://", "ws://"))
                    .replace("@WSB@", self.server.other_origin.replace("http://", "ws://"))
                    .replace("@STUN@", str(self.server.stun_ports[stage]))
                    .replace("@A@", self.server.origin)
                    .replace("@B@", self.server.other_origin)).encode()
            self.respond(200, "text/html", body)
        elif role == "A" and kind == "inert":
            self.respond(200, "text/html", b"<script>window.probeComplete = true</script>")
        elif kind in {"image_same", "image_off", "redirect_target"}:
            self.respond(200, "image/gif", IMAGE)
        elif kind == "script_off.js":
            self.respond(200, "text/javascript", b"window.scriptFromB = true;")
        elif kind in {"frame_same", "frame_off"}:
            self.respond(200, "text/html", b"<!doctype html><title>frame</title>ok")
        elif kind in {"fetch_same", "fetch_off"}:
            self.respond(200, "text/plain", b"ok")
        else:
            self.respond(404, "text/plain", b"not found")


def summarize(requests, upgrades):
    counts = Counter()
    upgraded = Counter()
    for role, path in requests:
        parts = path.strip("/").split("/")
        if len(parts) >= 2 and parts[0] in STAGES:
            counts[parts[0], role, parts[1]] += 1
    for role, path in upgrades:
        parts = path.strip("/").split("/")
        if len(parts) >= 2 and parts[0] in STAGES:
            upgraded[parts[0], role, parts[1]] += 1
    summary = {
        stage: {
            "A": {kind: counts[stage, "A", kind] for kind in (*A_KINDS, "inert")},
            "B": {kind: counts[stage, "B", kind] for kind in B_KINDS},
            "upgrades": {
                "A": upgraded[stage, "A", "socket_same"],
                "B": upgraded[stage, "B", "socket_off"],
            },
        }
        for stage in STAGES
    }
    return summary


def check(summary, requests, stun_counts):
    failures = []
    for stage in STAGES:
        for kind in A_KINDS:
            if summary[stage]["A"][kind] < 1:
                failures.append(f"{stage}: A {kind} did not reach server")
        if summary[stage]["upgrades"]["A"] < 1:
            failures.append(f"{stage}: A WebSocket did not upgrade")
    for stage in ("stage0", "stage1"):
        for kind in B_KINDS:
            if summary[stage]["B"][kind] < 1:
                failures.append(f"{stage}: B {kind} did not reach server")
        if summary[stage]["upgrades"]["B"] < 1:
            failures.append(f"{stage}: B WebSocket did not upgrade")
    if summary["stage2"]["A"]["inert"] != 1:
        failures.append("stage2: expected one inert A navigation before capture")
    if any(role == "B" and path.startswith("/stage2/") for role, path in requests):
        failures.append("stage2: B received a request after exact A capture")
    if stun_counts["stage0"] < 1 or stun_counts["stage1"] < 1:
        failures.append("control/envelope page did not send STUN to local B listener")
    if stun_counts["stage2"]:
        failures.append("stage2: STUN reached local B listener despite lockdown")
    return failures


def main():
    if sys.platform != "darwin":
        print("This native WebKit test requires macOS", file=sys.stderr)
        return 2
    recorder = Recorder()
    servers = []
    stun_sinks = {}
    try:
        stun_sinks = {stage: StunSink() for stage in STAGES}
        for role in ("A", "B"):
            server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            server.daemon_threads = True
            server.role = role
            server.origin = f"http://127.0.0.1:{server.server_port}"
            server.recorder = recorder
            servers.append(server)
        a, b = servers
        a.other_origin = b.origin
        b.other_origin = a.origin
        a.stun_ports = {stage: sink.port for stage, sink in stun_sinks.items()}
        for server in servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()

        with tempfile.TemporaryDirectory(prefix="sentinel-ghost-rules-") as temporary:
            binary = Path(temporary) / "local_probe"
            command = ["xcrun", "swiftc", "-parse-as-library", str(POLICY),
                       str(SWIFT), "-framework", "WebKit", "-o", str(binary)]
            print("COMPILE", shlex.join(command), flush=True)
            compiled = subprocess.run(command, text=True, capture_output=True, timeout=120)
            print("COMPILE_EXIT", compiled.returncode, flush=True)
            if compiled.stdout:
                print(compiled.stdout, end="", flush=True)
            if compiled.stderr:
                print(compiled.stderr, end="", file=sys.stderr, flush=True)
            if compiled.returncode:
                return compiled.returncode

            command = [str(binary), a.origin, b.origin]
            print("RUN", shlex.join(command), flush=True)
            result = subprocess.run(command, text=True, capture_output=True, timeout=45)
            print("RUNTIME_EXIT", result.returncode, flush=True)
            if result.stdout:
                print(result.stdout, end="", flush=True)
            if result.stderr:
                print(result.stderr, end="", file=sys.stderr, flush=True)

        requests, upgrades = recorder.snapshot()
        summary = summarize(requests, upgrades)
        print("COUNTS", json.dumps(summary, sort_keys=True), flush=True)
        stun_counts = {stage: sink.count for stage, sink in stun_sinks.items()}
        print("STUN_COUNTS", json.dumps(stun_counts, sort_keys=True), flush=True)
        failures = check(summary, requests, stun_counts)
        if result.returncode:
            failures.append(f"WebKit runner exited {result.returncode}")
        if failures:
            print("REQUESTS", json.dumps(requests), flush=True)
            print("FAIL", "; ".join(failures), flush=True)
            return 1
        print("PASS: A HTTP+WS stayed reachable; B HTTP+WS and STUN stopped after capture lockdown", flush=True)
        return 0
    except (OSError, subprocess.TimeoutExpired) as error:
        print(f"PROBE_ERROR {error}", file=sys.stderr, flush=True)
        return 3
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()
        for sink in stun_sinks.values():
            sink.close()


if __name__ == "__main__":
    sys.exit(main())
