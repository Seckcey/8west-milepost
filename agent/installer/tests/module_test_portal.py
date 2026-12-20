"""Loopback HTTPS fixture for the installed Windows service. Never issues a device action."""
import hashlib
import http.server
import json
import os
import pathlib
import re
import secrets
import socket
import shutil
import ssl
import struct
import sys
import threading
import time
import urllib.parse

root, execution, computer_use = map(pathlib.Path, sys.argv[1:4])
pins = {"execution": (execution, sys.argv[4]), "computer_use": (computer_use, sys.argv[5])}
chunked_modules = os.environ.get("MODULE_TEST_FRAMING") == "chunked"
seeded_token = root / "fixture-bearer"
bearer = seeded_token.read_text(encoding="ascii") if seeded_token.is_file() else secrets.token_hex(32)
expected_uid = (root / "fixture-uid").read_text(encoding="ascii") if seeded_token.is_file() else None
if expected_uid is None:
    (root / "msi-bearer").write_text(bearer, encoding="ascii")
issued_tokens = [bearer]
renewals = {}
enrollment = None
lock = threading.RLock()
cut = False


def record(kind, mode=None, **facts):
    with lock, (root / "evidence" / "events.jsonl").open("a", encoding="utf-8") as log:
        log.write(json.dumps(dict(kind=kind, at=time.time(), phase=mode if mode is not None else phase(), **facts)) + "\n")


def phase():
    return (root / "mode").read_text(encoding="ascii").strip()


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1" if chunked_modules else "HTTP/1.0"

    def setup(self):
        # Each request thread negotiates its own TLS connection before reading HTTP.
        self.request.settimeout(10)
        self.request.do_handshake()
        self.request.settimeout(None)
        super().setup()

    def log_message(self, *args):
        pass

    def reply(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def authorized(self):
        return self.headers.get("Authorization") == "Bearer " + bearer

    def do_POST(self):
        global enrollment, bearer
        size = int(self.headers.get("Content-Length", 0))
        if not 0 <= size <= 1024 * 1024:
            return self.reply(413, {})
        body = json.loads(self.rfile.read(size) or b"{}")
        path = urllib.parse.urlsplit(self.path).path
        if path in ("/fixture/check-evidence", "/fixture/check-deadline"):
            # Report a boolean only. Do not let an accidental log entry become an artifact.
            log = root / ("agent-log-deadline.pending" if path == "/fixture/check-deadline" else "agent-log.pending")
            if not log.is_file():
                return self.reply(200, {"clean": False})
            data = log.read_bytes()
            with lock:
                values = (*issued_tokens, enrollment)
            clean = all(value.encode() not in data and value.encode("utf-16-le") not in data
                        for value in values if value)
            return self.reply(200, {"clean": clean})
        if path == "/api/enroll.php":
            with lock:
                enrollment = body.get("enrollment_key")
                version = body.get("agent_version")
                authenticated = self.authorized()
                mode = phase()
                legacy = expected_uid is not None
                uid_matches = legacy and body.get("agent_uid") == expected_uid
                record("enroll", mode=mode, version=version if isinstance(version, str) and re.fullmatch(r"[0-9]{1,8}(?:\.[0-9]{1,8}){2}", version) else "unreported",
                       authenticated=authenticated, **({"uid_matches": uid_matches} if legacy else {}))
                if legacy and mode in ("x86-core", "legacy-core"):
                    if not authenticated or not uid_matches:
                        return self.reply(403, {})
                    if mode in renewals:
                        return self.reply(409, {})
                    bearer = secrets.token_hex(32)
                    renewals[mode] = bearer
                    issued_tokens.append(bearer)
                    # Private comparator for the on-disk state. Only booleans go in the ledger.
                    pending = root / (mode + ".pending-token")
                    pending.write_text(bearer, encoding="ascii")
                    pending.replace(root / (mode + ".issued-token"))
                return self.reply(200, {"ok": True, "token": bearer, "heartbeat_secs": 10})
        if not self.authorized():
            return self.reply(401, {})
        if path == "/api/heartbeat.php":
            # Record every body and all of its field names. Only the three
            # explicitly safe diagnostic fields may publish their values.
            safe = {key: value if key in ("modules", "capabilities", "agent_version") else "[redacted]"
                    for key, value in body.items()}
            status = body.get("rustdesk_status") or {}
            response = {"ok": True, "pending_jobs": 0, "agent_id": 73,
                        "rustdesk": {"relay_host": "127.0.0.1", "relay_key": "local-fixture"}}
            with lock:
                # A renewal may have replaced the bearer since the first authorization check.
                if not self.authorized():
                    return self.reply(401, {})
                mode = phase()
                legacy_facts = ({"agent_id": response["agent_id"], "renewed_bearer": renewals.get(mode) == bearer}
                                if expected_uid is not None else {})
                record("heartbeat", mode=mode, modules=body.get("modules", []), capabilities=body.get("capabilities", []),
                       version=body.get("agent_version"), body=safe, rust_installed=status.get("installed") is True,
                       rust_id=status.get("id_present") is True, rust_state=status.get("provision_status"), **legacy_facts)
            if seeded_token.is_file():
                # The historical upgrade fixture owns its pre-existing relay configuration.
                del response["rustdesk"]
            directive = root / "directive.json"
            if (directive.is_file() and "modules_v1" in body.get("capabilities", [])
                    and body.get("agent_version") == "1.28.0"):
                response["update"] = json.loads(directive.read_bytes())
                record("offer")
            return self.reply(200, response)
        if path == "/api/endpoint_terminal.php":
            operation = body.get("operation")
            if operation == "terminal_delivery_capabilities":
                return self.reply(200, {"ok": True, "state": "unsupported"})
            if operation == "terminal_poll":
                record("terminal_poll")
            return self.reply(200, {"ok": True, "state": "idle"})
        return self.reply(200, {"ok": True, "jobs": []})

    def do_GET(self):
        global cut
        uri = urllib.parse.urlsplit(self.path)
        if uri.path == "/api/agent_update.php" and self.authorized():
            directive = json.loads((root / "directive.json").read_bytes())
            if self.path != urllib.parse.urlsplit(directive["url"]).path + "?" + urllib.parse.urlsplit(directive["url"]).query:
                return self.reply(404, {})
            package = root / "update.msi"
            record("package")
            self.send_response(200)
            self.send_header("Content-Length", str(package.stat().st_size))
            self.end_headers()
            with package.open("rb") as source:
                shutil.copyfileobj(source, self.wfile)
            return
        if uri.path != "/api/agent_module.php" or not self.authorized():
            return self.reply(404, {})
        query = urllib.parse.parse_qs(uri.query)
        name = query.get("name", [""])[0]
        if name == "rustdesk" and name not in pins:
            media = root / "rustdesk-trust" / "rustdesk-setup.exe"
            if not media.is_file():
                return self.reply(404, {})
            pins[name] = media, hashlib.sha256(media.read_bytes()).hexdigest()
        if name not in pins or query != {"name": [name], "sha256": [pins[name][1]]}:
            return self.reply(404, {})
        path = pins[name][0]
        size = path.stat().st_size
        header = self.headers.get("Range")
        if header and not (header.startswith("bytes=") and header.endswith("-") and header[6:-1].isascii() and header[6:-1].isdigit()):
            return self.reply(416, {})
        offset = int(header[6:-1]) if header else 0
        if offset >= size:
            return self.reply(416, {})
        mode = phase()
        record("module", mode=mode, name=name, offset=offset, framing="chunked" if chunked_modules else "content-length")
        with lock:
            interrupt = mode == "fetch" and name == "execution" and not cut
            if interrupt:
                cut = True
        self.send_response(206 if header else 200)
        if header:
            self.send_header("Content-Range", f"bytes {offset}-{size-1}/{size}")
        self.send_header("Content-Type", "application/octet-stream")
        if chunked_modules:
            self.send_header("Transfer-Encoding", "chunked")
        else:
            self.send_header("Content-Length", str(size - offset))
        self.end_headers()
        sent = 0
        with path.open("rb") as source:
            source.seek(offset)
            while chunk := source.read(256 * 1024):
                if mode == "tamper" and sent == 0:
                    chunk = bytes([chunk[0] ^ 1]) + chunk[1:]
                if chunked_modules:
                    self.wfile.write(f"{len(chunk):x}\r\n".encode("ascii"))
                self.wfile.write(chunk)
                if chunked_modules:
                    self.wfile.write(b"\r\n")
                sent += len(chunk)
                if interrupt and sent >= 8 * 1024 * 1024:
                    self.wfile.flush()
                    time.sleep(0.3)
                    self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("HH", 1, 0))
                    self.close_connection = True
                    self.connection.close()
                    return
                if mode == "fetch":
                    time.sleep(0.06)
        if chunked_modules:
            self.wfile.write(b"0\r\n\r\n")


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = ssl.TLSVersion.TLSv1_2
context.load_cert_chain(root / "cert.pem", root / "private.pem")
# SSLSocket.accept inherits this flag. Keep the single accept loop free to dispatch other clients.
server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
(root / "port").write_text(str(server.server_port), encoding="ascii")
server.serve_forever()
