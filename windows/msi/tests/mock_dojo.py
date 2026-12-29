"""A stand-in for DefectDojo: HTTPS with a certificate from its own CA, like defectdojo/server/setup.sh makes.

    python mock_dojo.py <folder> [port]

Writes the CA to <folder>/defectdojo-ca.crt, every upload to <folder>/uploads.jsonl, and what the agent
does with its actions to <folder>/actions.jsonl. The actions that wait are the lines of <folder>/waiting.txt.
"""
import json
import re
import ssl
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

KEY = "0123456789abcdef0123456789abcdef01234567"
ADMIN_KEY = "fedcba9876543210fedcba9876543210fedcba98"
GROUPS = ["Linux servers", "Windows servers", "Windows 11"]
work = Path(sys.argv[1])
lock, last = threading.Lock(), 0
port = int(sys.argv[2]) if len(sys.argv) > 2 else 8443


def certificates():
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=work, check=True, capture_output=True)

    (work / "ca.cnf").write_text("[req]\ndistinguished_name=dn\nx509_extensions=ca\nprompt=no\n[dn]\nCN=DefectDojo local CA (test)\n"
                                 "[ca]\nbasicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n")
    openssl("req", "-x509", "-new", "-nodes", "-newkey", "rsa:2048", "-sha256", "-days", "30", "-config", "ca.cnf",
            "-keyout", "ca.key", "-out", "defectdojo-ca.crt")
    (work / "srv.cnf").write_text("[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=dojo.test\n")
    (work / "ext").write_text("subjectAltName=IP:127.0.0.1,DNS:dojo.test\nbasicConstraints=critical,CA:FALSE\n"
                              "keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n")
    openssl("req", "-new", "-nodes", "-newkey", "rsa:2048", "-config", "srv.cnf", "-keyout", "srv.key", "-out", "srv.csr")
    openssl("x509", "-req", "-in", "srv.csr", "-CA", "defectdojo-ca.crt", "-CAkey", "ca.key", "-CAcreateserial",
            "-days", "20", "-sha256", "-extfile", "ext", "-out", "srv.crt")
    (work / "chain.crt").write_text((work / "srv.crt").read_text() + (work / "defectdojo-ca.crt").read_text())


class Dojo(BaseHTTPRequestHandler):
    def reply(self, code, doc):
        body = json.dumps(doc).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def key_ok(self):
        if self.headers.get("Authorization") in (f"Token {KEY}", f"Token {ADMIN_KEY}"):
            return True
        self.reply(401, {"detail": "Invalid token."})
        return False

    def do_GET(self):
        if not self.key_ok():
            return
        if self.path.startswith("/api/v2/user_profile/"):
            admin = ADMIN_KEY in self.headers["Authorization"]
            self.reply(200, {"user": {"username": "admin" if admin else "vulnagent", "is_superuser": admin, "is_staff": admin}})
        elif self.path.startswith("/api/v2/product_types/"):
            self.reply(200, {"count": len(GROUPS), "results": [{"id": i, "name": n} for i, n in enumerate(GROUPS, 1)]})
        else:
            self.reply(404, {"detail": "Not found."})

    def action(self, step, sent):
        global last
        reply = {"ok": True}
        with lock:
            if step == "take":
                waiting = work / "waiting.txt"
                names = waiting.read_text().split() if waiting.exists() else []
                reply = {"action": None}
                if names:
                    last += 1
                    waiting.write_text("\n".join(names[1:]))
                    reply = {"action": {"id": last, "name": names[0], "asked_by": "admin"}}
            with open(work / "actions.jsonl", "a", encoding="utf-8") as f:
                f.write(json.dumps({"step": step, **sent, "action": (reply.get("action") or {}).get("name")}) + "\n")
        self.reply(200, reply)

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"])).decode("utf-8", "replace")
        if not self.key_ok():
            return
        if self.path.startswith("/api/v2/vulnagent/actions/"):
            return self.action(self.path.split("/")[-2], json.loads(body))
        fields = dict(re.findall(r'name="([a-z_]+)"\r\n(?:[^\r\n]+\r\n)*\r\n([^\r\n]*)\r\n', body))
        with open(work / "uploads.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps({k: fields.get(k) for k in ("product_type_name", "product_name", "engagement_name", "test_title")}) + "\n")
        self.reply(201, {"test_id": 1, "statistics": {}})


work.mkdir(parents=True, exist_ok=True)
certificates()
srv = ThreadingHTTPServer(("127.0.0.1", port), Dojo)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(work / "chain.crt", work / "srv.key")
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
print("ready", flush=True)
srv.serve_forever()
