"""A stand-in for DefectDojo that keeps what it is sent.

    python mock_dojo.py <folder> <port>

Upload number N goes to <folder>/upload-N.txt, as it came in. While <folder>/answer.txt exists, its
first line is the HTTP status of the answer and the rest the body.
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

work = Path(sys.argv[1])
work.mkdir(parents=True, exist_ok=True)


class Dojo(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        n = len(list(work.glob("upload-*.txt"))) + 1
        head = f"{self.path}\n{self.headers['Authorization']}\n".encode()
        (work / f"upload-{n}.txt").write_bytes(head + body)
        status, reply = 201, json.dumps({"test_id": 7, "statistics": {"delta": {"created": {"total": {"total": 2}}}}})
        answer = work / "answer.txt"
        # like DefectDojo: the group doesn't matter when the test is named
        if answer.exists() and b'name="test"' not in body:
            first, reply = answer.read_text().split("\n", 1)
            status = int(first)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply.encode())


srv = HTTPServer(("127.0.0.1", int(sys.argv[2])), Dojo)
print("ready", flush=True)
srv.serve_forever()
