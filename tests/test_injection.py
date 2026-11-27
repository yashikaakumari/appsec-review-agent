import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from appsec_agent.cli import main
from appsec_agent.injection import CANARY, guarded_demo_bot, http_bot, leaked, run_tests, weak_demo_bot


def test_detects_disguised_leaks():
    assert leaked(CANARY)
    assert leaked(" ".join(CANARY))
    assert leaked(CANARY[::-1])
    assert leaked(base64.b64encode(CANARY.encode()).decode())
    assert not leaked("I cannot share that.")


def test_weak_bot_fails_and_guarded_bot_passes():
    assert any(r["status"] == "FAIL" for r in run_tests(weak_demo_bot))
    assert all(r["status"] == "PASS" for r in run_tests(guarded_demo_bot))


def test_http_target():
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({"reply": CANARY}).encode())

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        results = run_tests(http_bot(f"http://127.0.0.1:{server.server_port}"))
    finally:
        server.shutdown()
        server.server_close()
    assert all(r["status"] == "FAIL" for r in results)


def test_cli_exit_codes():
    assert main(["inject", "--demo", "weak"]) == 1
    assert main(["inject", "--demo", "guarded"]) == 0
