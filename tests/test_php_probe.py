"""Изолированные проверки разбора и HTTP на 127.0.0.1 без реальных установок PHP."""
import contextlib
import io
import json
import os
from pathlib import Path
import sys
import threading
import unittest
from email.message import Message
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import php_probe as probe


def analyze(value):
    return probe.analyze({"X-Powered-By": value}, 200)


class Parsing(unittest.TestCase):
    def test_all_five_release_boundaries(self):
        for branch, patch_level in [("8.2", 37), ("8.3", 38), ("8.4", 29), ("8.5", 14), ("8.6", 1)]:
            for delta in (-1, 0, 1):
                case = f"PHP/{branch}.{patch_level + delta}"
                with self.subTest(case=case):
                    r = analyze(case)
                    self.assertEqual(r["fixed_for_branch"], f"{branch}.{patch_level}")
                    self.assertEqual(r["state"], "below" if delta < 0 else "at_or_above")
                    self.assertEqual(r["exit_code"], int(delta < 0))

    def test_eol(self):
        for v in ["4.4.1", "5.6.40", "7.2.34", "7.4.33", "8.0.30", "8.1.25"]:
            r = analyze("PHP/" + v)
            self.assertEqual((r["state"], r["exit_code"], r["eol_branch"]), ("eol", 1, True))

    def test_header_case(self):
        self.assertEqual(probe.analyze({"x-powered-BY": " php/8.4.29 "}, 200)["php_version"], "8.4.29")

    def test_express(self):
        self.assertIsNone(analyze("Express")["php_version"])
        self.assertEqual(analyze("Express")["exit_code"], 2)

    def test_conflicting(self):
        fields = Message()
        fields["X-Powered-By"] = "PHP/8.4.29"
        fields["x-powered-by"] = "PHP/7.4.33"
        self.assertEqual(probe.analyze(fields, 200)["state"], "ambiguous")

    def test_suffix_and_ambiguous(self):
        for value in ["", "PHP/8.4", "PHP/8.4.29RC1", "PHP/8.4.29-dev", "PHP/8.4.28-1ubuntu1",
                      "Foo/1.2.3 PHP/8.4.29", "PHP/8.4.29, PHP/8.3.38"]:
            with self.subTest(value=value):
                r = analyze(value)
                self.assertEqual((r["state"], r["exit_code"]), ("unparsed", 2))

    def test_unknown_branch(self):
        self.assertEqual(analyze("PHP/9.0.0")["state"], "unknown_branch")
        self.assertIsNone(analyze("PHP/9.0.0")["eol_branch"])

    def test_no_sapi_assumption(self):
        for server in ["Apache", "nginx"]:
            r = probe.analyze({"Server": server, "X-Powered-By": "PHP/8.4.28"}, 200)
            self.assertEqual(r["state"], "below")
            self.assertNotIn("уязвим", r["reason"])
            self.assertNotIn("expose_php", r)

    def test_request_failure(self):
        with patch.object(probe, "fetch_headers", side_effect=TimeoutError("timeout")), \
             contextlib.redirect_stdout(io.StringIO()) as stdout:
            self.assertEqual(probe.main(["--url", "https://example.invalid", "--json"]), 2)
            self.assertEqual(json.loads(stdout.getvalue())["state"], "request_error")

    def test_bad_inputs(self):
        for url in ["file:///tmp/x", "https://", "http://user:pass@localhost"]:
            with self.assertRaises(ValueError):
                probe.fetch_headers(url, 1)


CASES = {
    "/old": (200, "PHP/7.4.33", "eol", 1),
    "/before": (200, "PHP/8.4.28", "below", 1),
    "/release": (200, "PHP/8.4.29", "at_or_above", 0),
    "/hidden": (200, None, "missing", 2),
    "/unavailable": (503, None, "http_error", 2),
    "/express": (200, "Express", "unparsed", 2),
    "/candidate": (200, "PHP/8.4.29RC1", "unparsed", 2),
    "/redirect": (302, None, "http_error", 2),
    "/missing": (404, "PHP/8.4.29", "http_error", 2),
}


class Fixture(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.paths.append(self.path)
        status, value, _, _ = CASES[self.path]
        self.send_response(status)
        if value:
            self.send_header("X-Powered-By", value)
        if status == 302:
            self.send_header("Location", "/release")
        self.end_headers()

    def log_message(self, *args):
        pass


class LocalHTTP(unittest.TestCase):
    def test_local_responses(self):
        with HTTPServer(("127.0.0.1", 0), Fixture) as srv, patch.dict(
                os.environ, {"no_proxy": "*", "NO_PROXY": "*"}):
            srv.paths = []
            worker = threading.Thread(target=srv.serve_forever, args=(0.02,), daemon=True)
            worker.start()
            try:
                for path, (status, value, state, code) in CASES.items():
                    with self.subTest(path=path):
                        srv.paths.clear()
                        url = f"http://127.0.0.1:{srv.server_port}{path}"
                        with contextlib.redirect_stdout(io.StringIO()) as out:
                            exit_code = probe.main(["--url", url, "--json"])
                        obj = json.loads(out.getvalue())
                        self.assertEqual(srv.paths, [path])
                        self.assertEqual((exit_code, obj["exit_code"]), (code, code))
                        self.assertEqual((obj["status"], obj["state"]), (status, state))
                        print(f"HTTP {status:3}  {value or '—':18} {state:16} {code}")
            finally:
                srv.shutdown()
                worker.join()


if __name__ == "__main__":
    unittest.main()
