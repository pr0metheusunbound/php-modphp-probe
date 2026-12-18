#!/usr/bin/env python3
"""tests/test_php_probe.py — проверка анализатора на локальных целях.

Поднимает три сервера: уязвимая версия, исправленная, без заголовка.
Запуск: python3 tests/test_php_probe.py
"""
from __future__ import annotations

import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import php_probe as p  # noqa: E402

CASES = {
    "vuln": {"X-Powered-By": "PHP/7.4.33", "Server": "Apache/2.4.62"},
    "fixed": {"X-Powered-By": "PHP/8.4.29", "Server": "Apache/2.4.62"},
    "hidden": {"Server": "nginx"},
}


def make_handler(headers):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            self.send_response(200)
            for k, v in headers.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(b"ok")
    return H


def main() -> int:
    fails = []
    for name, hdrs in CASES.items():
        srv = HTTPServer(("127.0.0.1", 0), make_handler(hdrs))
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            h, status, err = p.fetch_headers(f"http://127.0.0.1:{port}/", 5.0)
            if err:
                fails.append(f"{name}: {err}"); continue
            info = p.analyze(h, status)
            v, why = p.verdict(info)
            print(f"  {name:<8} → {v:<10} {why}")
            expect = {"vuln": "ОБНОВИТЬ", "fixed": "OK", "hidden": "OK"}[name]
            if v != expect:
                fails.append(f"{name}: ожидалось {expect}, получено {v}")
        finally:
            srv.shutdown()

    # отдельно: ветка без фикса в таблице
    info = p.analyze({"X-Powered-By": "PHP/7.2.34", "Server": "Apache"}, 200)
    print(f"  branch   → {p.verdict(info)[0]:<10} {p.verdict(info)[1]}")
    if p.verdict(info)[0] != "ОБНОВИТЬ":
        fails.append("ветка 7.2 должна требовать обновления")

    if fails:
        print("\nПРОВАЛ:")
        for f in fails:
            print("  -", f)
        return 1
    print("\nвсе проверки пройдены")
    return 0


if __name__ == "__main__":
    sys.exit(main())
