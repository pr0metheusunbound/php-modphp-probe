#!/usr/bin/env python3
"""php_probe.py — что сервер рассказывает о своём PHP и не сидит ли он на уязвимой ветке.

Проверяет только то, что видно снаружи: заголовки ответа. Ничего не эксплуатирует.

    python3 php_probe.py --url https://example.com
    python3 php_probe.py --url https://example.com --json

Что показывает:
  * отдаётся ли версия PHP в X-Powered-By (это же признак expose_php = On);
  * ветка и версия, сравнение с исправленными сборками после двух критических RCE
    в mod_php (CVE-2026-151113, CVE-2026-150630);
  * похоже ли, что PHP работает как модуль Apache (mod_php) — по заголовку Server.

Коды выхода: 0 — версия не раскрывается или она исправлена, 1 — уязвимая версия
или раскрытая версия на EOL-ветке, 2 — версию определить не удалось.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
import urllib.request

# Исправленные сборки после релиза 17.12.2026 (CVE-2026-151113, CVE-2026-150630)
FIXED = {"8.2": "8.2.37", "8.3": "8.3.38", "8.4": "8.4.29", "8.5": "8.5.14", "8.6": "8.6.1"}
# Ветки, снятые с поддержки безопасности
EOL_MAJORS = {"5", "7"}
EOL_BRANCHES = {"8.0", "8.1"}


def is_eol(br: str) -> bool:
    if not br:
        return False
    return br.split(".")[0] in EOL_MAJORS or br in EOL_BRANCHES


def parse_version(value: str) -> tuple:
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", value or "")
    if not m:
        return ()
    return tuple(int(x) for x in m.groups())


def branch(v: tuple) -> str:
    if not v:
        return ""
    return f"{v[0]}.{v[1]}"


def compare(v: tuple, fixed: str) -> str:
    """'fixed' | 'vulnerable' | 'unknown'."""
    fv = parse_version(fixed)
    if not v or not fv:
        return "unknown"
    return "vulnerable" if v < fv else "fixed"


def fetch_headers(url: str, timeout: float) -> tuple:
    req = urllib.request.Request(url, method="GET",
                                 headers={"User-Agent": "php-modphp-probe/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return dict(r.headers), r.status, None
    except urllib.error.HTTPError as e:
        return dict(e.headers), e.code, None
    except Exception as e:  # noqa: BLE001
        return {}, None, f"{type(e).__name__}: {e}"


def analyze(headers: dict, status) -> dict:
    lower = {k.lower(): v for k, v in headers.items()}
    powered = lower.get("x-powered-by", "")
    server = lower.get("server", "")
    php_ver = parse_version(powered) if "php" in powered.lower() else ()
    br = branch(php_ver)
    fixed_for_branch = FIXED.get(br)
    state = "не раскрывается"
    if php_ver:
        if fixed_for_branch:
            state = compare(php_ver, fixed_for_branch)
        else:
            state = "неизвестная ветка"
    return {
        "status": status,
        "x_powered_by": powered,
        "server": server,
        "php_version": ".".join(map(str, php_ver)) if php_ver else "",
        "branch": br,
        "expose_php": bool(powered),
        "fixed_for_branch": fixed_for_branch or "",
        "state": state,
        "eol_branch": is_eol(br),
        "looks_like_apache": "apache" in server.lower(),
    }


def verdict(a: dict) -> tuple:
    if a["state"] == "vulnerable":
        return "ОБНОВИТЬ", (f"версия PHP {a['php_version']} ниже исправленной "
                            f"{a['fixed_for_branch']} — обе критические RCE в mod_php не закрыты")
    if a["eol_branch"]:
        return "ОБНОВИТЬ", f"ветка PHP {a['branch']} снята с поддержки безопасности"
    if a["state"] == "fixed":
        return "OK", f"версия {a['php_version']} не ниже исправленной {a['fixed_for_branch']}"
    if a["expose_php"]:
        return "ВНИМАНИЕ", "версия раскрывается, но ветку определить не удалось — проверить вручную"
    return "OK", "версия PHP снаружи не раскрывается"


def main() -> None:
    ap = argparse.ArgumentParser(description="Снаружи: версия PHP и уязвимая ли ветка")
    ap.add_argument("--url", required=True)
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    if not a.url.startswith(("http://", "https://")):
        raise SystemExit("нужен http(s) URL")

    headers, status, err = fetch_headers(a.url, a.timeout)
    if err:
        raise SystemExit(f"запрос не удался: {err}")

    info = analyze(headers, status)
    v, why = verdict(info)

    if a.json:
        print(json.dumps({"url": a.url, **info, "verdict": v, "reason": why},
                         ensure_ascii=False, indent=2))
    else:
        print(f"цель: {a.url}  (HTTP {status})")
        print(f"  Server:        {info['server'] or '—'}")
        print(f"  X-Powered-By:  {info['x_powered_by'] or '—'}")
        print(f"  версия PHP:    {info['php_version'] or 'не раскрывается'}"
              + (f" (ветка {info['branch']})" if info["branch"] else ""))
        print(f"  исправленная:  {info['fixed_for_branch'] or '—'}")
        print(f"  похоже на Apache: {'да' if info['looks_like_apache'] else 'нет'}")
        print(f"\nвердикт: {v} — {why}")
        if v != "OK":
            print("что делать: обновить PHP до исправленной сборки ветки; отдавать статические"
                  " страницы ошибок вместо PHP-скриптов как временную меру; в php.ini expose_php = Off")
    sys.exit(0 if v == "OK" else (1 if v == "ОБНОВИТЬ" else 2))


if __name__ == "__main__":
    main()
