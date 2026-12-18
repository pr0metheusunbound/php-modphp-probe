#!/usr/bin/env python3
"""Сверка заголовка своего веб-приложения с выпусками PHP от 17.12.2026."""
from __future__ import annotations

import argparse
import http.client
import json
import math
import re
import sys
import urllib.error
import urllib.request
from urllib.parse import urlsplit

# Только два бюллетеня от 17 декабря. Не таблица последних доступных версий.
FIXED = {"8.2": "8.2.37", "8.3": "8.3.38", "8.4": "8.4.29",
         "8.5": "8.5.14", "8.6": "8.6.1"}
EOL = {"4", "5", "7"}
NOTICE = ("По HTTP-заголовку нельзя подтвердить mod_php, конфигурацию "
          "и наличие патча. Сверьте пакет с бюллетенем поставщика.")
VERSION = re.compile(r"PHP/([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,5})", re.I)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Одна проверка не переходит на другую страницу или другой хост."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch_headers(url, timeout):
    parts = urlsplit(url)
    if (parts.scheme not in ("http", "https") or not parts.hostname
            or parts.username is not None or parts.port == 0):
        raise ValueError("Нужен HTTP(S) URL без учётных данных")
    req = urllib.request.Request(url, method="GET",
                                 headers={"User-Agent": "php-modphp-probe/1.1"})
    try:
        with urllib.request.build_opener(NoRedirect).open(req, timeout=timeout) as r:
            return r.headers, r.status
    except urllib.error.HTTPError as exc:
        with exc:
            return exc.headers, exc.code


def analyze(headers, status):
    # HTTPMessage.items() сохраняет повторы. Не сворачиваем их в dict.
    fields = [str(v).strip() for k, v in headers.items() if k.lower() == "x-powered-by"]
    info = dict(status=status, x_powered_by=fields, php_version=None, branch=None,
                fixed_for_branch=None, eol_branch=None, notice=NOTICE)

    def result(state, code, reason):
        return dict(info, state=state, exit_code=code, reason=reason)

    if not 200 <= status < 300:
        return result("http_error", 2, f"HTTP {status}. Сравнение не выполнено")
    if not fields:
        return result("missing", 2, "Заголовка X-Powered-By в ответе нет")
    if len(fields) != 1:
        return result("ambiguous", 2, "Несколько X-Powered-By. Проверьте источник заголовков")
    match = VERSION.fullmatch(fields[0])
    if not match:
        return result("unparsed", 2, "Нет однозначной версии PHP в формате PHP/X.Y.Z")
    version = tuple(map(int, match.groups()))
    major, minor, _ = version
    br = f"{major}.{minor}"
    full = ".".join(map(str, version))
    threshold = FIXED.get(br)
    info.update(php_version=full, branch=br, fixed_for_branch=threshold)
    if str(major) in EOL or br in ("8.0", "8.1"):
        info["eol_branch"] = True
        return result("eol", 1, f"Поддержка ветки {br} проектом PHP завершена. "
                      "Проверьте поддержку поставщика и план обновления")
    if not threshold:
        return result("unknown_branch", 2, f"Для ветки {br} нет данных в таблице")
    info["eol_branch"] = False  # В пределах снимка на 17.12.2026.
    if version < tuple(map(int, threshold.split("."))):
        return result("below", 1, f"Указанная версия {full} ниже {threshold}. "
                      "Проверьте исправления в установленном пакете")
    return result("at_or_above", 0, f"Указанная версия {full} не ниже {threshold}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True, help="Страница своего приложения")
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        if not math.isfinite(args.timeout) or args.timeout <= 0:
            raise ValueError("Таймаут должен быть конечным положительным числом")
        data = analyze(*fetch_headers(args.url, args.timeout))
    except (OSError, ValueError, OverflowError, http.client.HTTPException) as exc:
        data = dict(status=None, state="request_error", exit_code=2,
                    reason=f"Проверка не выполнена — {exc}", notice=NOTICE)
    if args.json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        if data.get("php_version"):
            print("Версия в ответе —", data["php_version"])
        print(data["reason"])
        print(data["notice"])
    return data["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
