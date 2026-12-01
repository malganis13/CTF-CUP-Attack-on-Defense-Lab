"""Публикация релиза 1.12.6: GitHub Release, exe и linux-архив.

    $env:GH_TOKEN = "..."; python tools/release_1126.py
"""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import sys
import urllib.request

REPO = "malganis13/CTF-CUP-Attack-on-Defense-Lab"
TAG = "v1.12.6"
BRANCH = "ad-audit-1.1"
ASSETS = [
    (pathlib.Path(r"D:\ad-audit-dist\AD-Audit.exe"), "application/vnd.microsoft.portable-executable"),
    (pathlib.Path(r"D:\ad-audit-dist\ad-audit-1.12.6-linux.tar.gz"), "application/gzip"),
]

NOTES = """Инструмент для финала X Кубка CTF России (Attack-Defense).

Новое в 1.12.6
- последний разбор сохраняется на диск: `state/last_audit.json` рядом с
  приложением (274 КБ на 86 находок). Открыли `AD-Audit.exe` — находки, карта
  и фильтры уже на месте, SSH и пароль для этого не нужны;
- разбор поднимается только целиком: если файл битый или его нет, поведение
  прежнее (пустое окно), никаких полу-состояний;
- в демо-режиме на диск ничего не пишется;
- ограничение размера — 8 МБ: большие корпуса остаются в памяти сессии.

Что уже было в 1.12.5
- пустой скан хоста (0 файлов, 0 находок) больше не стирает прошлый аудит:
  в памяти остаётся он, причина пишется в `meta.skipped`;
- поле пути помнит прошлый удачный прогон (`last_path` в `/api/state`).

Проверено на стенде 2025 AD
- аудит `/ctfcup/services`: 237 файлов, 86 находок (31 high, 55 medium);
- после перезапуска exe: 86 находок и путь `/ctfcup/services` восстановлены без
  пароля;
- тесты: smoke 131/131, topology 34/34, ui 23/23, flow 20/20, remote 20/20,
  probe 42/42, authdiff 18/18, confidence 9/9, journal 18/18, cup_years 11/11,
  deps_cve 21/21, offline_patch 12/12.

Запуск
- Windows: `AD-Audit.exe` из ассетов;
- Arch: распаковать архив, затем `./run.sh` или `packaging/linux/install.sh`.
"""


def call(method: str, url: str, data: bytes | None = None, content_type: str = "application/json"):
    token = os.environ.get("GH_TOKEN") or ""
    if not token:
        raise SystemExit("GH_TOKEN не задан")
    request = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": f"token {token}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "ad-audit-release",
        "Content-Type": content_type,
    })
    with urllib.request.urlopen(request, timeout=300) as response:
        return json.loads(response.read().decode("utf-8"))


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    lines = []
    for path, _ in ASSETS:
        if path.exists():
            digest = hashlib.sha256(path.read_bytes()).hexdigest().upper()
            lines.append(f"- `{path.name}` — {path.stat().st_size} байт, "
                         f"SHA-256 `{digest}`")
    body = NOTES
    if lines:
        body += "\n\nКонтрольные суммы\n" + "\n".join(lines) + "\n"
    payload = json.dumps({
        "tag_name": TAG,
        "target_commitish": BRANCH,
        "name": "AD Audit 1.12.6 — разбор переживает перезапуск",
        "body": body,
        "draft": False,
        "prerelease": False,
    }, ensure_ascii=False).encode("utf-8")
    release = call("POST", f"https://api.github.com/repos/{REPO}/releases", payload,
                   "application/json; charset=utf-8")
    print(f"release: {release['html_url']}")

    for path, kind in ASSETS:
        if not path.exists():
            print(f"нет файла: {path}")
            return 1
        asset = call("POST",
                     f"https://uploads.github.com/repos/{REPO}/releases/{release['id']}"
                     f"/assets?name={path.name}",
                     path.read_bytes(), kind)
        print(f"asset: {asset['name']} {asset['size']} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
