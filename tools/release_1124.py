"""Публикация релиза 1.12.4: GitHub Release, exe и linux-архив.

    $env:GH_TOKEN = "..."; python tools/release_1124.py
"""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import sys
import urllib.request

REPO = "malganis13/CTF-CUP-Attack-on-Defense-Lab"
TAG = "v1.12.4"
BRANCH = "ad-audit-1.1"
ASSETS = [
    (pathlib.Path(r"D:\ad-audit-dist\AD-Audit.exe"), "application/vnd.microsoft.portable-executable"),
    (pathlib.Path(r"D:\ad-audit-dist\ad-audit-1.12.4-linux.tar.gz"), "application/gzip"),
]

NOTES = """Инструмент для финала X Кубка CTF России (Attack-Defense).

Новое в 1.12.4
- карта стенда получает живость без аудита хоста: если проверялся каталог по SSH
  и список сервисов из `ss` пуст, проверка берёт порты и имена из
  `state/topology.json` — один TCP-коннект и один `GET` на сервис, повтор не чаще
  кулдауна; вкладка «Стенд» догружает лампы сама;
- ссылка на сервис в правой панели карты открывается в новой вкладке: посмотреть,
  что сервис отдаёт, не уходя из аудита;
- лампа «лежит / не лежит» больше не переносится на две строки в карточке.

Проверено на локальном стенде ctfcup 2025 AD
- `/ctfcup/services`: 237 файлов, 86 находок (31 high, 55 medium), все 86
  разложены по семи сервисам, «вне карты» — 0;
- живость: 6 сервисов отвечают, archive — открытый TCP-порт, «лежит» — 0;
- SQL-находки остаются «скорее да» (55) там, где склейка идёт из литералов.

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
        "name": "AD Audit 1.12.4 — карта стенда с живыми лампами",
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
