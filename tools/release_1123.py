"""Публикация релиза 1.12.3: GitHub Release, exe и linux-архив.

    $env:GH_TOKEN = "..."; python tools/release_1123.py
"""
from __future__ import annotations

import json
import os
import pathlib
import sys
import urllib.request

REPO = "malganis13/CTF-CUP-Attack-on-Defense-Lab"
TAG = "v1.12.3"
BRANCH = "ad-audit-1.1"
ASSETS = [
    (pathlib.Path(r"D:\ad-audit-dist\AD-Audit.exe"), "application/vnd.microsoft.portable-executable"),
    (pathlib.Path(r"D:\ad-audit-dist\ad-audit-1.12.3-linux.tar.gz"), "application/gzip"),
]

NOTES = """Инструмент для финала X Кубка CTF России (Attack-Defense).

Новое в 1.12.3
- уверенность SQL-находок требует видимого источника значения: если запрос
  собирается из литерала или константы (частая идиома Go — `whereClause` плюс
  плейсхолдеры `$1`), уровень «уверен» больше не ставится;
- `query` в имени переменной (`countQuery`, `QueryRow`) больше не считается
  чтением запроса: для этого отдельный точный шаблон — `r.URL.Query`,
  `request.args`, `req.query`, `c.Query(`, `$_GET` и подобные;
- на стенде 2025 AD это снимает ложную уверенность у трёх находок `sql-format`
  в ti-server и gateway-server: склейка литералов с параметрами не инъекция;
- настоящие склейки с вводом остаются «уверен»: `r.URL.Query().Get(...)`
  в строке запроса по-прежнему даёт score 100.

Проверено
- `test_confidence` 9/9, `smoke` 131/131, `test_cup_years` 11/11;
- аудит стенда 2025 AD: 237 файлов, 86 находок (31 high, 55 medium);
- Arch Linux (python 3.14.10): приложение 1.12.3, SSH-аудит и `install.sh`
  работают, архив `ad-audit-1.12.3-linux.tar.gz`.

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
    import hashlib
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
        "name": "AD Audit 1.12.3 — уверенность SQL без ложного «уверен»",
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
