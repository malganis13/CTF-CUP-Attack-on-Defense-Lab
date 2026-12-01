"""Публикация релиза 1.13.0: GitHub Release, exe и linux-архив.

    $env:GH_TOKEN = "..."; python tools/release_1130.py
"""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import sys
import urllib.request

REPO = "malganis13/CTF-CUP-Attack-on-Defense-Lab"
TAG = "v1.13.0"
BRANCH = "ad-audit-1.1"
ASSETS = [
    (pathlib.Path(r"D:\ad-audit-dist\AD-Audit.exe"),
     "application/vnd.microsoft.portable-executable"),
    (pathlib.Path(r"D:\ad-audit-dist\ad-audit-1.13.0-linux.tar.gz"),
     "application/gzip"),
]

NOTES = """Инструмент для финала X Кубка CTF России (Attack-Defense).

Новое в 1.13.0
- третий артефакт рядом с пробой и заготовкой: **эксплойт**. Самостоятельный
  скрипт, который сам заводит учётки, сам логинится, сам атакует, сам ищет
  `FLAG{...}` в ответах и печатает доказательство. Кнопка «Эксплойт» в
  генераторе, семейство выбирается по правилу находки или вручную;
- 26 семейств: `hunt`, `feedleak`, `xtoken`, `graphql`, `nosql`, `ssti`, `xxe`,
  `deser`, `upload`, `race`, `openbucket`, `tcpsvc`, `idor`, `mass`, `sqli`,
  `ssrf`, `secret`, `jwt`, `default`, `traversal`, `xss`, `cmdi`, `redirect`,
  `authz`, `disclosure`, `generic`. Каждое — рабочий код, не описание;
- `--flag-id` берёт указатель с табло и подставляет его в путь: объект чекера
  читается как чужой, найденный флаг печатается в выводе и в `--json`;
- ответы фронтенда отличаются от данных: `<!doctype html>` на любой путь
  больше не считается попаданием (мягкий 404);
- линтер получил третий режим `exploit`: POST и тело запроса разрешены,
  `eval`, запуск процессов, запись файлов и `/_checker/*` остаются ошибками;
- база знаний: `knowledge/flag-mechanics.md` — жизненный цикл флага,
  `flag_id` против флага, арифметика очков, почему удалить флаг хуже кражи,
  почему патч, ломающий `get`, стоит дороже, чек-листы атаки и защиты.

Проверено
- сборка всех 26 семейств: линтер чист, компиляция, 27/27 образцов;
- живой прогон на стенде: `idor` по настоящему `flag_id` нашёл
  `FLAG{veladora_8_eebb073bced726f6}`, 4/4 шага, 7 запросов;
- заглушка с теми же ручками: `idor`, `mass`, `hunt`, `feedleak` — 4/4, код
  возврата 0;
- интерфейс: 27 пунктов в списке семейств, «База знаний (17)», эксплойт
  собирается из окна, консоль чистая;
- тесты: smoke 131/131, topology 34/34, ui 23/23, flow 20/20, remote 20/20,
  probe 42/42, authdiff 18/18, confidence 9/9, journal 18/18, cup_years 11/11,
  deps_cve 21/21, offline_patch 12/12, exploit 27/27 + 4/4.

Запуск
- Windows: `AD-Audit.exe` из ассетов;
- Arch: распаковать архив, затем `./run.sh` или `packaging/linux/install.sh`.
"""


def call(method: str, url: str, data: bytes | None = None,
         content_type: str = "application/json"):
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
        "name": "AD Audit 1.13.0 — эксплойт из находки",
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
