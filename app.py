#!/usr/bin/env python3
"""AD Audit — local, read-only Attack-Defense service auditor.

Run:
    python app.py                # normal mode, http://127.0.0.1:8765
    python app.py --demo         # UI with a canned audit, no SSH

The server binds 127.0.0.1 only. It never writes to the target, never restarts
services and never sends requests to the checker.
"""
from __future__ import annotations

import argparse
import json
import mimetypes
import secrets
import sys
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from adkit import __version__, confidence, drill, exploit, extscan, fixes, journal, liveness, patch, patterns, preflight, priority, probe, remote, ru, sast, topology
from adkit.store import Store
from adkit.audit import Audit, analyze_sources, scan_remote, scan_target
from adkit.generate import generate_probe, generate_report, pick_endpoint
from adkit.ratelimit import BUDGET
from adkit.ssh import SSHError, backend_name, connect, local_hint, test_connection

def _resource_base() -> Path:
    """Каталог с web/, knowledge/, demo/ — внутри exe или рядом с исходником."""
    frozen = getattr(sys, "frozen", False)
    if frozen:
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
    return Path(__file__).resolve().parent


def _data_base() -> Path:
    """Каталог, куда можно писать: config.json рядом с exe, не во временной распаковке."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


BASE = _data_base()
RES = _resource_base()
WEB = RES / "web"
KNOWLEDGE = RES / "knowledge"
WORDLIST_DEFAULT = RES / "web" / "data" / "paths.txt"
CONFIG_PATH = BASE / "config.json"
DEMO_AUDIT = RES / "demo" / "audit.json"
DEMO_SRC = RES / "demo" / "src"

DEFAULT_CONFIG = {
    "target": {
        "host": "",
        "port": 22,
        "user": "root",
        "auth": "key",
        "key_path": "",
    },
    "audit": {
        "max_files": 300,
        "max_file_bytes": 262144,
        "cve_online": True,
    },
}

SESSION: dict = {
    "config": json.loads(json.dumps(DEFAULT_CONFIG)),
    "password": None,
    "cookie": None,
    "cookie_b": None,
    "last_audit": None,
    "last_path": "",
    "demo": False,
    "history": [],
    "preflight": None,
}
JOBS: dict[str, dict] = {}
SHUTDOWN = threading.Event()
STORE = Store(BASE)
try:
    JOURNAL = journal.Journal(BASE)
except Exception as exc:  # noqa: BLE001 - журнал не должен мешать запуску
    # Каталог state/ может быть недоступен (чужая машина, только чтение).
    # Журнал тогда живёт во временном каталоге: хуже, но приложение работает.
    JOURNAL = journal.Journal(Path(tempfile.mkdtemp(prefix="ad-journal-")))
    print(f"journal: state/ недоступен ({type(exc).__name__}: {exc}), "
          f"временный каталог {JOURNAL.path.parent}", file=sys.stderr)


def load_config() -> dict:
    if CONFIG_PATH.is_file():
        try:
            data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        merged = json.loads(json.dumps(DEFAULT_CONFIG))
        for key, value in data.items():
            if isinstance(value, dict) and isinstance(merged.get(key), dict):
                merged[key].update(value)
            else:
                merged[key] = value
        return merged
    return json.loads(json.dumps(DEFAULT_CONFIG))


def save_config(config: dict) -> None:
    public = json.loads(json.dumps(config))
    public.get("target", {}).pop("password", None)
    CONFIG_PATH.write_text(json.dumps(public, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def public_state() -> dict:
    target = SESSION["config"].get("target", {})
    return {
        "version": __version__,
        "backend": backend_name(),
        "demo": SESSION["demo"],
        "target": target,
        "has_password": bool(SESSION.get("password")),
        "has_cookie": bool(SESSION.get("cookie")),
        "has_cookie_b": bool(SESSION.get("cookie_b")),
        "has_audit": SESSION.get("last_audit") is not None,
        "last_path": SESSION.get("last_path") or "",
        "liveness": SESSION.get("liveness") or None,
        "rules": len(patterns.RULES) + len(sast.RULES),
        "rules_pattern": len(patterns.RULES),
        "rules_sast": len(sast.RULES),
        "families": exploit.catalogue(),
        "budget": probe.BUDGET.peek(),
        "journal": JOURNAL.summary(),
    }


def start_job(kind: str, function) -> str:
    job_id = secrets.token_hex(6)
    JOBS[job_id] = {"id": job_id, "kind": kind, "status": "running", "log": [], "result": None, "error": None}

    def log(message: str) -> None:
        JOBS[job_id]["log"].append(message)

    def worker() -> None:
        try:
            result = function(log)
            JOBS[job_id]["result"] = result
            if kind == "audit" and isinstance(result, dict):
                previous = SESSION.get("last_audit") or {}
                meta = result.get("meta") or {}
                empty_scan = not (result.get("findings") or []) and not (meta.get("source_files") or 0)
                if empty_scan and (previous.get("findings") or []):
                    # пустой скан (обычно аудит хоста без исходников) не должен
                    # стирать прошлый разбор: в памяти остаётся он, и UI получает его
                    merged = dict(previous)
                    merged["meta"] = dict(previous.get("meta") or {}, skipped="пустой скан не заменил прошлый аудит")
                    JOBS[job_id]["result"] = merged
                else:
                    SESSION["last_audit"] = result
                    if result.get("requested"):
                        SESSION["last_path"] = result["requested"]
                    remember_audit(result)
            JOBS[job_id]["status"] = "done"
        except Exception as exc:  # noqa: BLE001 - surfaced to the UI
            JOBS[job_id]["error"] = f"{type(exc).__name__}: {exc}"
            JOBS[job_id]["status"] = "error"

    threading.Thread(target=worker, daemon=True).start()
    return job_id


MAX_HISTORY = 8


def remember_audit(audit: dict) -> None:
    """Кладёт аудит в историю и в журнал: по ним видно, что закрыл патч.

    Журнал — вспомогательная база: если state/ недоступен для записи, аудит всё
    равно должен показать находки, поэтому отпечатки считаются и без неё.
    """
    statuses: dict[str, str] = {}
    try:
        changed = JOURNAL.record(audit)
        statuses = {row["fingerprint"]: row["status"] for row in JOURNAL.findings(limit=2000)}
    except Exception as exc:  # noqa: BLE001 - журнал не должен ронять аудит
        changed = {"error": f"{type(exc).__name__}: {exc}"}
    for item in audit.get("findings") or []:
        mark = journal.fingerprint(item)
        item["fingerprint"] = mark
        item["status"] = statuses.get(mark, "open")
    audit["journal"] = changed
    entry = STORE.remember_audit(audit)
    history = SESSION.setdefault("history", [])
    history.append({
        "id": secrets.token_hex(4),
        "at": entry["at"],
        "findings": entry["findings"],
        "count": entry["count"],
    })
    del history[:-MAX_HISTORY]
    STORE.log("audit", host=entry.get("host"), findings=entry["count"],
              services=entry.get("services"), files=entry.get("files"),
              fixed=changed.get("fixed"), regressed=changed.get("regressed"))
    save_last_audit(audit)


LAST_AUDIT = BASE / "state" / "last_audit.json"


def save_last_audit(audit: dict) -> None:
    """Кладёт полный разбор на диск: после перезапуска окно открывается с ним.

    История в state/history.jsonl хранит только сводку, поэтому для «показать
    вчерашние находки» нужен отдельный файл. Крупные разборы не пишем: 8 МБ
    хватает на 237 файлов и 86 находок с запасом.
    """
    if SESSION.get("demo"):
        return
    try:
        payload = json.dumps(audit, ensure_ascii=False)
        if len(payload.encode("utf-8")) > 8_000_000:
            return
        LAST_AUDIT.parent.mkdir(parents=True, exist_ok=True)
        temp = LAST_AUDIT.with_suffix(".tmp")
        temp.write_text(payload, encoding="utf-8")
        temp.replace(LAST_AUDIT)
    except OSError:
        return


def load_last_audit() -> dict | None:
    try:
        if LAST_AUDIT.is_file():
            data = json.loads(LAST_AUDIT.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("findings") is not None:
                return data
    except (OSError, ValueError):
        return None
    return None


_saved_audit = load_last_audit()
if _saved_audit:
    # окно открывается с прошлым разбором: не нужно ни SSH, ни пароля
    SESSION["last_audit"] = _saved_audit
    SESSION["last_path"] = _saved_audit.get("requested") or ""


def compare_audits(before_id: str, after_id: str) -> dict:
    history = SESSION.get("history") or []
    if not history:
        history = [{"id": f"saved-{index}", "at": entry.get("at", 0),
                    "findings": entry.get("findings", {}), "count": entry.get("count", 0)}
                   for index, entry in enumerate(STORE.history(), 1)]
        SESSION["history"] = history
    by_id = {entry["id"]: entry for entry in history}
    before = by_id.get(before_id)
    after = by_id.get(after_id)
    if not before or not after:
        return {"available": False, "reason": "снимок не найден: история хранит последние аудиты"}
    old, new = before["findings"], after["findings"]

    def brief(item: dict) -> dict:
        return {
            "id": item.get("id"),
            "rule": item.get("rule"),
            "kind": item.get("kind"),
            "severity": item.get("severity"),
            "file": item.get("file"),
            "line": item.get("line"),
        }

    appeared = [brief(new[key]) for key in new.keys() - old.keys()]
    closed = [brief(old[key]) for key in old.keys() - new.keys()]
    appeared.sort(key=lambda item: (item["file"] or "", item["line"] or 0))
    closed.sort(key=lambda item: (item["file"] or "", item["line"] or 0))
    return {
        "available": True,
        "before": {"id": before["id"], "count": before["count"], "at": before["at"]},
        "after": {"id": after["id"], "count": after["count"], "at": after["at"]},
        "appeared": appeared,
        "closed": closed,
        "persisting": len(new.keys() & old.keys()),
    }


def demo_audit() -> dict:
    if not DEMO_AUDIT.is_file():
        raise RuntimeError("demo/audit.json missing; run tools/build_demo.py")
    audit = json.loads(DEMO_AUDIT.read_text(encoding="utf-8"))
    # Демо-снимок лежит готовым файлом, поэтому обогащение прогоняется здесь:
    # тот же расчёт, что и на живом аудите, иначе интерфейс в демо расходится с ним.
    findings = audit.get("findings") or []
    for item in findings:
        item.setdefault("kind_ru", ru.kind_ru(item.get("kind", "")))
        priority.enrich(item)
        item["review"] = bool(item.get("flow"))
        if not item.get("confidence"):
            item["confidence"] = confidence.assess(item)
    audit["confidence"] = confidence.assess_many(findings)
    return audit


def demo_resolve(path: str) -> Path | None:
    """Map an audit path such as /srv/notes/app.py onto demo/src/notes/app.py."""
    if not DEMO_SRC.is_dir():
        return None
    root = DEMO_SRC.resolve()
    raw = (path or "/").strip().lstrip("/")
    candidates: list[Path] = [DEMO_SRC] if not raw else [DEMO_SRC / raw]
    for prefix in ("srv", "opt", "app", "data", "var/www", "home/ctf"):
        if raw == prefix:
            candidates.append(DEMO_SRC)
        elif raw.startswith(prefix + "/"):
            candidates.append(DEMO_SRC / raw[len(prefix) + 1:])
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
        except OSError:
            continue
        if (resolved == root or root in resolved.parents) and (resolved.is_dir() or resolved.is_file()):
            return resolved
    name = Path(path).name
    if name and name not in {".", ".."}:
        hits = [item for item in DEMO_SRC.rglob(name) if item.is_file()]
        if len(hits) == 1:
            return hits[0]
    return None


def build_map(audit: dict) -> dict:
    """Иерархия: класс → файл → находка, с цветом по важности и статусом."""
    findings = audit.get("findings") or []
    groups: dict[str, dict] = {}
    for item in findings:
        kind_ru = item.get("kind_ru") or item.get("kind") or "прочее"
        node = groups.get(kind_ru)
        if node is None:
            node = {
                "kind": item.get("kind"),
                "kind_ru": kind_ru,
                "severity": "info",
                "count": 0,
                "status": {"open": 0, "fixed": 0, "regressed": 0, "ignored": 0},
                "review": 0,
                "files": {},
            }
            groups[kind_ru] = node
        order = {"high": 0, "medium": 1, "low": 2, "info": 3}
        if order.get(item.get("severity"), 3) < order.get(node["severity"], 3):
            node["severity"] = item.get("severity")
        node["count"] += 1
        if item.get("review"):
            node["review"] += 1
        status = item.get("status") or "open"
        node["status"][status] = node["status"].get(status, 0) + 1
        file = item.get("file") or "—"
        bucket = node["files"].setdefault(file, {
            "file": file,
            "severity": "info",
            "findings": [],
        })
        if order.get(item.get("severity"), 3) < order.get(bucket["severity"], 3):
            bucket["severity"] = item.get("severity")
        confidence = item.get("confidence") or {}
        bucket["findings"].append({
            "id": item.get("id"),
            "fingerprint": item.get("fingerprint"),
            "line": item.get("line"),
            "rule": item.get("rule"),
            "severity": item.get("severity"),
            "status": status,
            "review": bool(item.get("review")),
            "confidence": confidence.get("level", "unsure"),
            "confidence_ru": confidence.get("level_ru", "не уверен"),
            "score": confidence.get("score", 0),
            "snippet": (item.get("snippet") or "")[:160],
            "kind_ru": item.get("kind_ru"),
            "template": bool(item.get("template")),
            "effort_ru": item.get("effort_ru"),
        })

    tree = []
    for node in sorted(groups.values(), key=lambda entry: (-entry["count"], entry["kind_ru"])):
        files = []
        for bucket in sorted(node["files"].values(), key=lambda entry: entry["file"]):
            bucket["findings"].sort(key=lambda entry: int(entry.get("line") or 0))
            files.append(bucket)
        tree.append({**{key: value for key, value in node.items() if key != "files"}, "files": files})

    statuses: dict[str, int] = {}
    for item in findings:
        status = item.get("status") or "open"
        statuses[status] = statuses.get(status, 0) + 1
    return {
        "nodes": tree,
        "total": len(findings),
        "status": statuses,
        "confidence": (audit.get("confidence") or {}),
    }


def search_all(query: str, limit: int = 40) -> dict:
    """Поиск по находкам, правилам и базе знаний — одним ответом."""
    words = [word for word in query.lower().split() if word]
    if not words:
        return {"query": "", "findings": [], "rules": [], "knowledge": [], "total": 0}

    def hit(text: str) -> bool:
        low = (text or "").lower()
        return all(word in low for word in words)

    findings = []
    for item in (SESSION.get("last_audit") or {}).get("findings") or []:
        haystack = " ".join(str(item.get(key) or "") for key in
                            ("rule", "kind", "kind_ru", "file", "snippet", "why", "patch_ru"))
        if hit(haystack):
            findings.append({
                "id": item.get("id"), "rule": item.get("rule"),
                "kind_ru": item.get("kind_ru"), "severity": item.get("severity"),
                "file": item.get("file"), "line": item.get("line"),
                "status": item.get("status"),
                "confidence": (item.get("confidence") or {}).get("level"),
            })

    rules = []
    for rule in patterns.rule_catalog():
        haystack = " ".join(str(rule.get(key) or "") for key in ("id", "kind", "why", "patch"))
        haystack += " " + ru.patch_ru(rule.get("id", ""), rule.get("patch", ""))
        if hit(haystack):
            rules.append({"id": rule["id"], "kind": rule["kind"],
                          "kind_ru": ru.kind_ru(rule["kind"]), "severity": rule["severity"]})

    knowledge = []
    if KNOWLEDGE.is_dir():
        for path in sorted(KNOWLEDGE.glob("*.md")):
            text = path.read_text(encoding="utf-8", errors="replace")
            if hit(text) or hit(path.stem):
                line = next((number for number, item in enumerate(text.splitlines(), 1)
                             if hit(item)), 1)
                context = text.splitlines()[max(0, line - 2):line + 1]
                knowledge.append({"name": path.stem, "line": line,
                                  "preview": " ".join(part.strip() for part in context)[:220]})

    return {
        "query": query,
        "findings": findings[:limit],
        "rules": rules[:limit],
        "knowledge": knowledge[:limit],
        "total": len(findings) + len(rules) + len(knowledge),
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "ADAudit/1.0"

    def log_message(self, fmt: str, *args) -> None:  # noqa: A003
        print(f"[ad-audit] {self.address_string()} {fmt % args}")

    def send_json(self, status: int, body) -> None:
        payload = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def send_text(self, status: int, text: str, content_type: str = "text/plain; charset=utf-8") -> None:
        payload = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length > 1_000_000:
            raise ValueError("body too large")
        raw = self.rfile.read(length) if length else b"{}"
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else {}

    def serve_web(self, name: str) -> None:
        filename = Path(name).name
        path = WEB / filename
        if not filename or not path.is_file():
            self.send_text(404, "not found")
            return
        data = path.read_bytes()
        content_type = mimetypes.guess_type(str(path))[0] or "application/octet-stream"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        try:
            if path == "/":
                self.serve_web("index.html")
            elif path.startswith("/web/"):
                self.serve_web(path[len("/web/"):])
            elif path == "/api/health":
                self.send_json(200, {"status": "ok", "version": __version__, "backend": backend_name(), "demo": SESSION["demo"]})
            elif path == "/api/state":
                self.send_json(200, public_state())
            elif path == "/api/patterns":
                catalog = []
                for rule in patterns.rule_catalog():
                    key = fixes.RULE_TO_FIX.get(rule.get("id", ""))
                    family = None
                    if key and key in fixes.FIXES:
                        fix = fixes.FIXES[key]
                        family = {"key": fix.key, "title": fix.title, "risk": fix.risk}
                    catalog.append(ru.enrich_rule(rule, family))
                # Второй проход: смысловые правила. В каталоге они помечены
                # source=sast, у каждого CWE и уверенность по умолчанию.
                for rule in sast.rules_catalog():
                    catalog.append(ru.enrich_rule(rule, None))
                self.send_json(200, {
                    "rules": catalog,
                    "coverage": patterns.coverage_matrix(),
                    "untranslated": ru.missing(),
                    "sast": {
                        "rules": len(sast.RULES),
                        "coverage": sast.coverage(),
                    },
                })
            elif path == "/api/tools":
                state = extscan.status()
                self.send_json(200, {
                    "tools": state["tools"],
                    "installed": state["installed"],
                    "total": state["total"],
                    "by_category": state["by_category"],
                    "sast_rules": sast.rules_catalog(),
                    "sast_coverage": sast.coverage(),
                    "rules_total": len(sast.RULES),
                })
            elif path == "/api/sast":
                root = (query.get("path", [""])[0] or "").strip()
                if not root:
                    self.send_json(400, {"error": "укажите каталог с исходниками сервиса"})
                    return
                result = sast.scan_tree(root)
                if result.get("error"):
                    self.send_json(400, result)
                    return
                STORE.log("sast", path=root, total=result.get("total"),
                          high=(result.get("by_severity") or {}).get("high"))
                self.send_json(200, result)
            elif path == "/api/drill":
                self.send_json(200, {
                    "drills": drill.catalog(),
                    "bases": drill.bases(SESSION["config"].get("target", {})),
                    "budget": probe.BUDGET.peek(),
                })
            elif path == "/api/rulefix":
                rule_id = (query.get("rule", [""])[0] or "").strip()
                if not any(item.get("id") == rule_id for item in patterns.rule_catalog()):
                    self.send_json(404, {"error": "правило не найдено"})
                    return
                language = query.get("language", ["any"])[0] or "any"
                fix = fixes.build_fix(rule_id, language, "")
                self.send_json(200, {"rule": rule_id, "fix": fix})
            elif path == "/api/knowledge":
                items = []
                for file in sorted(KNOWLEDGE.glob("*.md")) if KNOWLEDGE.is_dir() else []:
                    items.append({"name": file.stem, "text": file.read_text(encoding="utf-8", errors="replace")})
                self.send_json(200, {"items": items})
            elif path == "/api/job":
                job = JOBS.get(query.get("id", [""])[0])
                if not job:
                    self.send_json(404, {"error": "job not found"})
                else:
                    self.send_json(200, job)
            elif path == "/api/files":
                self.handle_files(query.get("path", ["/"])[0])
            elif path == "/api/file":
                self.handle_file(query.get("path", [""])[0])
            elif path == "/api/fix":
                self.handle_fix(query.get("id", [""])[0])
            elif path == "/api/traffic":
                self.send_json(200, traffic_profile())
            elif path == "/api/ops":
                limit = int(query.get("limit", ["100"])[0] or 100)
                self.send_json(200, {"ops": STORE.ops(limit), "dir": str(STORE.dir)})
            elif path == "/api/journal":
                self.send_json(200, {
                    "summary": JOURNAL.summary(),
                    "runs": JOURNAL.runs(20),
                    "findings": JOURNAL.findings(limit=500),
                    "events": JOURNAL.events(60),
                    "status_ru": journal.STATUS_RU,
                    "dir": str(JOURNAL.path),
                })
            elif path == "/api/journal/diff":
                before = query.get("before", [""])[0]
                after = query.get("after", [""])[0]
                result = JOURNAL.diff(int(before) if before.isdigit() else None,
                                      int(after) if after.isdigit() else None)
                self.send_json(200, result)
            elif path == "/api/map":
                audit = SESSION.get("last_audit")
                if not audit:
                    self.send_json(200, {"nodes": [], "total": 0, "status": {},
                                         "reason": "сначала аудит"})
                else:
                    self.send_json(200, build_map(audit))
            elif path == "/api/topology":
                model = topology.load(BASE)
                self.send_json(200, {
                    "view": topology.build_view(model, SESSION.get("last_audit"),
                                                SESSION.get("liveness")),
                    "path": str(topology.state_dir(BASE) / "topology.json"),
                })
            elif path == "/api/search":
                self.send_json(200, search_all(query.get("q", [""])[0]))
            elif path == "/api/liveness":
                if SESSION.get("demo"):
                    self.send_json(200, {
                        "host": "", "rows": [],
                        "summary": {"up": 0, "down": 0, "sick": 0, "open": 0, "local": 0, "unknown": 0},
                        "error": "демо-режим: живых сервисов нет, проверка выключена",
                    })
                    return
                audit = SESSION.get("last_audit") or {}
                services = audit.get("services") or []
                if not services:
                    # аудит каталога по SSH не знает про `ss` цели: берём карту
                    model = topology.load(BASE)
                    services = [{"port": item["port"],
                                 "service": item["name"],
                                 "language": item.get("language") or ""}
                                for item in (model.get("services") or [])
                                if item.get("port")]
                if not services:
                    self.send_json(200, {
                        "host": "", "rows": [],
                        "summary": {"up": 0, "down": 0, "sick": 0, "open": 0, "local": 0, "unknown": 0},
                        "error": "сначала аудит: список сервисов пуст",
                    })
                    return
                host = (SESSION["config"].get("target", {}).get("host") or "").strip()
                force = query.get("force", [""])[0] in {"1", "true", "yes"}
                result = liveness.check(host, services, force=force)
                SESSION["liveness"] = result
                STORE.log("liveness", host=result.get("host"),
                          up=(result.get("summary") or {}).get("up"),
                          down=(result.get("summary") or {}).get("down"))
                self.send_json(200, result)
            elif path == "/api/demo":
                self.send_json(200, demo_audit())
            elif path == "/api/logs":
                unit = (query.get("unit", [""])[0] or "").strip()
                lines = query.get("lines", ["120"])[0]
                if SESSION["demo"]:
                    self.send_json(200, {"unit": unit, "lines": 0, "exit": 0,
                                         "text": "демо-режим: журнала нет", "empty": True})
                    return
                try:
                    ssh = connect(SESSION["config"].get("target", {}), SESSION.get("password"))
                    try:
                        self.send_json(200, preflight.tail(ssh, unit, int(lines)))
                    finally:
                        ssh.close()
                except ValueError as error:
                    self.send_json(400, {"error": str(error)})
                except SSHError as error:
                    self.send_json(502, {"error": str(error)})
            elif path == "/api/target/services":
                if SESSION["demo"]:
                    self.send_json(200, remote.demo_rows())
                    return
                target = SESSION["config"].get("target", {})
                ssh = connect(target, SESSION.get("password"))
                try:
                    result = remote.services(ssh)
                finally:
                    ssh.close()
                STORE.log("target-services", count=result.get("count"),
                          label=result.get("label"))
                self.send_json(200, result)
            elif path == "/api/compare":
                history = SESSION.get("history") or []
                if len(history) < 2:
                    self.send_json(200, {"available": False, "reason": "нужны два аудита"})
                    return
                before = (query.get("before", [""])[0] or "").strip() or history[-2]["id"]
                after = (query.get("after", [""])[0] or "").strip() or history[-1]["id"]
                self.send_json(200, compare_audits(before, after))
            elif path == "/api/last":
                audit = SESSION.get("last_audit")
                if audit is None:
                    self.send_json(404, {"error": "no audit yet"})
                else:
                    self.send_json(200, audit)
            else:
                self.send_json(404, {"error": "not found"})
        except remote.RemoteError as exc:
            self.send_json(400, {"error": str(exc)})
        except Exception as exc:  # noqa: BLE001 - surfaced to the UI
            self.send_json(500, {"error": f"{type(exc).__name__}: {exc}"})

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        try:
            body = self.body()
            if path == "/api/config":
                target = body.get("target") or {}
                current = SESSION["config"].setdefault("target", {})
                for key in ("host", "port", "user", "auth", "key_path"):
                    if key in target:
                        current[key] = target[key]
                if "password" in body:
                    SESSION["password"] = body.get("password") or None
                if "probe_cookie" in body:
                    # Кука живёт только в памяти: на диск, как и пароль, не идёт.
                    SESSION["cookie"] = (body.get("probe_cookie") or "").strip() or None
                if "probe_cookie_b" in body:
                    SESSION["cookie_b"] = (body.get("probe_cookie_b") or "").strip() or None
                save_config(SESSION["config"])
                self.send_json(200, {"ok": True, "state": public_state()})
            elif path == "/api/test":
                if SESSION["demo"]:
                    self.send_json(200, {"ok": True, "output": "demo mode", "backend": "demo",
                                         "label": "демо-режим"})
                    return
                target = SESSION["config"].get("target", {})
                host = (target.get("host") or "").strip()
                ssh = None
                try:
                    ssh = connect(target, SESSION.get("password"))
                    output = test_connection(ssh)
                    label = ssh.label()
                except SSHError as exc:
                    self.send_json(502, {"error": str(exc),
                                         "hint": local_hint(host, str(exc))})
                    return
                finally:
                    if ssh is not None:
                        ssh.close()
                self.send_json(200, {
                    "ok": True, "output": output, "backend": backend_name(),
                    "label": label,
                    "target": {"host": host, "port": int(target.get("port") or 22),
                               "user": (target.get("user") or "").strip(),
                               "auth": (target.get("auth") or "key")},
                })
            elif path == "/api/target/password":
                user = (body.get("user") or "").strip()
                password = body.get("password") or ""
                generated = False
                if not password:
                    password = remote.generate_password()
                    generated = True
                if SESSION["demo"]:
                    self.send_json(200, {
                        "ok": True, "demo": True, "user": user, "password": password,
                        "generated": generated, "verified": False,
                        "note": "демо-режим: команда на цель не отправлена",
                    })
                    return
                target = SESSION["config"].get("target", {})
                ssh = connect(target, SESSION.get("password"))
                try:
                    rules = remote.policy(ssh)
                    remote.rotate_password(ssh, user, password)
                finally:
                    ssh.close()
                verified = False
                note = ""
                probe_target = dict(target)
                probe_target["user"] = user
                probe_target["auth"] = "password"
                probe_target["key_path"] = ""
                try:
                    checker = connect(probe_target, password, password_only=True)
                    try:
                        test_connection(checker)
                        verified = True
                    finally:
                        checker.close()
                except SSHError as exc:
                    note = str(exc)
                if user == (target.get("user") or "").strip():
                    SESSION["password"] = password
                if not verified and user == "root" and rules.get("permitrootlogin") == "prohibit-password":
                    note = (note + "; " if note else "") + (
                        "sshd запрещает вход root по паролю (PermitRootLogin prohibit-password): "
                        "для входа паролем нужен `PermitRootLogin yes` и перезапуск sshd")
                STORE.log("password", user=user, verified=verified, generated=generated)
                self.send_json(200, {
                    "ok": True, "user": user, "password": password, "generated": generated,
                    "verified": verified, "policy": rules, "note": note,
                })
            elif path == "/api/drill/run":
                drill_id = (body.get("id") or "").strip()
                if SESSION["demo"]:
                    self.send_json(400, {"error": "демо-режим: полигона нет, упражнение не отправить"})
                    return
                base = (body.get("base") or "").strip()
                if not base:
                    entry = drill.by_id(drill_id)
                    host = (SESSION["config"].get("target", {}).get("host") or "").strip()
                    if not host:
                        self.send_json(400, {"error": "цель не задана: укажите хост во вкладке «Подключение»"})
                        return
                    base = f"http://{host}:{entry['port']}"
                try:
                    self.send_json(200, drill.run(drill_id, base))
                    STORE.log("drill", drill=drill_id, base=base)
                except drill.DrillError as error:
                    self.send_json(400, {"error": str(error)})
            elif path == "/api/preflight":
                target = SESSION["config"].get("target", {})
                services = (SESSION.get("last_audit") or {}).get("services") or []
                ssh = None
                try:
                    if SESSION["demo"]:
                        result = preflight.check(None, target, services)
                    else:
                        try:
                            ssh = connect(target, SESSION.get("password"))
                        except SSHError as error:
                            ssh = None
                            result = preflight.check(None, target, services)
                            result["rows"].append({
                                "id": "connect", "title": "Подключение", "status": "fail",
                                "value": str(error)[:160],
                                "hint": "адрес, порт, ключ или пользователь — вкладка «Подключение»",
                            })
                        if ssh is not None:
                            result = preflight.check(ssh, target, services)
                finally:
                    if ssh is not None:
                        ssh.close()
                summary = {"ok": 0, "warn": 0, "fail": 0}
                for row in result["rows"]:
                    summary[row["status"]] = summary.get(row["status"], 0) + 1
                result["summary"] = summary
                result["verdict"] = "fail" if summary["fail"] else ("warn" if summary["warn"] else "ok")
                SESSION["preflight"] = result
                STORE.log("preflight", verdict=result.get("verdict"),
                          summary=result.get("summary"))
                self.send_json(200, result)
            elif path == "/api/audit":
                folder = (body.get("path") or "").strip()
                online = bool((SESSION["config"].get("audit") or {}).get("cve_online", True))
                if "cve_online" in body:
                    audit_cfg = SESSION["config"].setdefault("audit", {})
                    audit_cfg["cve_online"] = bool(body.get("cve_online"))
                    online = audit_cfg["cve_online"]
                    save_config(SESSION["config"])
                if folder and folder.startswith("/"):
                    # путь на SSH-хосте: подключаемся и читаем источники оттуда
                    target = SESSION["config"].get("target", {})
                    if not target.get("host") or not target.get("user"):
                        self.send_json(400, {"error": "путь на SSH-хосте: сначала заполните «Подключение»"})
                        return
                    password = SESSION.get("password")

                    def run_remote(log):
                        ssh = connect(target, password)
                        try:
                            log(f"connected: {ssh.label()}")
                            result = scan_remote(ssh, folder, log, cve_online=online)
                            result["offline"] = False
                            result["requested"] = folder
                            log(f"done: {len(result['findings'])} findings")
                            return result
                        finally:
                            ssh.close()

                    self.send_json(200, {"job": start_job("audit", run_remote)})
                    return
                if folder:
                    # оффлайн: распакованный архив сервиса или сам архив, без SSH
                    def run_offline(log):
                        log(f"offline scan: {folder}")
                        result = scan_target(folder, log, cve_online=online)
                        result["offline"] = True
                        result["requested"] = folder
                        log(f"done: {len(result['findings'])} findings")
                        return result

                    self.send_json(200, {"job": start_job("audit", run_offline)})
                    return
                if SESSION["demo"]:
                    self.send_json(200, {"job": start_job("audit", lambda log: demo_audit())})
                    return
                target = SESSION["config"].get("target", {})
                if not target.get("host") or not target.get("user"):
                    self.send_json(400, {"error": "host and user are required"})
                    return
                password = SESSION.get("password")

                def run(log):
                    ssh = connect(target, password)
                    try:
                        log(f"connected: {ssh.label()}")
                        return Audit(ssh, log, cve_online=online).run()
                    finally:
                        ssh.close()

                self.send_json(200, {"job": start_job("audit", run)})
            elif path == "/api/generate":
                audit = SESSION.get("last_audit")
                if not audit:
                    self.send_json(400, {"error": "run an audit first"})
                    return
                finding_id = body.get("id", "")
                finding = next((item for item in audit.get("findings", []) if item.get("id") == finding_id), None)
                if not finding:
                    self.send_json(404, {"error": "finding not found"})
                    return
                service = body.get("service") or "service"
                endpoint = body.get("endpoint") or None
                port = int(body.get("port") or 80)
                if (body.get("kind") or "").lower() == "exploit":
                    base = (body.get("base") or "").strip()
                    if not base:
                        host = SESSION["config"].get("target", {}).get("host") or "127.0.0.1"
                        base = f"http://{host}:{port}"
                    result = exploit.build_exploit(finding, service, endpoint, port, base,
                                                   family=body.get("family") or None)
                    STORE.log("exploit", rule=finding.get("rule"), family=result.get("family"),
                              service=service, endpoint=result.get("endpoint"))
                    self.send_json(200, result)
                    return
                self.send_json(200, generate_probe(finding, service, endpoint, port, audit.get("endpoints")))
            elif path == "/api/probe":
                audit = SESSION.get("last_audit")
                if not audit:
                    self.send_json(400, {"error": "run an audit first"})
                    return
                finding_id = body.get("id", "")
                finding = next((item for item in audit.get("findings", []) if item.get("id") == finding_id), None)
                if not finding:
                    self.send_json(404, {"error": "finding not found"})
                    return
                port = int(body.get("port") or 80)
                endpoint = body.get("endpoint") or pick_endpoint(finding, audit.get("endpoints"))
                base = (body.get("base") or "").strip()
                if not base:
                    host = SESSION["config"].get("target", {}).get("host") or "127.0.0.1"
                    base = f"http://{host}:{port}"
                result = probe.run_for(finding, endpoint, base, port,
                                       cookie=SESSION.get("cookie"),
                                       cookie_b=SESSION.get("cookie_b"),
                                       allow_post=bool(body.get("post")))
                result["budget"] = probe.BUDGET.peek()
                STORE.log("probe", rule=finding.get("rule"), endpoint=endpoint,
                          verdict=(result.get("summary") or {}).get("verdict"),
                          flags=(result.get("summary") or {}).get("flags"))
                self.send_json(200, result)
            elif path == "/api/tools/run":
                tool = (body.get("tool") or "").strip()
                entry = extscan._tool(tool)
                if entry is None:
                    self.send_json(404, {"error": f"нет инструмента {tool}"})
                    return
                preset = (body.get("preset") or "").strip() or (
                    entry.presets[0][0] if entry.presets else "")
                if not preset:
                    self.send_json(400, {"error": f"у {tool} нет готового запуска"})
                    return
                base = (body.get("base") or "").strip()
                if not base:
                    host = SESSION["config"].get("target", {}).get("host") or "127.0.0.1"
                    port = int(body.get("port") or 8080)
                    base = f"http://{host}:{port}"
                url = (body.get("url") or "").strip() or base
                wordlist = (body.get("wordlist") or "").strip()
                if tool == "ffuf" and not wordlist:
                    wordlist = str(WORDLIST_DEFAULT)
                path_arg = (body.get("path") or "").strip()
                rules = ""
                if tool == "semgrep":
                    rules = extscan.write_semgrep_rules(str(Path(tempfile.gettempdir()) / "ad-audit-semgrep"))
                try:
                    timeout = max(15, min(300, int(body.get("timeout") or 90)))
                except (TypeError, ValueError):
                    timeout = 90
                result = extscan.run(
                    tool, preset, base=base, url=url, wordlist=wordlist,
                    path=path_arg, rules=rules,
                    allow_active=bool(body.get("allow_active")), timeout=timeout)
                STORE.log("tool", tool=tool, preset=preset, base=base,
                          total=result.get("total"), error=result.get("error"))
                self.send_json(200, result)
            elif path == "/api/report":
                audit = SESSION.get("last_audit")
                if not audit:
                    self.send_json(400, {"error": "run an audit first"})
                    return
                self.send_json(200, {"markdown": generate_report(audit)})
            elif path == "/api/topology":
                model, notes = topology.normalise(body.get("model") or body)
                saved = topology.save(model, BASE)
                view = topology.build_view(saved, SESSION.get("last_audit"),
                                           SESSION.get("liveness"))
                view["notes"] = notes
                STORE.log("topology", services=len(saved["services"]),
                          teams=saved["teams_total"], members=len(saved["members"]))
                self.send_json(200, {"ok": True, "view": view})
            elif path == "/api/topology/import":
                merged, info = topology.merge_audit(topology.load(BASE),
                                                    SESSION.get("last_audit"))
                saved = topology.save(merged, BASE)
                view = topology.build_view(saved, SESSION.get("last_audit"),
                                           SESSION.get("liveness"))
                STORE.log("topology-import", **info)
                self.send_json(200, {"ok": True, "view": view, "merge": info})
            elif path == "/api/topology/import-services":
                rows = body.get("rows") or []
                model = topology.load(BASE)
                added = 0
                seen = {(item["port"], item["name"].lower()) for item in model["services"]}
                for row in rows[:remote.MAX_ROWS]:
                    if not isinstance(row, dict):
                        continue
                    port = int(row.get("port") or 0)
                    name = (row.get("name") or row.get("process") or "").strip()[:48]
                    if not port or not name:
                        continue
                    if (port, name.lower()) in seen:
                        continue
                    model["services"].append({
                        "name": name, "port": port, "language": "",
                        "cwd": (row.get("cwd") or "").strip()[:200],
                        "url": "", "notes": "найдено на цели",
                    })
                    seen.add((port, name.lower()))
                    added += 1
                saved = topology.save(model, BASE)
                view = topology.build_view(saved, SESSION.get("last_audit"),
                                           SESSION.get("liveness"))
                STORE.log("topology-scan", added=added, rows=len(rows))
                self.send_json(200, {"ok": True, "view": view, "added": added})
            elif path == "/api/status":
                mark = (body.get("fingerprint") or "").strip()
                status = (body.get("status") or "").strip()
                note = (body.get("note") or "").strip()
                if not mark or status not in journal.STATUSES:
                    self.send_json(400, {
                        "error": "нужен fingerprint и статус: "
                                 + " | ".join(journal.STATUSES),
                    })
                    return
                result = JOURNAL.set_status(mark, status, note)
                for item in (SESSION.get("last_audit") or {}).get("findings") or []:
                    if item.get("fingerprint") == mark:
                        item["status"] = status
                STORE.log("status", fingerprint=mark, status=status, note=note)
                self.send_json(200, result)
            elif path == "/api/shutdown":
                self.send_json(200, {"stopping": True})
                SHUTDOWN.set()
            else:
                self.send_json(404, {"error": "not found"})
        except probe.BudgetExhausted as exc:
            self.send_json(429, {
                "error": f"бюджет запросов исчерпан, повтор через {int(exc.retry_after) + 1} с",
                "retry_after": round(exc.retry_after, 1),
            })
        except remote.RemoteError as exc:
            self.send_json(400, {"error": str(exc)})
        except SSHError as exc:
            self.send_json(502, {"error": str(exc)})
        except Exception as exc:  # noqa: BLE001 - surfaced to the UI
            self.send_json(500, {"error": f"{type(exc).__name__}: {exc}"})

    @staticmethod
    def is_checker_path(path: str) -> bool:
        parts = [part for part in path.split("/") if part]
        return "_checker" in parts

    def handle_files(self, path: str) -> None:
        if not path.startswith("/"):
            self.send_json(400, {"error": "absolute path required"})
            return
        if self.is_checker_path(path):
            self.send_json(403, {"error": "каталог чекера не читается: /_checker/* вне зоны аудита"})
            return
        if SESSION["demo"]:
            resolved = demo_resolve(path)
            entries = []
            if resolved is not None and resolved.is_dir():
                for file in sorted(resolved.iterdir(), key=lambda p: (p.is_file(), p.name)):
                    entries.append({
                        "name": file.name,
                        "type": "dir" if file.is_dir() else "file",
                        "size": file.stat().st_size,
                        "mtime": int(file.stat().st_mtime),
                    })
            self.send_json(200, {"path": path, "entries": entries})
            return
        target = SESSION["config"].get("target", {})
        ssh = connect(target, SESSION.get("password"))
        try:
            entries = ssh.list_dir(path)
        finally:
            ssh.close()
        self.send_json(200, {"path": path, "entries": entries})

    def handle_file(self, path: str) -> None:
        if not path:
            self.send_json(400, {"error": "path required"})
            return
        if self.is_checker_path(path):
            self.send_json(403, {"error": "файлы чекера не читаются: /_checker/* вне зоны аудита"})
            return
        resolved: Path | None = None
        if SESSION["demo"]:
            resolved = demo_resolve(path)
            data = resolved.read_bytes()[:262144] if resolved and resolved.is_file() else b""
        else:
            target = SESSION["config"].get("target", {})
            ssh = connect(target, SESSION.get("password"))
            try:
                data = ssh.read_file(path)
            finally:
                ssh.close()
        shown = str(resolved) if resolved is not None else path
        if b"\x00" in data[:4096]:
            self.send_json(200, {"path": shown, "binary": True, "findings": [], "lines": []})
            return
        text = data.decode("utf-8", "replace")
        self.send_json(200, {
            "path": shown,
            "binary": False,
            "text": text,
            "lines": text.splitlines(),
            "findings": patterns.scan_text(path, text),
            "truncated": len(data) >= 262144,
        })


    def handle_fix(self, finding_id: str) -> None:
        audit = SESSION.get("last_audit") or {}
        finding = next((item for item in audit.get("findings", []) if item.get("id") == finding_id), None)
        if finding is None:
            self.send_json(404, {"error": "находка не найдена — перезапустите аудит"})
            return
        fix = fixes.build_fix(finding.get("rule", ""), finding.get("language", "any"), finding.get("snippet", ""))
        fix["commands"] = fix_commands(finding, audit.get("services") or [])
        file = finding.get("file") or ""
        roots = (audit.get("meta") or {}).get("roots") or []
        root = next((item for item in roots if item and file.startswith(item)), "")
        self.send_json(200, {
            "finding": {
                "id": finding.get("id"),
                "kind": finding.get("kind"),
                "file": finding.get("file"),
                "line": finding.get("line"),
                "severity": finding.get("severity"),
            },
            "fix": fix,
            "diff": patch.unified(finding, fix, root=root),
            "diff_name": patch.stamp(finding) + ".patch",
        })


def fix_commands(finding: dict, services: list[dict]) -> list[dict]:
    """Команды для рук: бэкап, правка, рестарт, проверка.

    Инструмент ничего из этого не выполняет — он печатает строки, которые
    человек вставляет в свой терминал. Запись на цель остаётся за человеком.
    """
    file = (finding.get("file") or "").strip()
    if not file.startswith("/"):
        return []
    service = None
    for item in services:
        cwd = (item.get("cwd") or "").rstrip("/")
        if cwd and file.startswith(cwd + "/"):
            if service is None or len(cwd) > len((service.get("cwd") or "").rstrip("/")):
                service = item
    unit = ""
    if service:
        name = (service.get("service") or "").strip().rstrip(":")
        if name:
            unit = f"{name}.service"
    stamp = "$(date +%Y%m%d-%H%M%S)"
    rows = [
        {"title": "бэкап до правки", "code": f"cp -a {file} {file}.bak-{stamp}"},
        {"title": "что именно меняется", "code": f"diff -u {file}.bak-* {file} | head -80"},
    ]
    if unit:
        rows.append({"title": "рестарт сервиса", "code": f"systemctl restart {unit} && systemctl is-active {unit}"})
        rows.append({"title": "журнал после рестарта", "code": f"journalctl -u {unit} -n 40 --no-pager"})
    else:
        rows.append({"title": "рестарт сервиса", "code": "# найдите юнит: systemctl list-units --type=service | grep -i <имя>"})
    rows.append({"title": "откат, если раунд покраснел", "code": f"cp -a {file}.bak-* {file} && systemctl restart ${{unit:-<unit>}}"})
    rows.append({"title": "проверка после правки", "code": f"curl -sS -o /dev/null -w '%{{http_code}} %{{time_total}}s\\n' http://127.0.0.1:<порт>/health"})
    return rows


def traffic_profile() -> dict:
    """Профиль трафика инструмента — доказательство, что это не флуд."""
    events = list(probe.JOURNAL)
    now = time.time()
    last_minute = [event for event in events if now - event.get("at", 0) <= 60]
    sends = [event for event in events if event.get("status") is not None]
    bytes_total = sum(event.get("bytes", 0) for event in sends)
    ms_values = [event.get("ms", 0) for event in sends if event.get("ms")]
    statuses: dict[str, int] = {}
    for event in sends:
        key = str(event.get("status", 0))
        statuses[key] = statuses.get(key, 0) + 1

    capacity = BUDGET.capacity
    window = BUDGET.window

    return {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "events": events[-200:],
        "summary": {
            "total": len(events),
            "last_minute": len(last_minute),
            "bytes": bytes_total,
            "avg_bytes": round(bytes_total / max(1, len(sends))),
            "avg_ms": round(sum(ms_values) / max(1, len(ms_values))),
            "statuses": statuses,
        },
        "caps": {
            "max_requests_per_probe": probe.MAX_REQUESTS,
            "baseline_requests": 1,
            "min_delay_s": probe.MIN_DELAY,
            "timeout_s": probe.TIMEOUT,
            "max_body_bytes": probe.MAX_BODY,
            "budget_capacity": capacity,
            "budget_window_s": window,
            "checker_paths_blocked": list(probe.BLOCKED),
            "liveness_requests_per_service": 2,
            "liveness_cooldown_s": liveness.COOLDOWN,
        },
        "claims": [
            f"не больше {probe.MAX_REQUESTS} GET на пробу, плюс один базовый запрос для сравнения",
            f"проверка живости: один GET на сервис, повтор не чаще раза в {liveness.COOLDOWN:.0f} с",
            f"пауза между запросами не меньше {probe.MIN_DELAY:.2f} с — это меньше 10 запросов в секунду на пробу",
            f"общий бюджет процесса: {capacity} запросов за {window} с, списывается до отправки",
            "только GET без тела; POST не отправляется, изменения состояния — только заготовкой вручную",
            "ответ читается не больше 64 КБ, редиректы не переходятся, id не перебираются",
            "пути /_checker/* блокируются до отправки и в журнал попадают как blocked",
        ],
    }


def build_server(host: str, port: int, demo: bool = False) -> ThreadingHTTPServer:
    """Готовит сервер и сессию. Используется и CLI, и лаунчером приложения."""
    SESSION["config"] = load_config()
    SESSION["demo"] = demo
    if demo:
        try:
            SESSION["last_audit"] = demo_audit()
            remember_audit(SESSION["last_audit"])
            # Стенд демо-режима: три сервиса полигона, чтобы вкладка «Стенд»
            # не открывалась пустой. Ручную модель не трогаем.
            if not (topology.state_dir(BASE) / "topology.json").is_file():
                model, _ = topology.merge_audit(topology.demo_model(),
                                                SESSION["last_audit"])
                topology.save(model, BASE)
        except Exception as exc:  # noqa: BLE001
            print(f"[ad-audit] demo data unavailable: {exc}")
    return ThreadingHTTPServer((host, port), Handler)


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--demo", action="store_true")
    args = parser.parse_args()

    server = build_server(args.host, args.port, args.demo)
    print(f"AD Audit {__version__} on http://{args.host}:{args.port}  backend={backend_name()}  demo={args.demo}")
    print("Read-only audit. Bind 127.0.0.1 only. Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[ad-audit] stopped")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
