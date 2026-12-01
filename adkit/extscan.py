"""Внешние сканеры: каталог, обнаружение, запуск, разбор вывода.

ad-audit сам читает исходники и строит пробы. Здесь — мост к инструментам,
которые на A/D реально добирают то, чего нет в собственных правилах:
шаблоны nuclei, семантический SAST (semgrep/gosec/bandit/njsscan), поиск
секретов (gitleaks), перебор параметров (arjun), каталог путей (ffuf),
точечные эксплуататоры (sqlmap, commix, tplmap, ssrfmap, dalfox).

Правила модуля:

* ничего не устанавливает и не скачивает;
* запускает только известные argv-шаблоны, без shell;
* пассивные пресеты по умолчанию, активные — только с явного разрешения;
* вывод чужого инструмента переводится в общую форму находки;
* отсутствующий бинарь — не ошибка, а строка каталога с командой установки.

Каталог собран по итогам разбора публичных наборов: OpenAttackDefenseTools
(tulip, ataka), pkappa2, flower, S4DFarm, fixer, ctf_proxy, ForcAD, плюс
общие сканеры (nuclei, semgrep, gosec, bandit, gitleaks, ffuf, arjun, sqlmap).
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

DEFAULT_TIMEOUT = 120
MAX_OUTPUT = 400_000

# Куда ещё смотреть, кроме PATH.
EXTRA_DIRS = (
    r"G:\CTF-CUP-2026\08_PORTABLE\nuclei",
    r"G:\CTF-CUP-2026\08_PORTABLE\ffuf",
    r"G:\CTF-CUP-2026\08_PORTABLE",
    os.path.expanduser(r"~\go\bin"),
    os.path.expanduser(r"~\.local\bin"),
    os.path.expanduser(r"~\.cargo\bin"),
    "/usr/local/bin",
    "/usr/bin",
)


@dataclass(frozen=True)
class Tool:
    key: str
    name: str
    category: str          # scan | sast | discover | active | ad | defense | platform
    url: str
    what: str              # что делает, одной строкой
    ad: str                # зачем на Attack-Defense
    install: tuple[tuple[str, str], ...] = ()
    mode: str = "passive"  # passive | active | manual
    stars: int = 0
    presets: tuple[tuple[str, str], ...] = ()   # (имя пресета, argv-строка с плейсхолдерами)
    placeholder_sets: tuple[str, ...] = ("base", "url", "wordlist", "path", "out")


CATALOG: tuple[Tool, ...] = (
    # ---------------------------------------------------------------- сканеры
    Tool(
        key="nuclei", name="nuclei", category="scan", stars=33483,
        url="https://github.com/projectdiscovery/nuclei",
        what="шаблонный сканер: CVE, дефолтные креды, открытые ручки, утечки",
        ad="минута на весь стенд: находит то, что висит снаружи и не закрыто",
        install=(
            ("windows", "winget install ProjectDiscovery.Nuclei"),
            ("linux", "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"),
            ("docker", "docker run --rm projectdiscovery/nuclei -u http://host:8080"),
        ),
        presets=(
            ("safe", "-u {base} -severity low,medium,high,critical -silent -jsonl "
                     "-no-interactsh -duc -rl 60 -c 25 -timeout 8 -o {out}"),
            ("fast", "-u {base} -tags exposure,misconfig,default-login -silent -jsonl "
                     "-no-interactsh -duc -rl 80 -o {out}"),
        ),
    ),
    Tool(
        key="nuclei-templates", name="nuclei-templates", category="scan", stars=13450,
        url="https://github.com/projectdiscovery/nuclei-templates",
        what="база YAML-шаблонов для nuclei (не бинарь)",
        ad="обновляется перед турниром: свежие CVE попадают в шаблоны за дни",
        mode="manual",
        install=(("обновить", "nuclei -update-templates"),),
    ),
    Tool(
        key="semgrep", name="semgrep", category="sast", stars=18114,
        url="https://github.com/semgrep/semgrep",
        what="семантический SAST на 30+ языков, свои правила на YAML",
        ad="единственный, кто читает код сервиса как код, а не как текст",
        install=(
            ("windows", "pipx install semgrep"),
            ("linux", "pipx install semgrep"),
            ("docker", "docker run --rm -v \"$PWD:/src\" returntocorp/semgrep semgrep --config auto /src"),
        ),
        presets=(("ad", "--config {rules} --json --quiet --timeout 30 {path}"),),
    ),
    Tool(
        key="gosec", name="gosec", category="sast", stars=9031,
        url="https://github.com/securego/gosec",
        what="SAST для Go: инъекции, слабая крипта, доверие вводу",
        ad="большинство A/D-сервисов на Go; ловит то, что глазами не видно",
        install=(("linux", "go install github.com/securego/gosec/v2/cmd/gosec@latest"),),
        presets=(("ad", "-fmt=json -quiet -nosec=false {path}/..."),),
    ),
    Tool(
        key="bandit", name="bandit", category="sast", stars=8414,
        url="https://github.com/PyCQA/bandit",
        what="SAST для Python",
        ad="питон-сервисы и чекеры: eval, pickle, shell=True, слабый random",
        install=(("any", "pipx install bandit"),),
        presets=(("ad", "-r {path} -f json -q"),),
    ),
    Tool(
        key="njsscan", name="njsscan", category="sast", stars=462,
        url="https://github.com/ajinabraham/njsscan",
        what="SAST для Node.js",
        ad="сервисы на express: прототипное загрязнение, небезопасный eval",
        install=(("any", "pipx install njsscan"),),
        presets=(("ad", "--json -o {out} {path}"),),
    ),
    Tool(
        key="gitleaks", name="gitleaks", category="sast", stars=31469,
        url="https://github.com/gitleaks/gitleaks",
        what="поиск секретов в файлах и истории git",
        ad="ключ JWT и пароль БД в конфиге сервиса — это чужой флаг через минуту",
        install=(("windows", "winget install gitleaks"), ("linux", "go install github.com/gitleaks/gitleaks/v8@latest")),
        presets=(("dir", "detect --source {path} --no-git --report-format json --report-path {out} --exit-code 0"),),
    ),
    Tool(
        key="trufflehog", name="trufflehog", category="sast", stars=29824,
        url="https://github.com/trufflesecurity/trufflehog",
        what="секреты с проверкой живости ключа",
        ad="отличает настоящий ключ от строки-обманки",
        install=(("linux", "curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b /usr/local/bin"),),
        mode="manual",
    ),
    Tool(
        key="trivy", name="trivy", category="sast", stars=0,
        url="https://github.com/aquasecurity/trivy",
        what="уязвимости зависимостей и конфигов",
        ad="go.mod / package-lock с известным CVE — быстрая дыра",
        install=(("windows", "winget install AquaSecurity.Trivy"), ("linux", "curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin")),
        presets=(("fs", "fs --quiet --format json --output {out} {path}"),),
    ),
    Tool(
        key="osv-scanner", name="osv-scanner", category="sast", stars=0,
        url="https://github.com/google/osv-scanner",
        what="CVE по lock-файлам через OSV",
        ad="второе мнение по зависимостям, другой индекс",
        install=(("linux", "go install github.com/google/osv-scanner/cmd/osv-scanner@latest"),),
        presets=(("lockfile", "-r {path} --format json"),),
    ),
    # ------------------------------------------------------------- обнаружение
    Tool(
        key="ffuf", name="ffuf", category="discover", stars=0,
        url="https://github.com/ffuf/ffuf",
        what="перебор путей и параметров по словарю",
        ad="скрытые ручки: /admin, /debug, /api/v2, /.git",
        presets=(
            ("paths", "-u {base}/FUZZ -w {wordlist} -mc 200,204,301,302,401,403 "
                      "-t 40 -timeout 8 -s -of json -o {out}"),
        ),
    ),
    Tool(
        key="arjun", name="arjun", category="discover", stars=6464,
        url="https://github.com/s0md3v/Arjun",
        what="поиск скрытых параметров запроса",
        ad="недокументированный параметр часто и есть вход в дыру",
        install=(("any", "pipx install arjun"),),
        presets=(("params", "-u {url} -m GET,POST -t 10 -oJ {out} -q"),),
    ),
    Tool(
        key="httpx", name="httpx", category="discover", stars=0,
        url="https://github.com/projectdiscovery/httpx",
        what="быстрый HTTP-отпечаток: заголовки, технологии, коды",
        ad="карта ручек и версий за секунды",
        install=(("linux", "go install github.com/projectdiscovery/httpx/cmd/httpx@latest"),),
        presets=(("probe", "-u {base} -silent -status-code -title -tech-detect -json -o {out}"),),
    ),
    Tool(
        key="naabu", name="naabu", category="discover", stars=0,
        url="https://github.com/projectdiscovery/naabu",
        what="скан портов",
        ad="свой ad_scan уже есть; naabu быстрее на /24",
        install=(("linux", "go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"),),
        mode="manual",
    ),
    Tool(
        key="whatweb", name="whatweb", category="discover", stars=0,
        url="https://github.com/urbanadventurer/WhatWeb",
        what="фреймворк, версии, заголовки",
        ad="определить стек до чтения исходников",
        install=(("linux", "apt install whatweb"),),
        presets=(("fingerprint", "{base} --log-json={out} -q"),),
    ),
    # ------------------------------------------------------------ эксплуатация
    Tool(
        key="sqlmap", name="sqlmap", category="active", stars=39098,
        url="https://github.com/sqlmapproject/sqlmap",
        what="эксплуатация SQL-инъекций",
        ad="когда проба подтвердила инъекцию — вытащить данные и флаг",
        mode="active",
        install=(("any", "pipx install sqlmap"),),
        presets=(("check", "-u {url} --batch --level=2 --risk=1 --smart --threads=4 "
                           "--timeout=10 --output-dir={out}"),),
    ),
    Tool(
        key="commix", name="commix", category="active", stars=5920,
        url="https://github.com/commixproject/commix",
        what="эксплуатация инъекций в команду",
        ad="сервис зовёт shell — забирает флаг первым",
        mode="active",
        install=(("any", "git clone https://github.com/commixproject/commix && ln -s $PWD/commix/commix.py /usr/local/bin/commix"),),
        presets=(("check", "--url={url} --batch --level=2 --timeout=10"),),
    ),
    Tool(
        key="tplmap", name="tplmap", category="active", stars=4219,
        url="https://github.com/epinna/tplmap",
        what="SSTI и инъекция кода в шаблонах",
        ad="jinja/twig/velocity на сервисе — прямой путь к RCE",
        mode="active",
        install=(("any", "git clone https://github.com/epinna/tplmap && pip install -r tplmap/requirements.txt"),),
        presets=(("check", "-u {url} --level=2 --force-level=2 --os-cmd=id"),),
    ),
    Tool(
        key="ssrfmap", name="ssrfmap", category="active", stars=3658,
        url="https://github.com/swisskyrepo/SSRFmap",
        what="эксплуатация SSRF",
        ad="внутренние ручки доступны через сервис — забрать чужой флаг",
        mode="active",
        install=(("any", "git clone https://github.com/swisskyrepo/SSRFmap && pip install -r SSRFmap/requirements.txt"),),
    ),
    Tool(
        key="dalfox", name="dalfox", category="active", stars=5408,
        url="https://github.com/hahwul/dalfox",
        what="поиск и эксплуатация XSS",
        ad="кража админской сессии, если админ ходит по ссылкам",
        mode="active",
        install=(("linux", "go install github.com/hahwul/dalfox/v2@latest"),),
        presets=(("scan", "url {url} --silence --format json --output {out}"),),
    ),
    Tool(
        key="nikto", name="nikto", category="scan", stars=0,
        url="https://github.com/sullo/nikto",
        what="классические проверки веб-сервера",
        ad="старый, шумный, но бесплатно находит мусорные файлы и заголовки",
        install=(("linux", "apt install nikto"),),
        presets=(("quick", "-h {base} -maxtime 90s -nointeractive -Format json -output {out}"),),
    ),
    # ------------------------------------------------------------ A/D-обвязка
    Tool(
        key="tulip", name="tulip", category="ad", stars=501,
        url="https://github.com/OpenAttackDefenseTools/tulip",
        what="разбор трафика A/D: потоки, флаги, чужие эксплойты",
        ad="увидеть, как атакуют твой сервис, и чем атакуют остальные",
        mode="manual",
        install=(("linux", "docker run -p 8000:8000 -v $PWD/pcap:/pcap openattackdefensetools/tulip"),),
    ),
    Tool(
        key="ataka", name="ataka", category="ad", stars=131,
        url="https://github.com/OpenAttackDefenseTools/ataka",
        what="быстрый запуск эксплойтов по списку целей",
        ad="раунд короткий: один прогон по всем чужим сервисам",
        mode="manual",
        install=(("linux", "python3 -m pip install --user git+https://github.com/OpenAttackDefenseTools/ataka.git"),),
    ),
    Tool(
        key="pkappa2", name="pkappa2", category="ad", stars=154,
        url="https://github.com/spq/pkappa2",
        what="потоковый анализ pcap для A/D",
        ad="найти флаг в чужом трафике и понять вектор атаки",
        mode="manual",
        install=(("linux", "docker run -p 8080:8080 -v $PWD/pcap:/pcap spq/pkappa2"),),
    ),
    Tool(
        key="flower", name="flower", category="ad", stars=145,
        url="https://github.com/secgroup/flower",
        what="TCP-потоки из pcap, удобно для A/D",
        ad="быстрый просмотр сессий, если pcap уже собран",
        mode="manual",
        install=(("linux", "pip install flower-ctf"),),
    ),
    Tool(
        key="S4DFarm", name="S4DFarm", category="ad", stars=162,
        url="https://github.com/C4T-BuT-S4D/S4DFarm",
        what="ферма эксплойтов: очередь, цели, сбор флагов",
        ad="когда эксплойтов больше двух — руками уже не успеть",
        mode="manual",
    ),
    Tool(
        key="fixer", name="fixer", category="defense", stars=8,
        url="https://github.com/pzread/fixer",
        what="статический патч бинаря без исходников",
        ad="бинарь без кода и раунд идёт: правка в машинном коде",
        mode="manual",
    ),
    Tool(
        key="ctf_proxy", name="ctf_proxy", category="defense", stars=59,
        url="https://github.com/ByteLeMani/ctf_proxy",
        what="IPS с regex-правилами перед сервисом",
        ad="закрыть дыру фильтром, пока патч не готов",
        mode="manual",
    ),
    Tool(
        key="ForcAD", name="ForcAD", category="platform", stars=199,
        url="https://github.com/pomo-mondreganto/ForcAD",
        what="платформа A/D: раунды, чекеры, табло",
        ad="свой тренировочный стенд, если готовить формат заранее",
        mode="manual",
    ),
)


def _tool(key: str) -> Tool | None:
    for item in CATALOG:
        if item.key == key:
            return item
    return None


def which(name: str) -> str | None:
    """PATH, затем известные каталоги портативного набора и менеджеров."""
    found = shutil.which(name)
    if found:
        return found
    for suffix in ("", ".exe", ".cmd", ".bat", ".py"):
        for directory in EXTRA_DIRS:
            candidate = Path(directory) / (name + suffix)
            if candidate.is_file():
                return str(candidate)
    return None


def _version(binary: str, key: str) -> str:
    for arg in ("--version", "-version", "-V", "version"):
        try:
            result = subprocess.run(
                [binary, arg], capture_output=True, text=True, errors="replace", timeout=12)
        except (OSError, subprocess.SubprocessError):
            continue
        text = (result.stdout or result.stderr or "").strip()
        if text:
            first = text.splitlines()[0].strip()
            if len(first) > 90:
                first = first[:90] + "…"
            return first
    return ""


def status() -> dict:
    """Что установлено и что нет. Один проход, без запусков на каждый пункт."""
    tools: list[dict] = []
    installed = 0
    for item in CATALOG:
        path = which(item.key)
        version = _version(path, item.key) if path else ""
        if path:
            installed += 1
        tools.append({
            "key": item.key,
            "name": item.name,
            "category": item.category,
            "url": item.url,
            "what": item.what,
            "ad": item.ad,
            "mode": item.mode,
            "stars": item.stars,
            "install": [{"how": how, "cmd": cmd} for how, cmd in item.install],
            "presets": [name for name, _ in item.presets],
            "installed": bool(path),
            "path": path or "",
            "version": version,
        })
    return {
        "tools": tools,
        "installed": installed,
        "total": len(CATALOG),
        "by_category": _group(tools),
    }


def _group(tools: list[dict]) -> list[dict]:
    order = ("scan", "sast", "discover", "active", "ad", "defense", "platform")
    names = {
        "scan": "Сканеры уязвимостей",
        "sast": "Анализ исходников",
        "discover": "Разведка и перебор",
        "active": "Эксплуатация",
        "ad": "Обвязка Attack-Defense",
        "defense": "Защита",
        "platform": "Платформа",
    }
    groups: dict[str, list[str]] = {}
    for tool in tools:
        groups.setdefault(tool["category"], []).append(tool["key"])
    return [
        {"key": key, "title": names.get(key, key),
         "tools": groups.get(key, []),
         "installed": sum(1 for tool in tools
                          if tool["category"] == key and tool["installed"])}
        for key in order if key in groups
    ]


def _argv(template: str) -> list[str]:
    """Строка пресета → argv. Кавычки внутри пресета не поддерживаются намеренно."""
    return [part for part in template.split() if part]


def build_argv(tool: Tool, preset: str, *, base: str = "", url: str = "",
               wordlist: str = "", path: str = "", out: str = "",
               rules: str = "") -> list[str]:
    template = dict(tool.presets).get(preset)
    if template is None:
        raise ValueError(f"у {tool.key} нет пресета {preset}")
    values = {
        "base": base.rstrip("/"),
        "url": url or base,
        "wordlist": wordlist,
        "path": path or ".",
        "out": out,
        "rules": rules,
    }
    argv: list[str] = []
    for part in _argv(template):
        try:
            part = part.format(**values)
        except KeyError as error:
            raise ValueError(f"в пресете не хватает значения: {error}") from error
        argv.append(part)
    return argv


def run(key: str, preset: str = "safe", *, base: str = "", url: str = "",
        wordlist: str = "", path: str = "", out: str = "", rules: str = "",
        allow_active: bool = False, timeout: int = DEFAULT_TIMEOUT) -> dict:
    """Запуск одного инструмента. Возвращает находки в общей форме."""
    tool = _tool(key)
    if tool is None:
        return {"error": f"нет инструмента {key}", "findings": []}
    if tool.mode == "active" and not allow_active:
        return {"error": f"{tool.name} меняет состояние цели: нужен боевой режим",
                "findings": [], "needs_active": True}
    binary = which(key)
    if not binary:
        hint = "; ".join(cmd for _, cmd in tool.install) or "установить вручную"
        return {"error": f"{tool.name} не установлен", "install": hint, "findings": []}

    if not out:
        out = str(Path(os.environ.get("TEMP", "/tmp")) / f"ad-audit-{key}-{int(time.time())}.json")
    try:
        argv = build_argv(tool, preset, base=base, url=url, wordlist=wordlist,
                          path=path, out=out, rules=rules)
    except ValueError as error:
        return {"error": str(error), "findings": []}

    command = [binary] + argv
    started = time.time()
    try:
        result = subprocess.run(command, capture_output=True, text=True,
                                errors="replace", timeout=timeout)
        stdout = (result.stdout or "")[:MAX_OUTPUT]
        stderr = (result.stderr or "")[:MAX_OUTPUT // 4]
        code = result.returncode
    except subprocess.TimeoutExpired:
        return {"error": f"{tool.name}: выход за {timeout} с", "command": command,
                "findings": []}
    except OSError as error:
        return {"error": f"{tool.name}: {error}", "command": command, "findings": []}

    findings = parse(tool.key, stdout, stderr, out)
    return {
        "tool": tool.key,
        "name": tool.name,
        "preset": preset,
        "command": command,
        "code": code,
        "elapsed": round(time.time() - started, 2),
        "findings": findings,
        "total": len(findings),
        "stdout": stdout[-4000:],
        "stderr": stderr[-1500:],
        "out": out if Path(out).exists() else "",
    }


# --------------------------------------------------------------------------
# разбор вывода


def _finding(kind: str, severity: str, where: str, evidence: str,
             why: str, patch: str = "", source: str = "") -> dict:
    return {
        "kind": kind,
        "severity": severity,
        "where": where,
        "evidence": evidence[:300],
        "why": why,
        "patch": patch,
        "source": source,
    }


def _json_lines(text: str) -> list[dict]:
    items: list[dict] = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            items.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return items


def _json_doc(text: str):
    text = text.strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


def parse(key: str, stdout: str, stderr: str = "", out: str = "") -> list[dict]:
    """Вывод инструмента → список находок. Терпим к версиям и форматам."""
    payload = ""
    if out and Path(out).exists():
        try:
            payload = Path(out).read_text(encoding="utf-8", errors="replace")
        except OSError:
            payload = ""
    text = payload or stdout
    parser = PARSERS.get(key)
    if parser is None:
        return _parse_text(key, text or stderr)
    try:
        return parser(text, stderr)
    except (ValueError, KeyError, TypeError):
        return _parse_text(key, text or stderr)


def _parse_nuclei(text: str, stderr: str) -> list[dict]:
    findings: list[dict] = []
    for item in _json_lines(text):
        info = item.get("info") or {}
        findings.append(_finding(
            kind=(info.get("name") or item.get("template-id") or "nuclei"),
            severity=(info.get("severity") or "info").lower(),
            where=str(item.get("matched-at") or item.get("host") or ""),
            evidence=str(item.get("matcher-name") or item.get("template-id") or ""),
            why=str((info.get("description") or "шаблон nuclei сработал").split("\n")[0]),
            source="nuclei",
        ))
    return findings


def _parse_ffuf(text: str, stderr: str) -> list[dict]:
    findings: list[dict] = []
    doc = _json_doc(text)
    results = []
    if isinstance(doc, dict):
        results = doc.get("results") or []
    elif isinstance(doc, list):
        results = doc
    for item in results:
        if not isinstance(item, dict):
            continue
        status = item.get("status") or item.get("status_code") or ""
        findings.append(_finding(
            kind="Найден путь",
            severity="medium" if str(status) in {"200", "204"} else "info",
            where=str(item.get("url") or item.get("input", {}).get("FUZZ", "")),
            evidence=f"HTTP {status}, {item.get('length', '?')} байт",
            why="Путь отвечает: ручка существует и, возможно, не требует входа.",
            patch="Закрыть ручку аутентификацией или убрать из сборки.",
            source="ffuf",
        ))
    return findings


def _parse_semgrep(text: str, stderr: str) -> list[dict]:
    findings: list[dict] = []
    doc = _json_doc(text)
    if not isinstance(doc, dict):
        return findings
    for item in doc.get("results") or []:
        extra = item.get("extra") or {}
        start = (item.get("start") or {}).get("line", 0)
        findings.append(_finding(
            kind=str(item.get("check_id") or "semgrep"),
            severity=str(extra.get("severity") or "medium").lower(),
            where=f"{item.get('path')}:{start}",
            evidence=str(extra.get("lines") or extra.get("message") or "")[:200],
            why=str(extra.get("message") or ""),
            source="semgrep",
        ))
    return findings


def _parse_gosec(text: str, stderr: str) -> list[dict]:
    findings: list[dict] = []
    doc = _json_doc(text)
    if not isinstance(doc, dict):
        return findings
    for item in doc.get("Issues") or []:
        findings.append(_finding(
            kind=str(item.get("rule_id") or "gosec"),
            severity=str(item.get("severity") or "medium").lower(),
            where=f"{item.get('file')}:{item.get('line')}",
            evidence=str(item.get("code") or "")[:200].strip(),
            why=str(item.get("details") or ""),
            source="gosec",
        ))
    return findings


def _parse_bandit(text: str, stderr: str) -> list[dict]:
    findings: list[dict] = []
    doc = _json_doc(text)
    if not isinstance(doc, dict):
        return findings
    for item in doc.get("results") or []:
        findings.append(_finding(
            kind=str(item.get("test_name") or item.get("test_id") or "bandit"),
            severity=str(item.get("issue_severity") or "medium").lower(),
            where=f"{item.get('filename')}:{item.get('line_number')}",
            evidence=str(item.get("issue_text") or "")[:200],
            why=str(item.get("issue_text") or ""),
            source="bandit",
        ))
    return findings


def _parse_njsscan(text: str, stderr: str) -> list[dict]:
    findings: list[dict] = []
    doc = _json_doc(text)
    if not isinstance(doc, dict):
        return findings
    for rule, items in doc.items():
        if rule in {"errors", "files", "nodejs"} and isinstance(items, list):
            for item in items:
                if not isinstance(item, dict):
                    continue
                findings.append(_finding(
                    kind=str(item.get("title") or rule),
                    severity=str(item.get("severity") or "medium").lower(),
                    where=str(item.get("filename") or ""),
                    evidence=str(item.get("details") or "")[:200],
                    why=str(item.get("description") or ""),
                    source="njsscan",
                ))
    return findings


def _parse_gitleaks(text: str, stderr: str) -> list[dict]:
    findings: list[dict] = []
    doc = _json_doc(text)
    items = doc if isinstance(doc, list) else (doc or {}).get("findings") or []
    for item in items:
        if not isinstance(item, dict):
            continue
        findings.append(_finding(
            kind=f"Секрет: {item.get('RuleID') or item.get('Description') or 'найден'}",
            severity="high",
            where=f"{item.get('File')}:{item.get('StartLine')}",
            evidence=str(item.get("Match") or "")[:120],
            why="Ключ или пароль лежит в файлах сервиса: доступ без взлома.",
            patch="Вынести в переменные окружения и сменить значение.",
            source="gitleaks",
        ))
    return findings


def _parse_trivy(text: str, stderr: str) -> list[dict]:
    findings: list[dict] = []
    doc = _json_doc(text)
    if not isinstance(doc, dict):
        return findings
    for result in doc.get("Results") or []:
        target = result.get("Target", "")
        for item in result.get("Vulnerabilities") or []:
            findings.append(_finding(
                kind=f"{item.get('VulnerabilityID', 'CVE')} · {item.get('PkgName', '')}",
                severity=str(item.get("Severity") or "medium").lower(),
                where=str(target),
                evidence=str(item.get("Title") or "")[:200],
                why="Зависимость с известной уязвимостью.",
                patch=str(item.get("FixedVersion") or "обновить пакет"),
                source="trivy",
            ))
    return findings


def _parse_arjun(text: str, stderr: str) -> list[dict]:
    findings: list[dict] = []
    doc = _json_doc(text)
    if not isinstance(doc, dict):
        return _parse_text("arjun", text)
    for url, data in doc.items():
        for method, params in (data or {}).items():
            names = params.get("params") if isinstance(params, dict) else None
            for name in (names or []):
                findings.append(_finding(
                    kind="Скрытый параметр",
                    severity="medium",
                    where=f"{url} · {method}",
                    evidence=str(name),
                    why="Параметр принимается, но не документирован: часто именно он — вход.",
                    source="arjun",
                ))
    return findings


def _parse_text(key: str, text: str) -> list[dict]:
    """Общий разбор: строки, похожие на находку, плюс объяснение инструмента."""
    findings: list[dict] = []
    marks = ("[+]", "[vulnerable]", "VULNERABLE", "Parameter:", "is vulnerable",
             "[FOUND]", "[CRITICAL]", "[HIGH]", "SQL injection", "XSS", "vulnerable")
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or len(stripped) > 400:
            continue
        if any(mark in stripped for mark in marks):
            findings.append(_finding(
                kind=f"{key}: срабатывание",
                severity="medium",
                where=key,
                evidence=stripped[:200],
                why=f"{key} нашёл потенциальную проблему. Проверить вручную.",
                source=key,
            ))
    return findings[:200]


PARSERS = {
    "nuclei": _parse_nuclei,
    "ffuf": _parse_ffuf,
    "semgrep": _parse_semgrep,
    "gosec": _parse_gosec,
    "bandit": _parse_bandit,
    "njsscan": _parse_njsscan,
    "gitleaks": _parse_gitleaks,
    "trivy": _parse_trivy,
    "arjun": _parse_arjun,
}


# --------------------------------------------------------------------------
# свои semgrep-правила на случай, если semgrep есть, а сети нет


SEMGREP_RULES = r"""rules:
  - id: ad-route-without-auth
    languages: [go, python, javascript, php]
    severity: WARNING
    message: "Маршрут без проверки авторизации рядом"
    patterns:
      - pattern-either:
          - pattern: $R.$M("/$P", ...)
          - pattern: "@app.route("/$P", ...)"
      - pattern-not-inside: |
          $FUNC(...)
          ...
          auth(...)
          ...
          $R.$M("/$P", ...)
  - id: ad-flag-in-response
    languages: [go, python, javascript]
    severity: ERROR
    message: "Флаг уходит в ответ клиенту"
    patterns:
      - pattern-either:
          - pattern: return {... "flag": $X ...}
          - pattern: jsonify(..., flag=$X, ...)
          - pattern: c.JSON(..., map[string]interface{}{"flag": $X, ...})
  - id: ad-role-from-request
    languages: [go, python, javascript]
    severity: ERROR
    message: "Роль или баланс берутся из запроса"
    patterns:
      - pattern-either:
          - pattern: $U.role = $REQ.body.role
          - pattern: $U.Role = $REQ.Role
          - pattern: $U["role"] = $REQ.body["role"]
          - pattern: $U.balance = $REQ.body.balance
"""


def write_semgrep_rules(directory: str) -> str:
    """Положить свои правила на диск и вернуть путь к каталогу."""
    target = Path(directory)
    target.mkdir(parents=True, exist_ok=True)
    path = target / "ad-audit.yaml"
    path.write_text(SEMGREP_RULES, encoding="utf-8")
    return str(target)


def resolvable() -> list[dict]:
    """Только установленное: для интерфейса и для быстрого выбора."""
    return [tool for tool in status()["tools"] if tool["installed"]]
