"""Смысловой разбор исходников сервиса под Attack-Defense.

`patterns.py` ищет опасные вызовы построчно: склейка SQL, `eval`, чтение
файла. Это ловит классику, но пропускает то, чем на A/D реально забирают
флаги: маршрут без проверки прав, объект по id без владельца, роль из тела
запроса, чтение-изменение-запись баланса без блокировки, доверие заголовку
`X-User`, флаг в ответе любому клиенту.

Здесь второй проход: те же находки по форме, но правила смотрят на окно
строк и на смысл конструкции. Правило либо срабатывает, либо молчит —
никаких «возможно» без пометки `confidence`.

Модуль ничего не запускает и никуда не ходит: только чтение файлов.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

from .languages import language_of
from .patterns import is_generated

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

MAX_FILE_BYTES = 2_000_000
SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "__pycache__", ".mypy_cache",
    ".pytest_cache", "dist", "build", "target", "bin", "obj", ".venv", "venv",
    ".idea", ".vscode", "coverage", ".next", ".nuxt", "site-packages",
}
SOURCE_EXT = {
    ".go", ".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".php", ".rb",
    ".java", ".kt", ".cs", ".rs", ".c", ".cc", ".cpp", ".h", ".hpp", ".lua",
    ".sh", ".sql", ".vue", ".svelte",
}
CONFIG_EXT = {
    ".yml", ".yaml", ".json", ".toml", ".ini", ".conf", ".env", ".properties",
    ".xml", ".tf",
}


# --------------------------------------------------------------------------
# окно файла


class View:
    """Один файл в виде, удобном правилам: строки, язык, окна."""

    def __init__(self, path: str, text: str) -> None:
        self.path = path
        self.text = text
        self.lines = text.splitlines()
        self.lower = text.lower()
        self.language = language_of(path, text)

    def window(self, line: int, before: int = 4, after: int = 8) -> str:
        low = max(0, line - 1 - before)
        high = min(len(self.lines), line + after)
        return "\n".join(self.lines[low:high])

    def at(self, line: int) -> str:
        if 1 <= line <= len(self.lines):
            return self.lines[line - 1]
        return ""

    def is_comment(self, line: int) -> bool:
        stripped = self.at(line).lstrip()
        if stripped.startswith(("//", "/*", "*", "<!--", "--")):
            return True
        if stripped.startswith("#") and self.language not in {
            "c", "cpp", "csharp", "go", "rust", "java", "kotlin", "php",
        }:
            return True
        return False


# --------------------------------------------------------------------------
# правило и находка


@dataclass(frozen=True)
class Rule:
    id: str
    kind: str
    severity: str
    why: str
    patch: str
    detector: str
    cwe: str = ""
    langs: tuple[str, ...] = ()
    confidence: str = "medium"


def _digest(path: str, line: int, rule: str) -> str:
    return hashlib.sha1(f"sast:{path}:{line}:{rule}".encode()).hexdigest()[:10]


def _finding(rule: Rule, view: View, line: int, confidence: str | None = None,
             why: str | None = None, patch: str | None = None) -> dict:
    snippet = view.at(line).strip()[:240]
    start = max(0, line - 4) + 1
    return {
        "id": _digest(view.path, line, rule.id),
        "rule": rule.id,
        "kind": rule.kind,
        "severity": rule.severity,
        "file": view.path,
        "line": line,
        "snippet": snippet,
        "context": view.lines[max(0, line - 4): min(len(view.lines), line + 3)],
        "context_start": start,
        "why": why or rule.why,
        "patch": patch or rule.patch,
        "checker_risk": "high" if "/_checker" in snippet else "medium",
        "language": view.language,
        "cwe": rule.cwe,
        "confidence": confidence or rule.confidence,
        "source": "sast",
    }


# --------------------------------------------------------------------------
# общие шаблоны


ROUTE_PATTERNS: tuple[tuple[re.Pattern, int], ...] = (
    (re.compile(r"""@\w+\.(?:route|get|post|put|delete|patch)\(\s*["']([^"']+)""", re.I), 1),
    (re.compile(r"""\.(?:GET|POST|PUT|DELETE|PATCH|Handle|HandleFunc|Route)\(\s*["']([^"']+)["']"""), 1),
    (re.compile(r"""(?:http|mux)\.HandleFunc\(\s*["']([^"']+)"""), 1),
    (re.compile(r"""@(?:Get|Post|Put|Delete|Patch)Mapping\(\s*(?:value\s*=\s*)?["']([^"']+)"""), 1),
    (re.compile(r"""@(?:Get|Post|Put|Delete|Patch)\(\s*["']([^"']+)["']"""), 1),
    (re.compile(r"""\[Http(?:Get|Post|Put|Delete|Patch)\(\s*"([^"]*)"\s*\)\]"""), 1),
    (re.compile(r"""\[Http(?:Get|Post|Put|Delete|Patch)\(\s*'([^']*)'\s*\)\]"""), 1),
    (re.compile(r"""(?:self\.path|\bpath|route)\s*(?:===?|\.equals\(|in\s*\()\s*["'](/[^"']+)"""), 1),
    (re.compile(r"""Route::(?:get|post|put|delete|patch|any)\(\s*["']([^"']+)""", re.I), 1),
    (re.compile(r"""^\s*(?:get|post|put|delete|patch)\s+["']([^"']+)""", re.I), 1),
    (re.compile(r"""\$app->(?:get|post|put|delete|patch)\(\s*["']([^"']+)""", re.I), 1),
)

GUARD_RE = re.compile(
    r"(?:"
    r"\brequire_?auth|require_?login|require_?user|requires?_?auth|"
    r"\blogin_required\b|\bauth_?required\b|\bauthenticated\b|"
    r"\bAuthMiddleware\b|\bRequireAuth\b|\bRequireRole\b|\bRequireAdmin\b|\bRequireUser\b|"
    r"\bverify_?token\b|\bverify_?jwt\b|\bvalidate_?token\b|\bcheck_?session\b|\bcheck_?auth\b|"
    r"\bget_?current_?user\b|\bcurrent_?user\b|\bGetUserID\b|\bGetUser\b|\bgetSession\b|\bGetSession\b|"
    r"\bauthorize\s*\(|\bpermission_?required\b|\bhas_?permission\b|\bhas_?role\b|\bis_admin\s*\(|"
    r"\bsession\s*\[|\brequest\.user\b|\bc\.Get\(\s*[\"']user|\bcontext\.user\b|"
    r"\.Use\(\s*(?:Auth|auth|Require|JWT|jwt|Middleware|middleware)|"
    r"\bDepends\(\s*(?:get_current|auth|require|current_)|"
    r"\bBeforeFunc\(|BeforeRequest\(|@login_required|@jwt_required"
    r")",
    re.I,
)
ADMIN_GUARD_RE = re.compile(
    r"(?:"
    r"\bRequireRole\b|\bRequireAdmin\b|\brequire_?role\b|\brequire_?admin\b|"
    r"\bis_?admin\s*\(|\bisAdmin\s*\(|\bhas_?role\b|\bhas_?permission\b|"
    r"\brole\s*(?:===?|!==?)\s*[\"']admin|[\"']admin[\"']\s*(?:===?|!==?)\s*\w*role|"
    r"\badmin(?:_|)only\b|\bmust_?be_?admin\b|\bcheckAdmin\b|\bassertAdmin\b|"
    r"\bif\s+[^;\n]*(?:role|admin|permission|staff)[^;\n]*(?:===?|!==?|in\s*\[|not\s+in)|"
    r"\b(?:role|roles|permissions)\s*\.\s*(?:includes|contains|has)\("
    r")",
    re.I,
)
PUBLIC_PATH_RE = re.compile(
    r"(?:health|healthz|ready|live|metrics|static|assets|favicon|login|logout|register|"
    r"signup|signin|public|index|version|ping|robots|favicon|\.css|\.js|\.png|\.ico)",
    re.I,
)
MUTATING_METHOD_RE = re.compile(r"""\.(?:POST|PUT|DELETE|PATCH|Post|Put|Delete|Patch)\(|\[Http(?:Post|Put|Delete|Patch)""")
ID_SEGMENT_RE = re.compile(r"(?:\{[^}]*[iI]d[^}]*\}|<[^>]*id[^>]*>|:[a-z_]*id\b|/\d+\b)")


def _routes(view: View) -> list[tuple[int, str]]:
    found: list[tuple[int, str]] = []
    seen: set[int] = set()
    for number, line in enumerate(view.lines, 1):
        for pattern, group in ROUTE_PATTERNS:
            match = pattern.search(line)
            if not match:
                continue
            path = (match.group(group) or "").strip()
            if not path.startswith(("/", ":", "*")) and "/" not in path:
                continue
            if number in seen:
                continue
            seen.add(number)
            found.append((number, path))
            break
    return found


# --------------------------------------------------------------------------
# правила


def _guarded_receivers(view: View) -> set[str]:
    """Имена роутеров, к которым уже прикручен middleware авторизации."""
    guarded: set[str] = {"protected", "auth", "secure", "private", "member", "authed",
                         "admin", "internal", "session"}
    pattern = re.compile(
        r"""(\w+)\s*(?::=|=)\s*[\w.]*\.\s*(?:Group|Route|NewRouter|Scope)\([^)\n]*"""
        r"""(?:Auth|auth|JWT|jwt|Require|require|middleware\.\w*Auth)""",
    )
    for line in view.lines:
        match = pattern.search(line)
        if match:
            guarded.add(match.group(1))
    return guarded


RECEIVER_RE = re.compile(r"""(\w+)\s*\.\s*(?:GET|POST|PUT|DELETE|PATCH|Get|Post|Put|Delete|Patch|Handle|HandleFunc)\s*\(""")


def detect_auth_guard(view: View) -> list[tuple[int, str | None, str | None]]:
    hits: list[tuple[int, str | None, str | None]] = []
    guarded = _guarded_receivers(view)
    for number, path in _routes(view):
        if PUBLIC_PATH_RE.search(path):
            continue
        line = view.at(number)
        receiver = RECEIVER_RE.search(line)
        if receiver and receiver.group(1) in guarded:
            continue
        mutating = bool(MUTATING_METHOD_RE.search(line)) or bool(ID_SEGMENT_RE.search(path))
        if not mutating:
            continue
        window = view.window(number, before=2, after=30)
        if GUARD_RE.search(window):
            continue
        hits.append((
            number,
            "Маршрут с параметром объекта или изменяющий состояние, рядом нет проверки "
            "сессии, роли или владельца. Первый запрос после аудита — без токена.",
            "Обернуть обработчик проверкой: сессия обязательна, объект принадлежит "
            "вызывающему. Проверка ставится до чтения данных.",
        ))
    return hits


def detect_admin_route(view: View) -> list[tuple[int, str | None, str | None]]:
    hits: list[tuple[int, str | None, str | None]] = []
    for number, path in _routes(view):
        if not re.search(r"(?:admin|manage|internal|debug|console|panel|superuser)", path, re.I):
            continue
        window = view.window(number, before=2, after=30)
        if ADMIN_GUARD_RE.search(window):
            continue
        hits.append((
            number,
            "Административный маршрут без проверки роли: аутентификации мало, "
            "нужен признак администратора.",
            "Проверять роль до обработки: role == 'admin'. Отдавать 403, а не 404-заглушку.",
        ))
    return hits


ORM_BY_ID = (
    re.compile(r"""\.objects\.get\(\s*(?:pk|id)\s*=\s*(?:request|req)\b"""),
    re.compile(r"""\.query\.get\(\s*(?:int\()?\s*(?:request|req)\b"""),
    re.compile(r"""findByPk\(\s*(?:req|request|Number\()"""),
    re.compile(r"""\.(?:findOne|findById|findByIdOrThrow|find_by_id|FindByID|GetByID|SelectByID)\(\s*(?:req|request|ctx|params|id\b)"""),
    re.compile(r"""\.(?:Find|First)\(\s*&\w+\s*,\s*(?:c\.Param|r\.PathValue|req\.params|request\.)"""),
    re.compile(r"""SELECT\s+\*\s+FROM\s+\w+\s+WHERE\s+(?:\w+\.)?id\s*=\s*(?:\$1|@p1|\?|:\w+)\s*(?:LIMIT 1)?\s*["']""", re.I),
)
OWNER_RE = re.compile(
    r"\b(?:user_?id|owner_?id|account_?id|author_?id|tenant_?id|created_?by|owner|user)\b\s*(?:=|==|\?|:|\$)",
    re.I,
)


def detect_idor(view: View) -> list[tuple[int, str | None, str | None]]:
    hits: list[tuple[int, str | None, str | None]] = []
    for number, line in enumerate(view.lines, 1):
        for pattern in ORM_BY_ID:
            if pattern.search(line) is None:
                continue
            window = view.window(number, before=4, after=12)
            if OWNER_RE.search(window):
                continue
            hits.append((
                number,
                "Объект достаётся по идентификатору из запроса, владелец в условии "
                "не участвует: чужой объект читается тем же кодом.",
                "Добавить владельца в условие: WHERE id=? AND user_id=?. Проверять "
                "права после выборки — вторая линия, а не первая.",
            ))
            break
    return hits


# Параметр пути в обработчике: id пришёл от клиента, а не из сессии.
FUNC_START = re.compile(
    r"\s*(?:func\s+\w|def\s+\w|async\s+def\s+\w|function\s+\w|public\s+function\s+\w|"
    r"private\s+function\s+\w|protected\s+function\s+\w)",
)
SQL_BY_PARAM = re.compile(
    r"""\bSELECT\b[^\n;]*?\bFROM\s+(\w+)[^\n;]*?\bWHERE\s+([^\n;"]+)""",
    re.I,
)
SQL_PARAM_BIND = re.compile(r"(?:\$1|\?|@p1)")
OWNER_COLUMN = re.compile(r"\b(?:user_?id|owner_?id|account_?id|tenant_?id|created_?by)\b", re.I)


def _function_block(view: View, line: int) -> str:
    """Тело функции, внутри которой стоит строка."""
    start = 0
    for index in range(line - 1, -1, -1):
        if FUNC_START.match(view.lines[index]):
            start = index
            break
    end = len(view.lines)
    for index in range(line, len(view.lines)):
        if index > start and FUNC_START.match(view.lines[index]):
            end = index
            break
    return "\n".join(view.lines[start:end])


ASSIGN_FROM_ROUTE = re.compile(
    r"""(\w+)\s*(?::=|=)\s*(?:c\.Param\(|\.Params\.Get\(|req\.params|request\.args\.get\(|"""
    r"""request\.GET\[|request\.query|params\[|r\.PathValue\()""",
)
LITERAL = re.compile(r""""[^"\n]*"|'[^'\n]*'""")


def _strip_literals(text: str) -> str:
    return LITERAL.sub('""', text)


def detect_sql_idor(view: View) -> list[tuple[int, str | None, str | None]]:
    """SELECT по идентификатору из пути без фильтра владельца.

    Это то, чем на A/D забирают чужой флаг: обработчик берёт `id` из адреса,
    подставляет в WHERE и отдаёт объект. Владелец в запросе не участвует —
    значит, подходит любой чужой id.

    Проверяется связка: имя, прочитанное из адреса, обязано стоять в аргументах
    этого же запроса. Иначе это выборка по полю уже найденного объекта — она
    наследует его права и отдельной дырой не является.
    """
    hits: list[tuple[int, str | None, str | None]] = []
    for number, line in enumerate(view.lines, 1):
        if view.is_comment(number):
            continue
        if not re.search(r"\bWHERE\b", line, re.I):
            continue
        joined = " ".join(view.lines[max(0, number - 5):number]).strip()
        match = SQL_BY_PARAM.search(joined)
        if not match:
            continue
        table, condition = match.group(1), match.group(2)
        if not SQL_PARAM_BIND.search(condition):
            continue
        column_match = re.match(r"\s*(\w+)", condition)
        column = column_match.group(1) if column_match else "id"
        if OWNER_COLUMN.search(condition) or column.lower() in {"user_id", "owner_id"}:
            continue
        block = _function_block(view, number)
        route_vars = set(ASSIGN_FROM_ROUTE.findall(block))
        if not route_vars:
            continue
        tail = _strip_literals(view.window(number, before=0, after=2))
        if not any(re.search(rf"\b{re.escape(name)}\b", tail) for name in route_vars):
            continue
        # Проверка владельца после выборки закрывает дыру не всегда, но её наличие
        # меняет диагноз: без неё находка честная.
        if re.search(r"(?:bill|row|obj|item|user|order)\.\w*[Uu]ser_?[Ii]d\s*[!=]=", block):
            continue
        hits.append((
            number,
            f"Выборка из `{table}` по `{column}`, который пришёл из адреса. "
            "Владелец в условии не участвует: чужой идентификатор отдаёт чужой объект.",
            "Добавить владельца в условие (user_id = сессия) или проверять его после "
            "выборки до отдачи данных. Проверка роли — не замена проверке владельца.",
        ))
    return hits


# Прямое присваивание тела модели: клиент назначает поля без разбора.
MASS_ASSIGN = (
    re.compile(r"""update\(\s*\*\*\s*(?:request|req)\."""),
    re.compile(r"""Object\.assign\(\s*[\w.]+\s*,\s*(?:req|request)\.body"""),
    re.compile(r"""Object\.assign\(\s*[\w.]+\s*,\s*body\b"""),
    re.compile(r"""\$set\s*:\s*(?:req|request)\.body"""),
    re.compile(r"""\.(?:create|update|save|insert)\(\s*(?:req|request)\.(?:body|json|data)"""),
    re.compile(r"""\.assign\(\s*this\s*,\s*(?:body|payload|data)\b"""),
    re.compile(r"""User\(\*\*\s*request\.(?:json|form|POST)"""),
)

# Разбор тела в структуру: сам по себе не дыра — дыра начинается там, где эта
# структура целиком уходит в модель. `ShouldBindJSON(&req)` в DTO есть в любом
# сервисе; находка обязана показать запись в базу.
BIND_TO_STRUCT = (
    re.compile(r"""ShouldBind(?:JSON)?\(\s*&(\w+)"""),
    re.compile(r"""\.Bind(?:JSON)?\(\s*&(\w+)"""),
    re.compile(r"""json\.Unmarshal\(\s*\w*[Bb]ody[^,]*,\s*&(\w+)"""),
)
MODEL_SINK = (
    r"(?:Create|Save|Updates?|Insert|Persist|Merge|Store|Put)\s*\(\s*&?\s*{var}\b"
    r"|\.(?:create|save|update|insert|put)\s*\(\s*&?\s*{var}\b"
)


def _bound_struct_written(view: View, line: int, var: str) -> bool:
    """Структура из запроса уходит в запись модели целиком?"""
    window = view.window(line, before=0, after=45)
    return bool(re.search(MODEL_SINK.format(var=re.escape(var)), window, re.I))


HANDLER_SCOPE = re.compile(
    r"(?:func\s+\w*\s*\([^)]*(?:\*gin\.Context|\*http\.Request|http\.ResponseWriter|"
    r"\*fiber\.Ctx|echo\.Context|\*echo\.Context|r \*http)|"
    r"def\s+\w+\([^)]*(?:request|req)\b|"
    r"async\s+(?:function\s+)?\w*\([^)]*(?:req|request)\b|"
    r"function\s+\w+\([^)]*\$(?:request|_GET|_POST)|"
    r"public\s+function\s+\w+\([^)]*Request)",
    re.I,
)


def _in_handler(view: View, line: int) -> bool:
    """Строка внутри обработчика запроса, а не внутри клиента к чужому API."""
    low = max(0, line - 80)
    head = "\n".join(view.lines[low:line])
    matches = list(HANDLER_SCOPE.finditer(head))
    return bool(matches)


def detect_mass_assign(view: View) -> list[tuple[int, str | None, str | None]]:
    hits: list[tuple[int, str | None, str | None]] = []
    internal = re.compile(r"(?:resp\.Body|client\.Do\(|http\.Get\(|http\.Post\(|io\.ReadAll\(|\.json\(\)|response\.|Response\.body)", re.I)
    for number, line in enumerate(view.lines, 1):
        if view.is_comment(number):
            continue
        direct = next((pattern for pattern in MASS_ASSIGN if pattern.search(line)), None)
        bound: str | None = None
        if direct is None:
            for pattern in BIND_TO_STRUCT:
                match = pattern.search(line)
                if match:
                    bound = match.group(1)
                    break
            if bound is None:
                continue
            # Структура из запроса должна уйти в запись модели целиком.
            if not _bound_struct_written(view, number, bound):
                continue
        window = view.window(number, before=3, after=3)
        if internal.search(window):
            # тело чужого сервиса, а не клиента: это ответ, не ввод
            continue
        if not _in_handler(view, number):
            # разбор ответа внешнего API в клиенте, а не приём запроса
            continue
        hits.append((
            number,
            "Тело запроса уходит в модель целиком: клиент сам назначает поля, "
            "включая роль, баланс и владельца.",
            "Перечислить разрешённые поля явно (allowlist). Роль и баланс — "
            "только на сервере, никогда из тела.",
        ))
    return hits


ROLE_FROM_BODY = re.compile(
    r"""\b(?:role|roles|is_?admin|isAdmin|admin|permissions?|balance|credits|score|"""
    r"""price|amount|discount|verified|owner_?id|user_?id|group|plan|tier)\s*=\s*"""
    r"""(?:req|request|body|data|input|payload|params|form|json)\b""",
    re.I,
)


def detect_role_from_body(view: View) -> list[tuple[int, str | None, str | None]]:
    hits: list[tuple[int, str | None, str | None]] = []
    principal = re.compile(r"(?:request|req|ctx|context)\.(?:user|session|auth|identity|principal)\b", re.I)
    for number, line in enumerate(view.lines, 1):
        if view.is_comment(number):
            continue
        match = ROLE_FROM_BODY.search(line)
        if not match:
            continue
        # `owner_id=request.user.id` — это не тело запроса, а сессия.
        # Владелец из проверенной сессии как раз и есть правильный код.
        if principal.search(line):
            continue
        field = match.group(0).split("=")[0].strip()
        hits.append((
            number,
            f"Поле `{field}` берётся из запроса. Это привилегия, а не данные: "
            "подмена одного поля даёт чужой уровень доступа.",
            f"`{field}` ставит только сервер. Из запроса принимаются лишь те поля, "
            "которые не влияют на права и деньги.",
        ))
    return hits


RACE_READ = re.compile(r"\b(?:balance|stock|amount|credits|points|count|quantity|limit|quota|price)\b", re.I)
RACE_WRITE = re.compile(r"\b(?:UPDATE|update|save|Save|SET\s|Exec|execute|commit|incr|decr|\$inc)\b")
RACE_LOCK = re.compile(r"\b(?:FOR\s+UPDATE|transaction|Transaction|begin|BEGIN|lock|Lock|atomic|Atomic|mutex|sync\.Mutex|SELECT\s+.*\s+FOR)\b")


def detect_race(view: View) -> list[tuple[int, str | None, str | None]]:
    hits: list[tuple[int, str | None, str | None]] = []
    for number, line in enumerate(view.lines, 1):
        if view.is_comment(number):
            continue
        if not re.search(r"\bif\b.*(?:balance|stock|amount|credits|points|quantity|quota)", line, re.I):
            continue
        window = view.window(number, before=2, after=14)
        if not RACE_WRITE.search(window) or RACE_LOCK.search(window):
            continue
        if not RACE_READ.search(line):
            continue
        hits.append((
            number,
            "Проверка остатка и списание — раздельные операции без блокировки: "
            "два параллельных запроса проходят проверку вместе.",
            "Один атомарный запрос: UPDATE ... SET balance = balance - ? WHERE id = ? "
            "AND balance >= ?. Либо транзакция с FOR UPDATE / мьютекс.",
        ))
    return hits


JWT_RULES = (
    (re.compile(r"""verify_signature["']?\s*[:=]\s*False"""), "Подпись JWT не проверяется: токен собирается вручную."),
    (re.compile(r"""\bParseUnverified\b"""), "Go разбирает токен без проверки подписи (ParseUnverified)."),
    (re.compile(r"""algorithms?\s*=\s*\[\s*["']none["']""", re.I), "Принимается alg=none."),
    (re.compile(r"""algorithms?\s*=\s*["']none["']""", re.I), "Принимается alg=none."),
    (re.compile(r"""ignoreExpiration["']?\s*[:=]\s*true""", re.I), "Срок жизни токена не проверяется."),
    (re.compile(r"""(?:jwt|jose|token|bearer)[^\n]*\bverify\s*[:=]\s*False""", re.I),
     "Подпись токена отключена флагом verify=False."),
    (re.compile(r"""alg\w*\s*[:=]\s*[^,;\n]*(?:header|request|req\.|body)""", re.I),
     "Алгоритм берётся из заголовка токена: подмена alg обходит проверку."),
)


def detect_jwt(view: View) -> list[tuple[int, str | None, str | None]]:
    hits: list[tuple[int, str | None, str | None]] = []
    if not re.search(r"\b(?:jwt|jose|bearer|token)\b", view.lower):
        return hits
    for number, line in enumerate(view.lines, 1):
        if view.is_comment(number):
            continue
        for pattern, why in JWT_RULES:
            if pattern.search(line) is None:
                continue
            hits.append((
                number,
                why,
                "Фиксировать алгоритм на сервере (HS256/RS256 по конфигу), проверять "
                "подпись и срок. alg=none не принимать никогда.",
            ))
            break
    return hits


PASSWORD_EQ = re.compile(
    r"""\b(?:password|passwd|pwd|secret|token|hash|otp)\b\s*(?:===?|!==?)\s*\w""",
    re.I,
)
WEAK_HASH = re.compile(r"""\b(?:md5|sha1)\s*\(""", re.I)


def detect_password(view: View) -> list[tuple[int, str | None, str | None]]:
    hits: list[tuple[int, str | None, str | None]] = []
    for number, line in enumerate(view.lines, 1):
        if view.is_comment(number):
            continue
        if PASSWORD_EQ.search(line):
            hits.append((
                number,
                "Сравнение пароля или токена обычным равенством: утечка по времени "
                "и ранний выход. Часто рядом лежит открытый пароль.",
                "Сравнивать через compare_digest / subtle.ConstantTimeCompare; пароль "
                "хранить только как bcrypt/argon2-хэш.",
            ))
            continue
        if WEAK_HASH.search(line) and re.search(r"(?:password|passwd|pwd|token|secret)", line, re.I):
            hits.append((
                number,
                "Пароль или токен хэшируется MD5/SHA1: подбирается по словарю за секунды.",
                "bcrypt / argon2id / scrypt. MD5 и SHA1 — только для контрольных сумм.",
            ))
    return hits


WEAK_RANDOM = re.compile(r"""(?:Math\.random\(\)|\brandom\.(?:random|randint|choice|randrange)\(|\brand\(\)|\bmt_rand\(|\bsrand\()""")
RANDOM_TARGET = re.compile(r"""(?:token|session|reset|nonce|otp|code|secret|salt|password|invite)""", re.I)


def detect_weak_random(view: View) -> list[tuple[int, str | None, str | None]]:
    hits: list[tuple[int, str | None, str | None]] = []
    for number, line in enumerate(view.lines, 1):
        if view.is_comment(number):
            continue
        if not WEAK_RANDOM.search(line):
            continue
        if not RANDOM_TARGET.search(line) and not RANDOM_TARGET.search(view.window(number, 1, 2)):
            continue
        hits.append((
            number,
            "Токен или код собирается предсказуемым генератором: следующее значение "
            "считается по предыдущим.",
            "secrets.token_urlsafe / crypto.randomBytes / crypto/rand для всего, что "
            "служит доказательством доступа.",
        ))
    return hits


DEBUG_PATTERNS = (
    re.compile(r"""\bdebug\s*=\s*True\b"""),
    re.compile(r"""app\.run\([^)]*debug\s*=\s*True"""),
    re.compile(r"""gin\.SetMode\(\s*gin\.DebugMode\s*\)"""),
    re.compile(r"""\bpprof\b"""),
    re.compile(r"""/debug/(?:pprof|vars|requests)"""),
    re.compile(r"""APP_DEBUG\s*=\s*true""", re.I),
    re.compile(r"""\bxdebug\b""", re.I),
    re.compile(r"""\bwerkzeug\.debug\b"""),
)


def detect_debug(view: View) -> list[tuple[int, str | None, str | None]]:
    hits: list[tuple[int, str | None, str | None]] = []
    for number, line in enumerate(view.lines, 1):
        if view.is_comment(number):
            continue
        for pattern in DEBUG_PATTERNS:
            if pattern.search(line) is None:
                continue
            hits.append((
                number,
                "Отладочный режим или pprof в рабочем сервисе: трассировки, переменные "
                "окружения и внутренние ручки отдаются без аутентификации.",
                "Выключить в проде: debug=False, gin.ReleaseMode, pprof не "
                "регистрировать. Проверить, что чекер не ходит в эти ручки.",
            ))
            break
    return hits


FLAG_IN_ANSWER = (
    re.compile(r"""["']flag["']\s*:""", re.I),
    re.compile(r"""\bflag\b\s*:\s*\w"""),
    re.compile(r"""json(?:ify)?\(\s*[^)]*\bflag\b""", re.I),
    re.compile(r"""return\s+[^;\n]*\bflag\b""", re.I),
    re.compile(r"""\.(?:Text|String|JSON)\(\s*\d+\s*,\s*[^)]*\bflag\b""", re.I),
)

# Ответ клиенту: без него «flag в ответе» — это хранилище флагов, а не утечка.
RESPONSE_SINK = re.compile(
    r"(?:jsonify\(|\.JSON\(|\.String\(|\.Data\(|\.Text\(|write\(|send\(|Response\(|"
    r"Write\(|res\.json|res\.send|respond\(|render\(|fmt\.Fprintf\(|Println\()",
    re.I,
)
# Движок игры и чекер флаги создают и хранят — это их работа, не дыра.
FLAG_ENGINE_PATH = re.compile(
    r"(?:/engine\.py|/checker|/game/|scoring|scoreboard|flagstore|/admin/flags)",
    re.I,
)


def detect_flag_response(view: View) -> list[tuple[int, str | None, str | None]]:
    hits: list[tuple[int, str | None, str | None]] = []
    if not re.search(r"\bflag", view.lower):
        return hits
    if FLAG_ENGINE_PATH.search(view.path.replace("\\", "/")):
        return hits
    for number, line in enumerate(view.lines, 1):
        if view.is_comment(number):
            continue
        if not FLAG_IN_ANSWER_FOR_LINE(line):
            continue
        window = view.window(number, before=6, after=3)
        if re.search(r"(?:checker|putflag|getflag|checkflag|/_checker)", window, re.I):
            continue
        if not RESPONSE_SINK.search(window):
            continue
        hits.append((
            number,
            "Флаг попадает в ответ. Если это не ручка чекера, чужой флаг забирают "
            "одним запросом, а свой — теряют на каждом раунде.",
            "Флаг отдавать только чекеру по его токену. В обычных ответах поля с "
            "флагом нет вообще.",
        ))
    return hits


def FLAG_IN_ANSWER_FOR_LINE(line: str) -> bool:  # noqa: N802
    for pattern in FLAG_IN_ANSWER:
        if pattern.search(line):
            return True
    return False


TRUST_HEADER = re.compile(
    r"""(?:[Hh]eaders?\[|\.(?:Header|GetHeader|header|get)\(\s*)["'](?:X-Forwarded-For|X-Real-IP|"""
    r"""X-User|X-Username|X-Role|X-Admin|X-Forwarded-User|X-Authenticated-User|X-Original-URL)""",
    re.I,
)
IDENTITY_USE = re.compile(
    r"(?:user_?id|owner|role|admin|permission|auth|session|login|principal|actor|currentUser)",
    re.I,
)


def detect_trust_header(view: View) -> list[tuple[int, str | None, str | None]]:
    hits: list[tuple[int, str | None, str | None]] = []
    for number, line in enumerate(view.lines, 1):
        if view.is_comment(number):
            continue
        if TRUST_HEADER.search(line) is None:
            continue
        # Лог и rate-limit читают X-Forwarded-For законно. Опасно, когда
        # заголовок решает, кто ты.
        if not IDENTITY_USE.search(line) and not IDENTITY_USE.search(view.window(number, 0, 4)):
            continue
        hits.append((
            number,
            "Личность или роль берётся из заголовка, который ставит клиент. "
            "Заголовок подделывается одним запросом.",
            "Доверять только подписанной сессии или токену. Заголовки прокси "
            "принимать лишь с доверенного адреса и только для логов.",
        ))
    return hits


CORS_PATTERNS = (
    re.compile(r"""Access-Control-Allow-Origin["']?\s*[:,]\s*["']\*["']""", re.I),
    re.compile(r"""allow_origins\s*=\s*\[\s*["']\*["']""", re.I),
    re.compile(r"""Access-Control-Allow-Credentials["']?\s*[:,]\s*["']?true""", re.I),
)


def detect_cors(view: View) -> list[tuple[int, str | None, str | None]]:
    hits: list[tuple[int, str | None, str | None]] = []
    for number, line in enumerate(view.lines, 1):
        if view.is_comment(number):
            continue
        for pattern in CORS_PATTERNS:
            if pattern.search(line) is None:
                continue
            hits.append((
                number,
                "CORS открыт звёздочкой: чужой сайт читает ответы от имени "
                "пользователя. В A/D это мост к чужой сессии.",
                "Список источников явно. С credentials звёздочка запрещена — "
                "браузер и так её не пропустит, а сервер уже отдал заголовок.",
            ))
            break
    return hits


DESER_PATTERNS = (
    re.compile(r"""\bpickle\.loads?\("""),
    re.compile(r"""\byaml\.load\(\s*(?!.*Loader)"""),
    re.compile(r"""\bMarshal\.load\("""),
    re.compile(r"""\bunserialize\(\s*\$"""),
    re.compile(r"""\bBinaryFormatter\b"""),
    re.compile(r"""\bObjectInputStream\b"""),
    re.compile(r"""\beval\(\s*(?:request|req|input|body|data|params)""", re.I),
    re.compile(r"""\bexec\(\s*(?:request|req|input|body|data|params)""", re.I),
    re.compile(r"""\bnew\s+Function\(\s*(?:req|request|body)""", re.I),
)


def detect_deser(view: View) -> list[tuple[int, str | None, str | None]]:
    hits: list[tuple[int, str | None, str | None]] = []
    for number, line in enumerate(view.lines, 1):
        if view.is_comment(number):
            continue
        for pattern in DESER_PATTERNS:
            if pattern.search(line) is None:
                continue
            hits.append((
                number,
                "Данные запроса попадают в десериализатор или интерпретатор: "
                "это выполнение кода, а не разбор данных.",
                "Только безопасные форматы: json.loads, yaml.safe_load. Никаких "
                "pickle/marshal/eval на пользовательских данных.",
            ))
            break
    return hits


SSTI_PATTERNS = (
    re.compile(r"""render_template_string\("""),
    re.compile(r"""\bTemplate\(\s*(?:request|req|user|input|data)""", re.I),
    re.compile(r"""\.render\(\s*(?:request|req)\.|\brender_template\(\s*(?:request|req)""", re.I),
    re.compile(r"""\.Execute\(\s*(?:r\.|req\.|request\.)"""),
    re.compile(r"""ejs\.render\(\s*(?:req|request)""", re.I),
)


def detect_ssti(view: View) -> list[tuple[int, str | None, str | None]]:
    hits: list[tuple[int, str | None, str | None]] = []
    for number, line in enumerate(view.lines, 1):
        if view.is_comment(number):
            continue
        for pattern in SSTI_PATTERNS:
            if pattern.search(line) is None:
                continue
            hits.append((
                number,
                "Шаблон собирается из пользовательских данных: содержимое "
                "исполняется как код шаблона (SSTI → RCE).",
                "Шаблон — файл на диске, данные — только переменные. "
                "Контекст автоэкранируется; `|safe` не добавлять.",
            ))
            break
    return hits


REDIRECT_RE = re.compile(
    r"""(?:Redirect|redirect|RedirectResponse)\(\s*(?:request\.|req\.|r\.|c\.|params|query)[^\n]*""",
    re.I,
)


def detect_open_redirect(view: View) -> list[tuple[int, str | None, str | None]]:
    hits: list[tuple[int, str | None, str | None]] = []
    for number, line in enumerate(view.lines, 1):
        if view.is_comment(number):
            continue
        if REDIRECT_RE.search(line) is None:
            continue
        hits.append((
            number,
            "Адрес перенаправления берётся из запроса: чужой сайт использует "
            "домен сервиса как трамплин.",
            "Разрешать только относительные пути, начинающиеся с одного `/`, "
            "либо сверять хост со списком.",
        ))
    return hits


PATH_JOIN = (
    re.compile(r"""os\.path\.join\([^)\n]*(?:request|req\.|params|query|filename)""", re.I),
    re.compile(r"""filepath\.Join\([^)\n]*(?:r\.|req\.|c\.Param|query|filename)"""),
    re.compile(r"""path\.Join\([^)\n]*(?:r\.|req\.|request\.|query)"""),
)
SANITIZER_RE = re.compile(
    r"""(?:secure_filename|realpath|abspath|filepath\.Clean|filepath\.Base|path\.Clean|"""
    r"""os\.path\.basename|basename|is_relative_to|HasPrefix|normalize\()""",
    re.I,
)


def detect_path_join(view: View) -> list[tuple[int, str | None, str | None]]:
    hits: list[tuple[int, str | None, str | None]] = []
    for number, line in enumerate(view.lines, 1):
        if view.is_comment(number):
            continue
        if not any(pattern.search(line) for pattern in PATH_JOIN):
            continue
        window = view.window(number, before=3, after=4)
        if SANITIZER_RE.search(window):
            continue
        hits.append((
            number,
            "Путь склеивается из пользовательского значения без проверки: `../` "
            "выходит за каталог сервиса.",
            "Брать basename, проверять, что канонический путь внутри каталога; "
            "лучше — отдавать файл по идентификатору из базы.",
        ))
    return hits


SQL_SPRINTF = (
    re.compile(r"""fmt\.Sprintf\(\s*["`][^"`]*(?:SELECT|INSERT|UPDATE|DELETE)[^"`]*%[sv]""", re.I),
    re.compile(r"""["`][^"`]*(?:SELECT|INSERT|UPDATE|DELETE)[^"`]*["`]\s*\+""", re.I),
    re.compile(r"""\$query\s*=\s*["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)[^"']*["']\s*\."""),
)


SQL_SAFE_CLAUSE = re.compile(
    r"(?:whereClause|baseQuery|orderClause|filterQuery|sortClause|queryTail|orderBy|sortBy)",
    re.I,
)
SQL_BOUND = re.compile(r"(?:args\.\.\.|,\s*args\b|\$\d|\?|@p\d|:\w+\s*,)")

# Переменная, собранная только из литералов, синтаксис не меняет: инъекции нет.
_ASSIGN = r"\b{var}\s*(?::=|=|\+=|\.=)\s*(?P<rhs>[^\n]*)"
_DYNAMIC = re.compile(r"(?:[+%]|\$\{|Sprintf|Itoa|Format|\.\s*\$|\w+\s*\()")


def _sql_dynamic_vars(line: str) -> list[str]:
    """Имена переменных, которые подставлены в текст запроса."""
    names: list[str] = []
    for match in re.finditer(r"\+\s*([A-Za-z_]\w*)", line):
        names.append(match.group(1))
    for match in re.finditer(r"\.\s*\$(\w+)", line):
        names.append(match.group(1))
    match = re.search(r"""Sprintf\(\s*["`][^"`]*["`]\s*,\s*(.+?)\)\s*$""", line)
    if match:
        for part in match.group(1).split(","):
            part = part.strip().lstrip("&*")
            if re.fullmatch(r"[A-Za-z_]\w*", part):
                names.append(part)
    return names


def _only_literals(view: View, name: str) -> bool:
    """Все присваивания переменной — строки без подстановок."""
    pattern = re.compile(_ASSIGN.format(var=re.escape(name)))
    found = False
    for line in view.lines:
        match = pattern.search(line)
        if not match:
            continue
        found = True
        value = match.group("rhs").split("//")[0]
        if _DYNAMIC.search(value):
            return False
    return found


def detect_sql_build(view: View) -> list[tuple[int, str | None, str | None]]:
    hits: list[tuple[int, str | None, str | None]] = []
    for number, line in enumerate(view.lines, 1):
        if view.is_comment(number):
            continue
        for pattern in SQL_SPRINTF:
            if pattern.search(line) is None:
                continue
            # Склейка константы с именованным фрагментом, значения — отдельно.
            if SQL_SAFE_CLAUSE.search(line) and SQL_BOUND.search(line):
                break
            names = _sql_dynamic_vars(line)
            if names and all(_only_literals(view, name) for name in names):
                break
            hits.append((
                number,
                "Запрос собирается склейкой или Sprintf: параметр становится "
                "синтаксисом SQL.",
                "Плейсхолдеры и передача значений отдельно. Имена колонок — "
                "только из списка допустимых.",
            ))
            break
    return hits


FILE_WRITE = (
    re.compile(r"""open\([^)\n]*,\s*["'][wa]"""),
    re.compile(r"""os\.WriteFile\(|ioutil\.WriteFile\("""),
    re.compile(r"""os\.(?:Remove|Rename|MkdirAll)\("""),
    re.compile(r"""fs\.(?:writeFile|unlink|rmSync)\(""", re.I),
    re.compile(r"""file_put_contents\("""),
)


def detect_file_write(view: View) -> list[tuple[int, str | None, str | None]]:
    hits: list[tuple[int, str | None, str | None]] = []
    for number, line in enumerate(view.lines, 1):
        if view.is_comment(number):
            continue
        if not any(pattern.search(line) for pattern in FILE_WRITE):
            continue
        if not re.search(r"(?:request|req|r\.|c\.|params|query|body|filename|upload|form)", line, re.I):
            continue
        hits.append((
            number,
            "Запись или удаление файла по пользовательскому пути: перезапись "
            "чужих файлов, обход каталога.",
            "Имя генерировать на сервере (uuid), каталог фиксированный, "
            "расширение — из allowlist.",
        ))
    return hits


CHECKER_REF = re.compile(r"/_checker|X-Checker-Token|putflag|getflag|checkflag", re.I)

# Каталоги, в которых лежат эксплойты и чекеры, а не защищаемый сервис.
NOISE_PATH = re.compile(
    r"/(?:checkers?|sploits?|exploits?|writeups?|tests?|demo|fixtures?|examples?|samples?)/",
    re.I,
)


def detect_checker_ref(view: View) -> list[tuple[int, str | None, str | None]]:
    hits: list[tuple[int, str | None, str | None]] = []
    for number, line in enumerate(view.lines, 1):
        match = CHECKER_REF.search(line)
        if not match:
            continue
        if view.is_comment(number):
            continue
        hits.append((
            number,
            "В коде сервиса упомянут чекер. Сервис не должен знать про его ручки: "
            "это либо утечка, либо поломка собственной проверки.",
            "Убрать ссылку; взаимодействие с чекером живёт в чекере, а не в сервисе.",
        ))
    return hits


# --------------------------------------------------------------------------
# каталог правил


RULES: tuple[Rule, ...] = (
    Rule("auth-guard", "Нет проверки прав на маршруте", "high",
         "Маршрут меняет состояние или принимает id объекта, а проверки сессии и владельца рядом нет.",
         "Проверка сессии и владельца до чтения данных.",
         "auth_guard", "CWE-306", (), "low"),
    Rule("admin-route", "Админ-маршрут без роли", "high",
         "Административная ручка защищена только фактом входа.",
         "Проверять роль администратора, отвечать 403.",
         "admin_route", "CWE-285", (), "low"),
    Rule("idor-orm", "IDOR: объект по id без владельца", "high",
         "Объект выбирается по идентификатору из запроса, владелец не участвует.",
         "Добавить user_id/owner_id в условие выборки.",
         "idor", "CWE-639"),
    Rule("idor-sql", "IDOR: SQL-выборка по id из пути", "high",
         "Обработчик берёт идентификатор из адреса и выбирает строку без фильтра владельца.",
         "Фильтровать по владельцу из сессии или проверять его до отдачи объекта.",
         "sql_idor", "CWE-639", (), "low"),
    Rule("mass-assign", "Массовое присваивание полей", "high",
         "Тело запроса уходит в модель целиком: клиент назначает поля сам.",
         "Allowlist полей, которые может менять клиент.",
         "mass_assign", "CWE-915"),
    Rule("role-from-body", "Привилегия из тела запроса", "high",
         "Роль, баланс или цена берутся из запроса.",
         "Привилегии и деньги ставит только сервер.",
         "role_from_body", "CWE-472"),
    Rule("race-balance", "Гонка на остатке", "medium",
         "Проверка остатка и списание раздельные, без блокировки.",
         "Один атомарный UPDATE с условием остатка или транзакция.",
         "race", "CWE-367"),
    Rule("jwt-noverify", "JWT без проверки подписи", "high",
         "Подпись не проверяется или алгоритм берётся из токена.",
         "Фиксированный алгоритм, проверка подписи и срока.",
         "jwt", "CWE-347"),
    Rule("password-weak", "Слабое сравнение или хэш пароля", "high",
         "Пароль сравнивается через == или хэшируется MD5/SHA1.",
         "compare_digest и bcrypt/argon2.",
         "password", "CWE-916"),
    Rule("weak-random", "Предсказуемый токен", "medium",
         "Токен собирается из Math.random/random.randint.",
         "secrets.token_urlsafe, crypto.randomBytes, crypto/rand.",
         "weak_random", "CWE-338"),
    Rule("debug-on", "Отладочный режим в сервисе", "medium",
         "debug=True, pprof или xdebug включены.",
         "Выключить отладку в рабочем режиме.",
         "debug", "CWE-489"),
    Rule("flag-in-response", "Флаг в ответе", "medium",
         "Поле flag уходит в обычный ответ.",
         "Отдавать флаг только чекеру по его токену.",
         "flag_response", "CWE-200"),
    Rule("trust-header", "Личность из заголовка", "high",
         "Пользователь или роль берутся из X-заголовка.",
         "Только подписанная сессия или токен.",
         "trust_header", "CWE-290"),
    Rule("cors-open", "CORS открыт звёздочкой", "low",
         "Access-Control-Allow-Origin: * вместе с credentials.",
         "Явный список источников.",
         "cors", "CWE-942"),
    Rule("unsafe-deser", "Небезопасная десериализация", "high",
         "pickle/yaml.load/unserialize/eval на данных запроса.",
         "json.loads, yaml.safe_load, без eval.",
         "deser", "CWE-502"),
    Rule("ssti", "SSTI: шаблон из данных", "high",
         "Шаблон собирается из пользовательских данных.",
         "Шаблон из файла, данные — переменные.",
         "ssti", "CWE-1336"),
    Rule("open-redirect", "Открытый редирект", "low",
         "Адрес перенаправления берётся из запроса.",
         "Только относительные пути или список хостов.",
         "open_redirect", "CWE-601"),
    Rule("path-join", "Склейка пути без проверки", "medium",
         "Путь собирается из пользовательского значения без канонизации.",
         "basename + проверка каталога.",
         "path_join", "CWE-22"),
    Rule("sql-build", "SQL склейкой", "high",
         "Запрос собирается Sprintf или конкатенацией.",
         "Плейсхолдеры.",
         "sql_build", "CWE-89"),
    Rule("file-write", "Запись файла по пути из запроса", "high",
         "Имя или каталог файла приходит из запроса.",
         "Имя генерирует сервер, каталог фиксирован.",
         "file_write", "CWE-73"),
    Rule("checker-ref", "Ссылка на чекер в коде", "info",
         "В сервисе упомянут чекер.",
         "Убрать связь сервиса с чекером.",
         "checker_ref", "CWE-1059"),
)

DETECTORS = {
    "auth_guard": detect_auth_guard,
    "admin_route": detect_admin_route,
    "idor": detect_idor,
    "sql_idor": detect_sql_idor,
    "mass_assign": detect_mass_assign,
    "role_from_body": detect_role_from_body,
    "race": detect_race,
    "jwt": detect_jwt,
    "password": detect_password,
    "weak_random": detect_weak_random,
    "debug": detect_debug,
    "flag_response": detect_flag_response,
    "trust_header": detect_trust_header,
    "cors": detect_cors,
    "deser": detect_deser,
    "ssti": detect_ssti,
    "open_redirect": detect_open_redirect,
    "path_join": detect_path_join,
    "sql_build": detect_sql_build,
    "file_write": detect_file_write,
    "checker_ref": detect_checker_ref,
}


# --------------------------------------------------------------------------
# проход по файлу и по дереву


def scan_text(path: str, text: str, noise_key: str | None = None) -> list[dict]:
    """Все находки одного файла. Один проход на правило, дедуп по строке.

    `noise_key` — путь относительно корня разбора: по нему решается, мусорный
    ли это каталог. Сам `path` остаётся полным, чтобы находку было где открыть.
    """
    key = noise_key if noise_key is not None else path
    if NOISE_PATH.search(key.replace("\\", "/")):
        return []
    lines = text.splitlines()
    if is_generated(path, lines):
        return []
    view = View(path, text)
    findings: list[dict] = []
    seen: set[tuple[str, int]] = set()
    seen_kind: set[tuple[str, int]] = set()
    for rule in RULES:
        if rule.langs and view.language not in rule.langs:
            continue
        detector = DETECTORS.get(rule.detector)
        if detector is None:
            continue
        for item in detector(view):
            line, why, patch = item
            if line < 1 or line > len(lines):
                continue
            if (rule.id, line) in seen:
                continue
            if (rule.kind, line) in seen_kind:
                continue
            seen.add((rule.id, line))
            seen_kind.add((rule.kind, line))
            findings.append(_finding(rule, view, line, why=why, patch=patch))
    findings.sort(key=lambda item: (
        SEVERITY_ORDER.get(item["severity"], 9), item["file"], item["line"]))
    return findings


def scan_files(files: list[tuple[str, str]]) -> dict:
    """Готовый список (путь, текст) → сводка. Удобно для тестов."""
    findings: list[dict] = []
    for path, text in files:
        findings.extend(scan_text(path, text))
    findings.sort(key=lambda item: (
        SEVERITY_ORDER.get(item["severity"], 9), item["file"], item["line"]))
    return _summary(findings, len(files))


def scan_tree(root: str, limit: int = 4000) -> dict:
    """Обход каталога сервиса. Бинарники, гиганты и мусор пропускаются."""
    base = Path(root)
    if not base.exists():
        return {"error": f"нет такого пути: {root}", "findings": []}
    if base.is_file():
        text = _read(base)
        return _summary(scan_text(str(base), text, noise_key=base.name) if text is not None else [], 1)

    findings: list[dict] = []
    scanned = 0
    skipped = 0
    languages: dict[str, int] = {}
    walker = base.walk() if hasattr(base, "walk") else _walk(base)
    for current, dirs, files in walker:
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith(".")]
        for name in files:
            suffix = Path(name).suffix.lower()
            if suffix not in SOURCE_EXT and suffix not in CONFIG_EXT:
                skipped += 1
                continue
            if scanned >= limit:
                break
            path = Path(current) / name
            text = _read(path)
            if text is None:
                skipped += 1
                continue
            scanned += 1
            language = language_of(str(path), text)
            languages[language] = languages.get(language, 0) + 1
            try:
                relative = "/" + str(path.relative_to(base)).replace("\\", "/")
            except ValueError:
                relative = "/" + name
            findings.extend(scan_text(str(path), text, noise_key=relative))
    findings.sort(key=lambda item: (
        SEVERITY_ORDER.get(item["severity"], 9), item["file"], item["line"]))
    summary = _summary(findings, scanned)
    summary["skipped"] = skipped
    summary["languages"] = languages
    return summary


def _walk(base: Path):
    stack = [str(base)]
    while stack:
        current = stack.pop()
        dirs: list[str] = []
        files: list[str] = []
        try:
            for entry in Path(current).iterdir():
                if entry.is_dir():
                    if entry.name in SKIP_DIRS or entry.name.startswith("."):
                        continue
                    dirs.append(entry.name)
                else:
                    files.append(entry.name)
        except OSError:
            continue
        yield current, dirs, files
        for name in dirs:
            stack.append(str(Path(current) / name))


def _read(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:4096]:
        return None
    return data.decode("utf-8", "replace")


def _summary(findings: list[dict], scanned: int) -> dict:
    by_severity = {"high": 0, "medium": 0, "low": 0, "info": 0}
    by_rule: dict[str, int] = {}
    for item in findings:
        by_severity[item["severity"]] = by_severity.get(item["severity"], 0) + 1
        by_rule[item["rule"]] = by_rule.get(item["rule"], 0) + 1
    order = [rule.id for rule in RULES]
    ranked = sorted(by_rule.items(), key=lambda pair: (
        -pair[1], order.index(pair[0]) if pair[0] in order else 99))
    return {
        "findings": findings,
        "total": len(findings),
        "files": scanned,
        "by_severity": by_severity,
        "by_rule": [{"rule": key, "count": value} for key, value in ranked],
        "rules": len(RULES),
    }


def rules_catalog() -> list[dict]:
    """Каталог правил для интерфейса и справки."""
    return [
        {
            "id": rule.id,
            "kind": rule.kind,
            "severity": rule.severity,
            "why": rule.why,
            "patch": rule.patch,
            "cwe": rule.cwe,
            "confidence": rule.confidence,
            "languages": list(rule.langs) or ["any"],
            "source": "sast",
        }
        for rule in RULES
    ]


def coverage() -> dict:
    """Сколько правил на язык — на случай, если сервис на незнакомом языке."""
    counts: dict[str, int] = {}
    for rule in RULES:
        langs = rule.langs or ("any",)
        for language in langs:
            counts[language] = counts.get(language, 0) + 1
    return counts
