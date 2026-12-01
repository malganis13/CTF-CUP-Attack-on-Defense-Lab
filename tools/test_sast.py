"""Смысловой разбор исходников: 21 правило, грязный и чистый корпус.

Каждое правило проверяется дважды:

  1. грязный файл — правило обязано сработать, находка обязана нести CWE,
     уверенность, строку и контекст;
  2. чистый корпус (Go, Python, JS) — ни одного срабатывания. Чистый корпус
     собран из конструкций, которые рядом с правилами ходят: маршрут под
     middleware, выборка с владельцем в условии, параметризованный SQL,
     secrets вместо random, bcrypt вместо ==, DTO из тела в модель не идёт.

Третий блок — связка с аудитом: находка sast попадает в общий список
`analyze_sources` с пометкой source=sast, уверенностью и endpoint.

Проверки на реальном стенде не обязательны: тест работает на машине без
скачанных репозиториев.
"""
import sys
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from adkit import audit, sast

FAILED = 0


def check(title: str, ok: bool, detail: str = "") -> None:
    global FAILED
    if not ok:
        FAILED += 1
    print(f"{'ok' if ok else 'FAIL':>4} {title}{(' — ' + detail) if detail else ''}")


# --------------------------------------------------------------------------
# грязный корпус: по одному файлу на правило

DIRTY: list[tuple[str, str, str]] = [
    (
        "auth-guard", "service/main.go",
        '''package main

func main() {
\tr := gin.Default()
\tr.POST("/api/transfer", transfer)
\tr.Run(":8080")
}
''',
    ),
    (
        "admin-route", "service/admin.go",
        '''package main

func routes(r *gin.Engine) {
\tr.GET("/admin/users", listUsers)
}
''',
    ),
    (
        "idor-orm", "service/bills.py",
        '''def bill(request):
    obj = Bill.objects.get(id=request.args["id"])
    return JsonResponse({"amount": obj.amount})
''',
    ),
    (
        "idor-sql", "service/payments.go",
        '''package main

func GetBill(c *gin.Context) {
\tid := c.Param("id")
\tvar bill Bill
\terr := database.DB.QueryRow(ctx,
\t\t"SELECT id, user_id, amount FROM bills WHERE payment_id = $1", id).Scan(&bill.ID)
\tif err != nil {
\t\tc.JSON(404, gin.H{"error": "not found"})
\t\treturn
\t}
\tc.JSON(200, bill)
}
''',
    ),
    (
        "mass-assign", "service/users.go",
        '''package main

func UpdateUser(c *gin.Context) {
\tvar req UserRequest
\tif err := c.ShouldBindJSON(&req); err != nil {
\t\tc.JSON(400, gin.H{"error": err.Error()})
\t\treturn
\t}
\tdb.Model(&User{}).Where("id = ?", req.ID).Updates(req)
}
''',
    ),
    (
        "role-from-body", "service/profile.py",
        '''def update_profile(request, user):
    user.role = request.json["role"]
    user.save()
    return JsonResponse({"ok": True})
''',
    ),
    (
        "race-balance", "service/wallet.py",
        '''def withdraw(request, account_id, amount):
    account = Account.objects.get(pk=account_id)
    if account.balance >= amount:
        account.balance = account.balance - amount
        account.save()
    return JsonResponse({"balance": account.balance})
''',
    ),
    (
        "jwt-noverify", "service/auth.py",
        '''import jwt


def whoami(request):
    token = request.headers.get("Authorization")
    data = jwt.decode(token, options={"verify_signature": False})
    return JsonResponse(data)
''',
    ),
    (
        "password-weak", "service/login.py",
        '''def login(request, row):
    password = request.form["password"]
    if password == row["password"]:
        return grant(row)
    return deny()
''',
    ),
    (
        "weak-random", "service/tokens.py",
        '''import random


def make_token():
    token = "".join(random.choice("abcdef0123456789") for _ in range(16))
    return token
''',
    ),
    (
        "debug-on", "service/app.py",
        '''from flask import Flask

app = Flask(__name__)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, debug=True)
''',
    ),
    (
        "flag-in-response", "service/flagview.py",
        '''from flask import jsonify


def show(request):
    flag = load_flag()
    return jsonify({"flag": flag})
''',
    ),
    (
        "trust-header", "service/me.go",
        '''package main

func me(c *gin.Context) {
\tuserID := c.GetHeader("X-User")
\tc.JSON(200, gin.H{"user": userID})
}
''',
    ),
    (
        "cors-open", "service/server.js",
        '''const express = require("express");
const app = express();

app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  next();
});
''',
    ),
    (
        "unsafe-deser", "service/import.py",
        '''import pickle


def load(request):
    return pickle.loads(request.data)
''',
    ),
    (
        "ssti", "service/page.py",
        '''from flask import request, render_template_string


def page(request):
    return render_template_string(request.args["t"])
''',
    ),
    (
        "open-redirect", "service/go.py",
        '''from flask import redirect, request


def go(request):
    return redirect(request.args.get("next", "/"))
''',
    ),
    (
        "path-join", "service/download.py",
        '''import os


def download(request, base):
    return open(os.path.join(base, request.args["name"]), "rb").read()
''',
    ),
    (
        "sql-build", "service/find.go",
        '''package main

func find(db *sql.DB, name string) {
\tquery := fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", name)
\trows, _ := db.Query(query)
\t_ = rows
}
''',
    ),
    (
        "file-write", "service/save.py",
        '''def save(request):
    with open(request.form["name"], "w") as handle:
        handle.write("x")
''',
    ),
    (
        "checker-ref", "service/api.py",
        '''def round_start():
    return call("http://localhost:9091/_checker/putflag")
''',
    ),
]


# --------------------------------------------------------------------------
# чистый корпус: так выглядит закрытый сервис

CLEAN: list[tuple[str, str]] = [
    (
        "service/main.go",
        '''package main

import "net/http"

func main() {
\trouter := gin.Default()
\tprotected := router.Group("/api", AuthMiddleware())
\tprotected.GET("/bill/:id", getBill)
\tprotected.POST("/transfer", transfer)
\trouter.GET("/health", health)
\trouter.Run(":8080")
}

func getBill(c *gin.Context) {
\tid := c.Param("id")
\tif !canAccess(c, id) {
\t\tc.AbortWithStatus(http.StatusForbidden)
\t\treturn
\t}
\tc.JSON(http.StatusOK, loadBill(id))
}

func CreateUser(c *gin.Context) {
\tvar req RegisterRequest
\tif err := c.ShouldBindJSON(&req); err != nil {
\t\tc.JSON(http.StatusBadRequest, gin.H{"error": "bad request"})
\t\treturn
\t}
\tdb.Exec("INSERT INTO users (username) VALUES ($1)", req.Username)
\tc.JSON(http.StatusCreated, gin.H{"ok": true})
}

func getOrder(c *gin.Context) {
\tid := c.Param("id")
\tvar order Order
\terr := db.QueryRow(ctx,
\t\t"SELECT id, user_id, amount FROM orders WHERE id = $1 AND user_id = $2",
\t\tid, c.GetInt("user_id")).Scan(&order.ID)
\t_ = err
\tc.JSON(http.StatusOK, order)
}
''',
    ),
    (
        "service/app.py",
        '''import secrets

import bcrypt
from flask import Flask, jsonify, redirect, request
from flask_login import login_required

app = Flask(__name__)


def safe_next(target):
    return target if target.startswith("/") and not target.startswith("//") else "/"


@app.route("/api/item/<int:item_id>")
@login_required
def item(item_id):
    row = Item.objects.get(id=item_id, owner_id=request.user.id)
    return jsonify({"name": row.name})


@app.route("/api/reset", methods=["POST"])
@login_required
def reset():
    token = secrets.token_urlsafe(32)
    hashed = bcrypt.hashpw(request.form["password"].encode(), bcrypt.gensalt())
    session["reset_token"] = token
    return redirect(safe_next(request.form.get("next", "/")))
''',
    ),
    (
        "service/hello.js",
        '''const express = require("express");
const app = express();

app.get("/health", (req, res) => {
  res.json({ status: "ok" });
});

app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "https://ctf.example");
  next();
});
''',
    ),
]


def main() -> int:
    supported = {rule.id for rule in sast.RULES}
    covered = {rule for rule, _, _ in DIRTY}
    check("корпус покрывает все правила", supported == covered,
          f"нет: {sorted(supported - covered)}; лишние: {sorted(covered - supported)}")

    for rule_id, path, code in DIRTY:
        try:
            found = sast.scan_text(path, code)
        except Exception as error:  # noqa: BLE001 - одно правило не должно ронять прогон
            check(f"{rule_id}: скан", False, f"{type(error).__name__}: {error}")
            continue
        hits = [item for item in found if item["rule"] == rule_id]
        ok = bool(hits)
        detail = ""
        if ok:
            hit = hits[0]
            ok = bool(hit.get("cwe")) and bool(hit.get("confidence")) and hit.get("snippet") != ""
            detail = f"{hit['file']}:{hit['line']} {hit.get('cwe')} {hit.get('confidence')}"
            if not ok:
                detail += " — находка без cwe/confidence/snippet"
        else:
            detail = f"сработало: {sorted({item['rule'] for item in found}) or 'ничего'}"
        check(f"{rule_id}: находит", ok, detail)

    clean_findings: list[dict] = []
    for path, code in CLEAN:
        clean_findings.extend(sast.scan_text(path, code))
    detail = ""
    if clean_findings:
        detail = "; ".join(
            f"{item['rule']} {item['file']}:{item['line']}" for item in clean_findings[:6])
    check("чистый корпус: ни одного срабатывания", not clean_findings, detail)

    # ------------------------------------------------------------- сводка

    summary = sast.scan_files([(path, code) for _, path, code in DIRTY])
    check("сводка: 21 правило в каталоге", summary["rules"] == 21, str(summary["rules"]))
    check("сводка: находки посчитаны", summary["total"] == len(summary["findings"]),
          f"{summary['total']}")
    check("сводка: важность разложена",
          sum(summary["by_severity"].values()) == summary["total"],
          str(summary["by_severity"]))
    check("сводка: правила сгруппированы", all(item["count"] for item in summary["by_rule"]),
          str(len(summary["by_rule"])))

    catalog = sast.rules_catalog()
    check("каталог: у каждого правила CWE и языки",
          all(item["cwe"] and item["languages"] for item in catalog),
          str(sum(1 for item in catalog if not item["cwe"])))
    check("каталог: source=sast", all(item["source"] == "sast" for item in catalog))

    coverage = sast.coverage()
    check("покрытие: правила без привязки к языку учтены",
          coverage.get("any", 0) == 21, str(sorted(coverage.items())[:8]))
    langs = {language for item in catalog for language in item["languages"]}
    check("покрытие: у правил есть язык или any", langs <= {"any", "go", "python", "javascript"},
          str(sorted(langs)))

    # --------------------------------------------------- связка с аудитом

    sources = {path: code for _, path, code in DIRTY}
    result = audit.analyze_sources(sources, [], "test", cve_online=False)
    semantic = [item for item in result["findings"] if item.get("source") == "sast"]
    check("аудит: смысловые находки в общем списке", bool(semantic), str(len(semantic)))
    check("аудит: есть пометка правила и уверенность",
          all(item.get("rule_confidence") for item in semantic),
          str(sum(1 for item in semantic if not item.get("rule_confidence"))))
    check("аудит: уверенность пересчитана в общий формат",
          all(isinstance(item.get("confidence"), dict) for item in semantic))
    check("аудит: CWE сохраняется", all(item.get("cwe") for item in semantic))
    check("аудит: meta знает про sast",
          result["meta"].get("sast", {}).get("rules") == 21,
          str(result["meta"].get("sast")))
    rule_ids = {item["rule"] for item in semantic}
    check("аудит: ключевые правила дошли до списка",
          {"auth-guard", "idor-orm", "idor-sql", "role-from-body", "flag-in-response"} <= rule_ids,
          str(sorted(rule_ids)))

    print()
    if FAILED:
        print(f"провалено: {FAILED}")
    else:
        print("все проверки прошли")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
