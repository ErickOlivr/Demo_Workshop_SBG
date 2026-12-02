"""
Demo CRUD: Flask (Python) -> PostgreSQL gerenciado no AWS RDS.

Cada comando SQL enviado ao banco é registrado e exibido no painel
"Comunicação app <-> banco", com tempo, linhas afetadas e erros.

Defesas aplicadas (ver README, seção "Segurança"):
  - SQL injection : consultas parametrizadas (valores nunca entram na string SQL)
  - XSS           : autoescape do Jinja2 + Content-Security-Policy sem scripts
  - CSRF          : token por sessão exigido em todo POST
  - Validação     : tamanho, faixa e caracteres de controle checados no servidor
  - Erros         : em DEMO_MODE=0 o painel não expõe a mensagem crua do banco
"""
import hmac
import os
import re
import secrets
import time
from collections import deque
from datetime import datetime
from decimal import Decimal, InvalidOperation

import psycopg2
import psycopg2.extras
from flask import (
    Flask, abort, flash, get_flashed_messages, redirect, render_template,
    request, session, url_for,
)

try:  # opcional: carrega o arquivo .env se python-dotenv estiver instalado
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

DB_CONFIG = {
    "host": os.environ.get("DB_HOST", "localhost"),
    "port": int(os.environ.get("DB_PORT", "5432")),
    "dbname": os.environ.get("DB_NAME", "demo"),
    "user": os.environ.get("DB_USER", "postgres"),
    "password": os.environ.get("DB_PASSWORD", ""),
    "sslmode": os.environ.get("DB_SSLMODE", "require"),
    "connect_timeout": 5,
}

# DEMO_MODE=1 mostra a mensagem crua do Postgres no painel (útil para o plano B).
# Em produção use 0: o detalhe fica só no log do servidor.
DEMO_MODE = os.environ.get("DEMO_MODE", "1") == "1"

NAME_MAX, ORIGIN_MAX, STOCK_MAX = 80, 80, 100_000
PRICE_MAX = Decimal("9999.99")
ROASTS = ("clara", "media", "escura")
SEARCH_MAX = 80
CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")  # inclui NUL (Postgres rejeita)

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    MAX_CONTENT_LENGTH=16 * 1024,  # corpo de requisição limitado a 16 KB
)
LOG = deque(maxlen=40)  # últimas comunicações com o banco (mais nova primeiro)


# --------------------------------------------------------------------------
# Segurança: CSRF e cabeçalhos
# --------------------------------------------------------------------------
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def check_csrf():
    if request.method == "POST":
        expected = session.get("csrf")
        sent = request.form.get("csrf_token", "")
        # Sem token na sessão = nunca houve GET legítimo: recusa (evita "" == "").
        if not expected or not hmac.compare_digest(sent, expected):
            abort(400, "Token CSRF inválido ou ausente.")


@app.after_request
def security_headers(resp):
    # Sem scripts e sem estilos inline: mesmo que algo escape do autoescape, nada executa.
    resp.headers["Content-Security-Policy"] = (
        "default-src 'none'; style-src 'self'; form-action 'self'; "
        "base-uri 'none'; frame-ancestors 'none'"
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    return resp


# --------------------------------------------------------------------------
# Validação
# --------------------------------------------------------------------------
def validate_item(form):
    """Retorna (dados, erros). Nunca confia no que veio do navegador."""
    name = (form.get("name") or "").strip()
    origin = (form.get("origin") or "").strip()
    roast = (form.get("roast") or "").strip()
    price_raw = (form.get("price") or "").strip().replace(",", ".")
    stock_raw = (form.get("stock") or "").strip()
    errors = []

    if not 1 <= len(name) <= NAME_MAX:
        errors.append(f"Nome é obrigatório (até {NAME_MAX} caracteres).")
    if len(origin) > ORIGIN_MAX:
        errors.append(f"Origem aceita até {ORIGIN_MAX} caracteres.")
    if CONTROL_CHARS.search(name) or CONTROL_CHARS.search(origin):
        errors.append("Texto contém caracteres de controle inválidos.")
    if roast not in ROASTS:
        errors.append("Torra deve ser clara, média ou escura.")

    price = None
    try:
        price = Decimal(price_raw)
        if not price.is_finite() or not 0 <= price <= PRICE_MAX:
            raise InvalidOperation
        price = price.quantize(Decimal("0.01"))
    except (InvalidOperation, ValueError):
        price = None
        errors.append(f"Preço deve ser um número entre 0 e {PRICE_MAX}.")

    stock = None
    try:
        stock = int(stock_raw)
        if not 0 <= stock <= STOCK_MAX:
            raise ValueError
    except ValueError:
        errors.append(f"Estoque deve ser um inteiro entre 0 e {STOCK_MAX}.")
    return (name, origin, roast, price, stock), errors


def like_escape(text):
    """Escapa curingas do LIKE para que '%' e '_' sejam buscados literalmente."""
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


# --------------------------------------------------------------------------
# Acesso ao banco
# --------------------------------------------------------------------------
def run(op, sql, params=(), fetch=None):
    """Executa um comando no RDS e registra a comunicação.

    op:     CREATE | READ | UPDATE | DELETE | PING (rótulo exibido na tela)
    sql:    texto SQL FIXO com marcadores %s; valores vão SEMPRE em `params`
    fetch:  "all", "one" ou None
    Retorna (resultado, erro).
    """
    entry = {
        "ts": datetime.now().strftime("%H:%M:%S"),
        "op": op,
        "sql": sql.strip(),
        "host": DB_CONFIG["host"],
        "ms_connect": None,
        "ms_query": None,
        "rows": None,
        "result": None,
        "error": None,
        "sqlstate": None,
    }
    full_error = None
    result, conn = None, None
    try:
        t0 = time.perf_counter()
        conn = psycopg2.connect(**DB_CONFIG)
        entry["ms_connect"] = round((time.perf_counter() - t0) * 1000)

        with conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            # Só para exibição: o que é enviado de fato é (sql, params), separados.
            entry["sql"] = cur.mogrify(sql, params).decode().strip()
            t1 = time.perf_counter()
            cur.execute(sql, params)
            if fetch == "all":
                result = cur.fetchall()
            elif fetch == "one":
                result = cur.fetchone()
            entry["ms_query"] = round((time.perf_counter() - t1) * 1000)
            entry["rows"] = cur.rowcount
        # "with conn" faz COMMIT aqui (ou ROLLBACK se der erro)
    except (psycopg2.Error, ValueError) as exc:
        full_error = (getattr(exc, "pgerror", None) or str(exc)).strip()
        entry["sqlstate"] = getattr(exc, "pgcode", None)
        entry["error"] = full_error if DEMO_MODE else "Falha ao acessar o banco de dados."
    finally:
        if conn is not None:
            conn.close()

    if op == "PING" and result:
        entry["result"] = f"servidor {result['ip']} | {result['v'][:40]}..."
    LOG.appendleft(entry)
    status = "ERRO " + (entry["sqlstate"] or "") if full_error else "OK"
    print(f"[{entry['ts']}] {op:6} {status} {entry['sql'][:90]!r}")
    if full_error and not DEMO_MODE:
        print(f"    detalhe (somente servidor): {full_error}")
    return result, entry["error"]


# --------------------------------------------------------------------------
# Rotas
# --------------------------------------------------------------------------
@app.get("/")
def index():
    q = (request.args.get("q") or "").strip()[:SEARCH_MAX]
    if q and not CONTROL_CHARS.search(q):
        items, error = run(
            "READ",
            "SELECT id, name, origin, roast, price, stock, created_at FROM coffees "
            "WHERE name ILIKE %s OR origin ILIKE %s ORDER BY id",
            (f"%{like_escape(q)}%", f"%{like_escape(q)}%"),
            fetch="all",
        )
    else:
        q = ""
        items, error = run(
            "READ",
            "SELECT id, name, origin, roast, price, stock, created_at FROM coffees ORDER BY id",
            fetch="all",
        )

    edit_item = None
    edit_id = request.args.get("edit", type=int)  # não numérico -> None
    if edit_id:
        edit_item, _ = run(
            "READ", "SELECT * FROM coffees WHERE id = %s", (edit_id,), fetch="one"
        )
    return render_template(
        "index.html",
        items=items or [],
        edit_item=edit_item,
        error=error,
        q=q,
        messages=get_flashed_messages(with_categories=True),
        log=list(LOG),
        db=DB_CONFIG,
    )


@app.post("/create")
def create():
    data, errors = validate_item(request.form)
    if errors:
        for e in errors:
            flash(e, "error")
        return redirect(url_for("index"))
    row, error = run(
        "CREATE",
        "INSERT INTO coffees (name, origin, roast, price, stock) "
        "VALUES (%s, %s, %s, %s, %s) RETURNING id",
        data,
        fetch="one",
    )
    if not error and row:
        flash(f"Café #{row['id']} adicionado ao cardápio.", "ok")
    return redirect(url_for("index"))


@app.post("/update/<int:item_id>")
def update(item_id):
    data, errors = validate_item(request.form)
    if errors:
        for e in errors:
            flash(e, "error")
        return redirect(url_for("index", edit=item_id))
    row, error = run(
        "UPDATE",
        "UPDATE coffees SET name = %s, origin = %s, roast = %s, price = %s, stock = %s "
        "WHERE id = %s RETURNING id",
        (*data, item_id),
        fetch="one",
    )
    if not error:
        flash(f"Café #{item_id} atualizado." if row else f"Café #{item_id} não existe.",
              "ok" if row else "error")
    return redirect(url_for("index"))


@app.post("/delete/<int:item_id>")
def delete(item_id):
    row, error = run(
        "DELETE", "DELETE FROM coffees WHERE id = %s RETURNING id", (item_id,), fetch="one"
    )
    if not error:
        flash(f"Café #{item_id} removido." if row else f"Café #{item_id} não existe.",
              "ok" if row else "error")
    return redirect(url_for("index"))


@app.post("/ping")
def ping():
    run(
        "PING",
        "SELECT version() AS v, inet_server_addr()::text AS ip, current_database() AS db",
        fetch="one",
    )
    return redirect(url_for("index"))


@app.post("/clear-log")
def clear_log():
    LOG.clear()
    return redirect(url_for("index"))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)