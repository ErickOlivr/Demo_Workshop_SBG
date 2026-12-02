"""
Testes de segurança SEM banco real: um psycopg2 falso registra o que o app
enviaria ao Postgres. Rode com:  python -m pytest -q
"""
import re
import sys
import types

import pytest

# ---- psycopg2 falso -------------------------------------------------------
EXECUTED = []   # lista de (sql, params) enviados ao "banco"
NEXT_ROWS = {}  # {"all": [...], "one": {...}} devolvido pelos fetch*


class FakeError(Exception):
    pgerror = None
    pgcode = None


class FakeCursor:
    rowcount = 1

    def __enter__(self): return self
    def __exit__(self, *a): return False

    def mogrify(self, sql, params=()):
        quoted = tuple("'" + str(p).replace("'", "''") + "'" for p in params)
        return (sql % quoted).encode()

    def execute(self, sql, params=()):
        EXECUTED.append((sql, tuple(params)))

    def fetchall(self): return NEXT_ROWS.get("all", [])
    def fetchone(self): return NEXT_ROWS.get("one", {"id": 1})


class FakeConn:
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def cursor(self, **kw): return FakeCursor()
    def close(self): pass


fake = types.ModuleType("psycopg2")
fake.Error = FakeError
fake.connect = lambda **kw: FakeConn()
fake.extras = types.ModuleType("psycopg2.extras")
fake.extras.RealDictCursor = object
sys.modules["psycopg2"] = fake
sys.modules["psycopg2.extras"] = fake.extras

import app as appmod  # noqa: E402  (precisa vir depois do stub)


@pytest.fixture()
def client():
    EXECUTED.clear()
    NEXT_ROWS.clear()
    appmod.LOG.clear()
    appmod.app.config["TESTING"] = True
    return appmod.app.test_client()


def token(client):
    html = client.get("/").get_data(as_text=True)
    EXECUTED.clear()  # o GET acima faz um SELECT; os testes só olham o que vem depois
    return re.search(r'name="csrf_token" value="([0-9a-f]+)"', html).group(1)


def post(client, url, **form):
    return client.post(url, data={"csrf_token": token(client), **form})


# ---- SQL injection --------------------------------------------------------
SQLI = ["'); DROP TABLE items; --", "' OR '1'='1", "x'; UPDATE items SET quantity=0; --"]


@pytest.mark.parametrize("payload", SQLI)
def test_sqli_no_create_vai_como_parametro(client, payload):
    post(client, "/create", name=payload, description=payload, quantity="1")
    sql, params = EXECUTED[-1]
    assert payload not in sql                      # texto SQL é fixo
    assert sql.count("%s") == 3 and params[0] == payload  # valor viaja separado
    assert "DROP" not in sql and "UPDATE" not in sql


@pytest.mark.parametrize("payload", SQLI)
def test_sqli_na_busca(client, payload):
    client.get("/", query_string={"q": payload[:80]})
    sql, params = EXECUTED[0]
    assert payload not in sql and "%s" in sql
    assert payload[:80] in params[0]


def test_busca_escapa_curingas_like(client):
    client.get("/", query_string={"q": "50%_off"})
    assert EXECUTED[0][1][0] == "%50\\%\\_off%"


def test_id_nao_numerico_na_rota_da_404(client):
    assert client.get("/", query_string={"edit": "1 OR 1=1"}).status_code == 200
    assert not any("1 OR 1=1" in str(e) for e in EXECUTED)  # ignorado, nunca chega ao SQL
    assert client.post("/delete/1%20OR%201=1", data={"csrf_token": token(client)}).status_code == 404


# ---- XSS ------------------------------------------------------------------
XSS = ['<script>alert(1)</script>', '"><img src=x onerror=alert(1)>', "<svg/onload=alert(1)>"]


@pytest.mark.parametrize("payload", XSS)
def test_xss_escapado_na_tabela_e_no_painel(client, payload):
    NEXT_ROWS["all"] = [{"id": 1, "name": payload, "description": payload, "quantity": 1, "created_at": None}]
    html = client.get("/").get_data(as_text=True)
    assert payload not in html                     # nada cru
    assert "&lt;" in html                          # veio escapado
    # painel de comunicação também (SQL com o payload aparece escapado)
    post(client, "/create", name=payload, description="", quantity="1")
    assert payload not in client.get("/").get_data(as_text=True)


def test_xss_refletido_no_campo_de_busca(client):
    payload = '"><script>alert(1)</script>'
    html = client.get("/", query_string={"q": payload}).get_data(as_text=True)
    assert payload not in html and "&#34;&gt;&lt;script&gt;" in html


def test_csp_bloqueia_scripts_e_headers(client):
    r = client.get("/")
    csp = r.headers["Content-Security-Policy"]
    assert "default-src 'none'" in csp and "script-src" not in csp and "unsafe-inline" not in csp
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"
    assert "<script" not in r.get_data(as_text=True)   # template não tem script algum


# ---- CSRF -----------------------------------------------------------------
@pytest.mark.parametrize("url", ["/create", "/update/1", "/delete/1", "/ping", "/clear-log"])
def test_post_sem_csrf_e_rejeitado(client, url):
    assert client.post(url, data={"name": "x", "quantity": "1"}).status_code == 400
    assert EXECUTED == []


def test_post_com_csrf_errado_e_rejeitado(client):
    token(client)
    assert client.post("/delete/1", data={"csrf_token": "0" * 32}).status_code == 400


# ---- Validação ------------------------------------------------------------
@pytest.mark.parametrize("form", [
    dict(name="", description="", quantity="1"),
    dict(name="a" * 81, description="", quantity="1"),
    dict(name="ok", description="d" * 201, quantity="1"),
    dict(name="ok", description="", quantity="-1"),
    dict(name="ok", description="", quantity="abc"),
    dict(name="ok", description="", quantity="999999999"),
    dict(name="nul\x00byte", description="", quantity="1"),
])
def test_validacao_rejeita_antes_de_tocar_no_banco(client, form):
    r = post(client, "/create", **form)
    assert r.status_code == 302 and EXECUTED == []


def test_corpo_gigante_e_recusado(client):
    r = client.post("/create", data={"csrf_token": token(client), "name": "a" * 20000, "quantity": "1"})
    assert r.status_code == 413 and EXECUTED == []


# ---- Erros ----------------------------------------------------------------
def test_modo_producao_esconde_erro_cru(client, monkeypatch):
    def boom(**kw):
        e = FakeError("FATAL: password authentication failed for user postgres")
        e.pgerror, e.pgcode = "FATAL: password authentication failed for user postgres", "28P01"
        raise e
    monkeypatch.setattr(fake, "connect", boom)
    monkeypatch.setattr(appmod, "DEMO_MODE", False)
    html = client.get("/").get_data(as_text=True)
    assert "password authentication" not in html and "28P01" in html
    monkeypatch.setattr(appmod, "DEMO_MODE", True)
    assert "password authentication" in client.get("/").get_data(as_text=True)
