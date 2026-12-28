import argparse
import csv
import html
import io
import json
import re
import secrets
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from storage import Store
from triagem import FIELDS, SEVERITIES, build_summary, format_html, load_alerts, parse_alert, parse_csv


ROOT = Path(__file__).resolve().parent
FRONTEND = ROOT / "frontend" / "dist"
MAX_BODY = 256 * 1024
LABELS = {
    "timestamp": "Horário ISO 8601 com fuso",
    "service": "Serviço",
    "alert": "Alerta",
    "severity": "Severidade",
    "host": "Host",
}
LEVELS = {"info": "Informativo", "warning": "Atenção", "error": "Erro", "critical": "Crítico"}
STYLE = """
:root{color-scheme:light;--blue:#2244b2;--line:#d9dfeb;--ink:#182137;--muted:#4d5c75;--panel:#fff}
*{box-sizing:border-box}body{margin:0;background:#f3f5f9;color:var(--ink);font:16px/1.55 system-ui,sans-serif}
main,nav>div{max-width:1150px;margin:auto;padding:22px}
nav{background:#182137;color:#fff}nav>div{display:flex;flex-wrap:wrap;gap:20px;align-items:center;padding-block:14px}
nav a{color:#fff;font-weight:600}nav strong{margin-right:auto}
h1{font-size:clamp(25px,4vw,36px);margin:8px 0 5px}h2{font-size:20px;margin:0 0 15px}
p{color:var(--muted)}a{color:var(--blue)}main>p{margin-top:0}
.panel,.metric{background:var(--panel);border:1px solid var(--line);padding:20px;border-radius:8px;margin:16px 0}
.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(125px,1fr));gap:12px}
.metric{margin:0}.metric strong{display:block;font-size:30px}.metric span{color:var(--muted);font-size:14px}
.toolbar{display:flex;align-items:center;justify-content:space-between;gap:15px;flex-wrap:wrap}
.btn,button{display:inline-block;background:var(--blue);color:#fff;border:1px solid var(--blue);font:inherit;font-weight:600;
padding:8px 13px;border-radius:5px;cursor:pointer;text-decoration:none;white-space:nowrap}
.btn.secondary{background:#fff;color:var(--blue)}.btn.danger,button.danger{background:#aa2535;border-color:#aa2535}
form{margin:0}form.inline{display:inline-flex}label{display:block;font-weight:600;margin:13px 0 4px}
input,select,textarea{width:100%;border:1px solid #a6b2cb;background:#fff;padding:9px;border-radius:5px;color:var(--ink);font:inherit}
input[type=checkbox]{width:auto}textarea{min-height:200px;font:14px/1.5 monospace}
form .actions{margin-top:20px;display:flex;flex-wrap:wrap;gap:12px}
.table-wrap{overflow:auto}table{width:100%;border-collapse:collapse;font-size:14px}
th,td{padding:11px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}
th{font-size:13px;color:var(--muted);background:#f7f9fc}td time{white-space:nowrap}
.chip{display:inline-block;font-size:12px;border-radius:4px;padding:3px 8px;border:1px solid currentColor;font-weight:700;white-space:nowrap}
.info{color:#2659a3}.warning{color:#845300}.error{color:#9b4228}.critical{color:#ab2535}
.alert{padding:12px;border:1px solid #ad5360;background:#fff4f5;color:#861b29;border-radius:5px}
.actions a{margin-right:10px}.note{font-size:13px}.narrow{max-width:680px}dl{display:grid;grid-template-columns:minmax(105px,.5fr) 1fr;gap:8px}dt{font-weight:600}dd{margin:0}
"""


def escape(value):
    return html.escape(str(value), quote=True)


def page(title, content):
    return f"""<!doctype html>
<html lang="pt-BR">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{escape(title)} | Alerta Triagem</title><style>{STYLE}</style></head>
<body><nav><div><strong>Alerta Triagem · NOC</strong><a href="/">Painel</a>
<a href="/new">Novo alerta</a><a href="/import">Importar CSV</a><a href="/report">Relatório</a>
</div></nav><main>{content}</main></body></html>"""


def token_field(token):
    return f'<input type="hidden" name="csrf" value="{escape(token)}">'


def table(headers, rows):
    heading = "".join(f"<th scope='col'>{escape(item)}</th>" for item in headers)
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    if not body:
        body = f"<tr><td colspan='{len(headers)}'>Nenhum registro.</td></tr>"
    return f"<div class='table-wrap'><table><thead><tr>{heading}</tr></thead><tbody>{body}</tbody></table></div>"


def chip(level):
    return f'<span class="chip {level}">{LEVELS[level]}</span>'


def validate_web(event):
    if any(len(getattr(event, name)) > 200 for name in ("service", "alert", "host")):
        raise ValueError("serviço, alerta e host devem ter no máximo 200 caracteres")
    if len(event.timestamp.isoformat()) > 64:
        raise ValueError("horário inválido")
    return event


class AppServer(ThreadingHTTPServer):
    def __init__(self, address, store, window=10, frontend_dir=None):
        if address[0] != "127.0.0.1":
            raise ValueError("o aplicativo deve usar somente 127.0.0.1")
        self.store = store
        self.frontend_dir = frontend_dir
        self.window = window
        self.token = secrets.token_urlsafe(32)
        super().__init__(address, Handler)

    @property
    def allowed_hosts(self):
        port = self.server_port
        return {f"127.0.0.1:{port}", f"localhost:{port}"}


class Handler(BaseHTTPRequestHandler):
    server_version = "AlertaTriagem"
    sys_version = ""

    def send_html(self, status, document):
        body = document.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, status, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def serve_react(self, path):
        directory = self.server.frontend_dir
        if path == "/":
            target = directory / "index.html"
            content_type = "text/html; charset=utf-8"
        else:
            match = re.fullmatch(r"/assets/([a-zA-Z0-9_.-]+\.(js|css))", path)
            if not match:
                return False
            target = directory / "assets" / match[1]
            content_type = "text/javascript; charset=utf-8" if match[2] == "js" else "text/css; charset=utf-8"
        if not target.is_file():
            self.error_page(404, "Arquivo do frontend não encontrado. Execute npm run build.")
            return True

        body = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)
        return True

    def api_get(self, path):
        try:
            if path == "/api/state":
                rows = self.server.store.all()
                events = [self.server.store.as_alert(row) for row in rows]
                self.send_json(200, {
                    "csrf": self.server.token,
                    "alerts": [dict(row) for row in rows],
                    "summary": build_summary(events, self.server.window),
                })
                return
            match = re.fullmatch(r"/api/alerts/(\d{1,18})", path)
            if match:
                row = self.server.store.get(int(match[1]))
                if row is not None:
                    self.send_json(200, {"alert": dict(row)})
                    return
            self.send_json(404, {"error": "Registro ou recurso não encontrado."})
        except sqlite3.Error:
            self.send_json(503, {"error": "Banco local temporariamente indisponível."})

    def read_json(self):
        if self.headers.get("Content-Type", "").split(";")[0].strip() != "application/json":
            raise ValueError("Envie JSON.")
        size = int(self.headers.get("Content-Length", "0"))
        if not 0 < size <= MAX_BODY:
            raise ValueError("Tamanho de requisição inválido.")
        payload = json.loads(self.rfile.read(size).decode("utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("Corpo JSON deve ser um objeto.")
        return payload

    def api_mutation(self, method, path):
        origin = self.headers.get("Origin")
        if origin and origin not in {f"http://{host}" for host in self.server.allowed_hosts}:
            self.send_json(403, {"error": "Origem inválida."})
            return
        token = self.headers.get("X-CSRF-Token", "")
        if not secrets.compare_digest(token.encode("utf-8"), self.server.token.encode("utf-8")):
            self.send_json(403, {"error": "Token inválido. Recarregue o painel."})
            return
        try:
            fields = self.read_json()
        except (ValueError, UnicodeError, RecursionError):
            self.send_json(400, {"error": "Corpo JSON inválido."})
            return

        match = re.fullmatch(r"/api/alerts/(\d{1,18})", path)
        try:
            if (method == "POST" and path == "/api/alerts") or (method == "PUT" and match):
                try:
                    data = {name: fields.get(name, "") for name in FIELDS}
                    if not all(isinstance(value, str) for value in data.values()):
                        raise ValueError("Todos os campos precisam ser texto.")
                    event = validate_web(parse_alert(data))
                except (ValueError, OverflowError) as exc:
                    self.send_json(422, {"error": str(exc)})
                    return
                if method == "POST":
                    identifier = self.server.store.create(event)
                    self.send_json(201, {"id": identifier})
                else:
                    identifier = int(match[1])
                    if self.server.store.update(identifier, event):
                        self.send_json(200, {"id": identifier})
                    else:
                        self.send_json(404, {"error": "Registro não encontrado."})
                return
            if method == "DELETE" and match:
                if fields.get("confirm") is not True:
                    self.send_json(422, {"error": "Confirme a exclusão."})
                elif self.server.store.delete(int(match[1])):
                    self.send_json(200, {"deleted": True})
                else:
                    self.send_json(404, {"error": "Registro não encontrado."})
                return
            if method == "POST" and path == "/api/sample":
                sample = load_alerts(ROOT / "exemplo_alertas.csv")
                if self.server.store.import_all(sample, empty_only=True):
                    self.send_json(201, {"imported": len(sample)})
                else:
                    self.send_json(409, {"error": "Carregue o exemplo somente em uma base vazia."})
                return
            if method == "POST" and path == "/api/import":
                source = fields.get("csv", "")
                try:
                    if not isinstance(source, str) or len(source) > 200000:
                        raise ValueError("CSV inválido ou maior que o limite de importação.")
                    events = [validate_web(event) for event in parse_csv(io.StringIO(source.lstrip("\ufeff")))]
                    if not events:
                        raise ValueError("Inclua pelo menos um registro válido.")
                except (ValueError, OverflowError, csv.Error) as exc:
                    self.send_json(422, {"error": str(exc)})
                    return
                self.server.store.import_all(events)
                self.send_json(201, {"imported": len(events)})
                return
            self.send_json(404, {"error": "Operação não encontrada."})
        except sqlite3.Error:
            self.send_json(503, {"error": "Banco local temporariamente indisponível."})

    def redirect(self, destination="/"):
        self.send_response(303)
        self.send_header("Location", destination)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def error_page(self, status, message):
        self.send_html(status, page("Erro", f'<h1>Não foi possível continuar</h1><p class="alert">{escape(message)}</p><a href="/">Voltar ao painel</a>'))

    def verify_host(self):
        if self.headers.get("Host") not in self.server.allowed_hosts:
            self.error_page(403, "Origem local inválida.")
            return False
        return True

    def form(self, identifier=None, values=None, error=None):
        values = values or {}
        fields = []
        for name in FIELDS:
            value = values.get(name, "")
            options = "".join(
                f'<option value="{level}" {"selected" if value == level else ""}>{LEVELS[level]}</option>'
                for level in SEVERITIES
            )
            if name == "severity":
                control = f'<select id="{name}" name="{name}" required>{options}</select>'
            else:
                limit = 64 if name == "timestamp" else 200
                placeholder = ' placeholder="2026-12-27T10:00:00-03:00"' if name == "timestamp" else ""
                control = f'<input id="{name}" name="{name}" maxlength="{limit}" value="{escape(value)}" required{placeholder}>'
            fields.append(f'<label for="{name}">{LABELS[name]}</label>{control}')
        title = "Editar alerta" if identifier is not None else "Novo alerta"
        endpoint = f"/alerts/{identifier}" if identifier is not None else "/alerts"
        message = f'<p class="alert">{escape(error)}</p>' if error else ""
        content = f"""<h1>{title}</h1><div class="panel narrow">{message}
<form method="post" action="{endpoint}">{token_field(self.server.token)}{''.join(fields)}
<div class="actions"><button type="submit">Salvar</button><a class="btn secondary" href="/">Cancelar</a></div>
</form></div>"""
        self.send_html(422 if error else 200, page(title, content))

    def dashboard(self):
        rows = self.server.store.all()
        events = [self.server.store.as_alert(row) for row in rows]
        summary = build_summary(events, self.server.window)
        metrics = "".join(
            f'<div class="metric"><strong>{number}</strong><span>{label}</span></div>'
            for number, label in (
                (summary["alert_records"], "Registros"),
                (summary["incident_groups"], "Grupos de incidentes"),
                (summary["affected_hosts"], "Hosts"),
                (summary["affected_services"], "Serviços"),
                (summary["severity_groups"]["critical"], "Grupos críticos"),
            )
        )
        alert_rows = [
            (
                str(row["id"]),
                escape(row["timestamp"]),
                escape(row["service"]),
                escape(row["alert"]),
                chip(row["severity"]),
                escape(row["host"]),
                f'<div class="actions"><a href="/alerts/{row["id"]}">Ver</a><a href="/alerts/{row["id"]}/edit">Editar</a><a href="/alerts/{row["id"]}/delete">Excluir</a></div>',
            )
            for row in rows
        ]
        incident_rows = [
            (
                escape(item["service"]),
                escape(item["alert"]),
                chip(item["highest_severity"]),
                escape(item["first_seen"]),
                escape(item["last_seen"]),
                str(item["records"]),
                escape(", ".join(item["hosts"])),
            )
            for item in summary["incidents"]
        ]
        sample = ""
        if not rows:
            sample = f"""<form class="inline" method="post" action="/sample">{token_field(self.server.token)}
<button type="submit">Carregar exemplo</button></form>"""
        content = f"""<h1>Monitoramento e triagem</h1>
<p>Organize alertas locais, mantenha os registros originais e consolide ocorrências por serviço.</p>
<div class="metrics">{metrics}</div>
<section class="panel"><div class="toolbar"><h2>Registros de alerta</h2>
<div><a class="btn" href="/new">Novo alerta</a> {sample}</div></div>
{table(("ID","Horário UTC","Serviço","Alerta","Severidade","Host","Ações"), alert_rows)}</section>
<section class="panel"><div class="toolbar"><h2>Grupos de incidentes</h2><a class="btn secondary" href="/report">Relatório visual</a></div>
<p class="note">Janela de inatividade: {self.server.window} minutos. Os horários são UTC.</p>
{table(("Serviço","Alerta","Severidade","Início","Último registro","Registros","Hosts"), incident_rows)}
</section>"""
        self.send_html(200, page("Painel", content))

    def detail(self, row):
        identifier = row["id"]
        items = "".join(f"<dt>{LABELS[name]}</dt><dd>{escape(row[name])}</dd>" for name in FIELDS)
        self.send_html(200, page("Detalhe", f"""<h1>Alerta #{identifier}</h1><div class="panel narrow">
<dl>{items}</dl><div class="actions"><a class="btn" href="/alerts/{identifier}/edit">Editar</a>
<a class="btn danger" href="/alerts/{identifier}/delete">Excluir</a> <a href="/">Voltar</a></div></div>"""))

    def confirmation(self, row):
        identifier = row["id"]
        self.send_html(200, page("Excluir alerta", f"""<h1>Excluir alerta #{identifier}</h1>
<div class="panel narrow"><p class="alert">Esta ação remove apenas o registro selecionado.</p>
<p>{escape(row["service"])} / {escape(row["alert"])} · {escape(row["host"])}</p>
<form method="post" action="/alerts/{identifier}/delete">{token_field(self.server.token)}
<label><input type="checkbox" name="confirm" value="yes" required> Confirmo a exclusão deste registro.</label>
<div class="actions"><button type="submit" class="danger">Excluir definitivamente</button>
<a class="btn secondary" href="/alerts/{identifier}">Cancelar</a></div></form></div>"""))

    def import_form(self, error=None, value=""):
        message = f'<p class="alert">{escape(error)}</p>' if error else ""
        content = f"""<h1>Importar CSV</h1><div class="panel narrow">{message}
<p>Cole uma exportação CSV UTF-8 com cabeçalho. Os registros serão adicionados à base
somente se toda a importação for válida. Dados repetidos são mantidos.</p>
<form method="post" action="/import">{token_field(self.server.token)}
<label for="csv">CSV (até 200 mil caracteres)</label><textarea id="csv" name="csv" maxlength="200000" required
placeholder="timestamp,service,alert,severity,host">{escape(value)}</textarea>
<div class="actions"><button type="submit">Importar</button><a class="btn secondary" href="/">Cancelar</a></div>
</form></div>"""
        self.send_html(422 if error else 200, page("Importar CSV", content))

    def do_GET(self):
        if not self.verify_host():
            return
        path = urlsplit(self.path).path
        if path.startswith("/api/"):
            self.api_get(path)
            return
        if self.server.frontend_dir is not None and self.serve_react(path):
            return
        try:
            if path == "/":
                self.dashboard()
                return
            if path == "/new":
                self.form()
                return
            if path == "/import":
                self.import_form()
                return
            if path == "/report":
                events = [self.server.store.as_alert(row) for row in self.server.store.all()]
                self.send_html(200, format_html(build_summary(events, self.server.window)))
                return
            match = re.fullmatch(r"/alerts/(\d{1,18})(?:/(edit|delete))?", path)
            if match:
                row = self.server.store.get(int(match[1]))
                if row is not None:
                    if match[2] == "edit":
                        self.form(row["id"], dict(row))
                    elif match[2] == "delete":
                        self.confirmation(row)
                    else:
                        self.detail(row)
                    return
            self.error_page(404, "Página ou registro não encontrado.")
        except sqlite3.Error:
            self.error_page(503, "Banco de dados local temporariamente indisponível.")

    def read_form(self):
        content_type = self.headers.get("Content-Type", "").split(";")[0].strip()
        if content_type != "application/x-www-form-urlencoded":
            raise ValueError("formato de formulário inválido")
        size = int(self.headers.get("Content-Length", "0"))
        if not 0 < size <= MAX_BODY:
            raise ValueError("tamanho do formulário inválido")
        raw = self.rfile.read(size).decode("utf-8")
        fields = parse_qs(raw, keep_blank_values=True, max_num_fields=12, errors="strict")
        if any(len(items) != 1 for items in fields.values()):
            raise ValueError("campos duplicados")
        return {name: items[0] for name, items in fields.items()}

    def do_POST(self):
        if not self.verify_host():
            return
        path = urlsplit(self.path).path
        if path.startswith("/api/"):
            self.api_mutation("POST", path)
            return
        origin = self.headers.get("Origin")
        if origin and origin not in {f"http://{host}" for host in self.server.allowed_hosts}:
            self.error_page(403, "Origem do formulário inválida.")
            return
        try:
            fields = self.read_form()
        except (ValueError, UnicodeError):
            self.error_page(400, "Formulário inválido.")
            return
        if not secrets.compare_digest(fields.get("csrf", "").encode("utf-8"), self.server.token.encode("utf-8")):
            self.error_page(403, "Formulário expirado ou inválido. Reabra a página.")
            return
        path = urlsplit(self.path).path
        try:
            match = re.fullmatch(r"/alerts/(\d{1,18})(?:/(delete))?", path)
            if match and match[2] == "delete":
                if fields.get("confirm") != "yes":
                    self.error_page(422, "Confirme a exclusão antes de continuar.")
                    return
                if self.server.store.delete(int(match[1])):
                    self.redirect()
                else:
                    self.error_page(404, "Registro não encontrado.")
                return
            if path == "/alerts" or match:
                identifier = int(match[1]) if match else None
                try:
                    event = validate_web(parse_alert({name: fields.get(name, "") for name in FIELDS}))
                except (ValueError, OverflowError) as exc:
                    self.form(identifier, fields, str(exc))
                    return
                if identifier is None:
                    identifier = self.server.store.create(event)
                elif not self.server.store.update(identifier, event):
                    self.error_page(404, "Registro não encontrado.")
                    return
                self.redirect(f"/alerts/{identifier}")
                return
            if path == "/sample":
                sample = load_alerts(ROOT / "exemplo_alertas.csv")
                if self.server.store.import_all(sample, empty_only=True):
                    self.redirect()
                else:
                    self.error_page(409, "Carregue o exemplo somente em uma base vazia.")
                return
            if path == "/import":
                source = fields.get("csv", "")
                try:
                    if len(source) > 200000:
                        raise ValueError("arquivo maior que o limite de importação")
                    events = [validate_web(event) for event in parse_csv(io.StringIO(source.lstrip("\ufeff")))]
                    if not events:
                        raise ValueError("inclua pelo menos um registro válido")
                except (ValueError, OverflowError, csv.Error) as exc:
                    self.import_form(str(exc), source)
                    return
                self.server.store.import_all(events)
                self.redirect()
                return
            self.error_page(404, "Operação não encontrada.")
        except sqlite3.Error:
            self.error_page(503, "Banco de dados local temporariamente indisponível.")


    def do_PUT(self):
        if self.verify_host():
            self.api_mutation("PUT", urlsplit(self.path).path)

    def do_DELETE(self):
        if self.verify_host():
            self.api_mutation("DELETE", urlsplit(self.path).path)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Executa a aplicação web local Alerta Triagem.")
    parser.add_argument("--database", type=Path, default=Path("alertas.sqlite3"))
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--window-minutes", type=int, default=10)
    parser.add_argument("--legacy-html", action="store_true", help="executa interface HTML sem build React")
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        parser.error("--port deve estar entre 1 e 65535")
    if args.window_minutes < 1:
        parser.error("--window-minutes deve ser positivo")
    frontend = None if args.legacy_html else FRONTEND
    if frontend is not None and not (frontend / "index.html").is_file():
        parser.error("Compile o frontend: cd frontend && npm ci && npm run build; ou use --legacy-html")
    with AppServer(("127.0.0.1", args.port), Store(args.database), args.window_minutes, frontend) as server:
        print(f"Alerta Triagem disponível em http://127.0.0.1:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
