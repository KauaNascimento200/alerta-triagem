import argparse
import csv
import html
import json
import sys
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

SEVERITIES = ("info", "warning", "error", "critical")
FIELDS = ("timestamp", "service", "alert", "severity", "host")


@dataclass(frozen=True)
class Alert:
    timestamp: datetime
    service: str
    alert: str
    severity: str
    host: str


@dataclass
class Incident:
    service: str
    alert: str
    first_seen: datetime
    last_seen: datetime
    severity: str
    count: int = 0
    hosts: set[str] = field(default_factory=set)

    def add(self, event: Alert) -> None:
        self.last_seen = event.timestamp
        self.count += 1
        self.hosts.add(event.host)
        if SEVERITIES.index(event.severity) > SEVERITIES.index(self.severity):
            self.severity = event.severity

    def to_dict(self) -> dict:
        return {
            "service": self.service,
            "alert": self.alert,
            "first_seen": utc_string(self.first_seen),
            "last_seen": utc_string(self.last_seen),
            "duration_seconds": (self.last_seen - self.first_seen).total_seconds(),
            "highest_severity": self.severity,
            "records": self.count,
            "hosts": sorted(self.hosts),
        }


def utc_string(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_timestamp(value: str) -> datetime:
    timestamp = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise ValueError("timestamp must include a UTC offset")
    return timestamp.astimezone(timezone.utc)


def parse_alert(data: dict[str, str]) -> Alert:
    cleaned = {name: data[name].strip() for name in FIELDS}
    if any(not value for value in cleaned.values()):
        raise ValueError("required fields cannot be empty")
    if any(not cleaned[name].isprintable() for name in FIELDS):
        raise ValueError("required fields must be printable")
    severity = cleaned["severity"].casefold()
    if severity not in SEVERITIES:
        raise ValueError("severity must be info, warning, error or critical")
    return Alert(
        parse_timestamp(cleaned["timestamp"]),
        cleaned["service"],
        cleaned["alert"],
        severity,
        cleaned["host"],
    )


def parse_csv(source) -> list[Alert]:
    events = []
    reader = csv.DictReader(source, strict=True)
    headers = reader.fieldnames or []
    if len(headers) != len(set(headers)):
        raise ValueError("duplicate column names in CSV header")
    missing = [name for name in FIELDS if name not in headers]
    if missing:
        raise ValueError("missing CSV columns: " + ", ".join(missing))

    for row in reader:
        try:
            if None in row or any(value is None for value in row.values()):
                raise ValueError("invalid number of CSV columns")
            events.append(parse_alert(row))
        except (ValueError, OverflowError) as exc:
            raise ValueError(f"CSV line {reader.line_num}: {exc}") from exc
    return events


def load_alerts(path: Path) -> list[Alert]:
    with path.open(encoding="utf-8-sig", newline="") as source:
        return parse_csv(source)


def group_alerts(events: list[Alert], window_minutes: int) -> list[Incident]:
    if window_minutes < 1:
        raise ValueError("window must be a positive number of minutes")
    active = {}
    incidents = []

    for event in sorted(events, key=lambda item: item.timestamp):
        key = (event.service, event.alert)
        incident = active.get(key)
        if (
            incident is None
            or (event.timestamp - incident.last_seen).total_seconds()
            > window_minutes * 60
        ):
            incident = Incident(
                event.service,
                event.alert,
                event.timestamp,
                event.timestamp,
                event.severity,
            )
            active[key] = incident
            incidents.append(incident)
        incident.add(event)

    return sorted(
        incidents,
        key=lambda item: (item.first_seen, item.service, item.alert),
    )


def build_summary(
    events: list[Alert],
    window_minutes: int,
    service: str | None = None,
    min_severity: str = "info",
) -> dict:
    if min_severity not in SEVERITIES:
        raise ValueError("unknown minimum severity")
    all_incidents = group_alerts(events, window_minutes)
    incidents = [
        incident
        for incident in all_incidents
        if (service is None or incident.service == service)
        and SEVERITIES.index(incident.severity) >= SEVERITIES.index(min_severity)
    ]
    severity_counts = Counter(item.severity for item in incidents)
    service_groups = Counter(item.service for item in incidents)
    service_records = Counter()
    host_groups = Counter()

    for incident in incidents:
        service_records[incident.service] += incident.count
        host_groups.update(incident.hosts)

    return {
        "window_minutes": window_minutes,
        "alert_records": len(events),
        "total_incident_groups": len(all_incidents),
        "incident_groups": len(incidents),
        "included_records": sum(item.count for item in incidents),
        "affected_hosts": len(host_groups),
        "affected_services": len(service_groups),
        "filters": {"service": service, "min_severity": min_severity},
        "severity_groups": {level: severity_counts[level] for level in SEVERITIES},
        "services": [
            {
                "service": name,
                "groups": count,
                "records": service_records[name],
            }
            for name, count in sorted(service_groups.items(), key=lambda x: (-x[1], x[0]))
        ],
        "host_impact": [
            {"host": name, "groups": count}
            for name, count in sorted(host_groups.items(), key=lambda x: (-x[1], x[0]))
        ],
        "incidents": [incident.to_dict() for incident in incidents],
    }


def format_text(summary: dict) -> str:
    lines = [
        f"Alert records: {summary['alert_records']}",
        f"Incident groups: {summary['incident_groups']} of {summary['total_incident_groups']}",
        f"Included records: {summary['included_records']}",
        f"Inactivity window: {summary['window_minutes']} min",
        f"Affected hosts: {summary['affected_hosts']} | Services: {summary['affected_services']}",
        "Severity groups: " + " | ".join(
            f"{level}={summary['severity_groups'][level]}" for level in SEVERITIES
        ),
    ]
    for item in summary["incidents"]:
        lines.extend(
            (
                "",
                f"[{item['highest_severity'].upper()}] {item['service']} / {item['alert']}",
                f"  First: {item['first_seen']} | Last: {item['last_seen']}",
                f"  Records: {item['records']} | Span: {item['duration_seconds']:g} s",
                "  Hosts: " + ", ".join(item["hosts"]),
            )
        )
    if summary["services"]:
        lines.extend(("", "By service:"))
        lines.extend(
            f"  {item['service']}: {item['groups']} groups, {item['records']} records"
            for item in summary["services"]
        )
    if summary["host_impact"]:
        lines.extend(("", "By host (groups):"))
        lines.extend(
            f"  {item['host']}: {item['groups']}" for item in summary["host_impact"]
        )
    return "\n".join(lines)


REPORT_STYLE = """
:root{color-scheme:dark;--bg:#0e1421;--panel:#172132;--line:#334159;--text:#edf3ff;--muted:#adc0db}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:16px/1.55 system-ui,sans-serif}
main{max-width:1180px;margin:auto;padding:clamp(18px,4vw,48px)}
h1{font-size:clamp(28px,5vw,44px);letter-spacing:-.04em;margin:6px 0}
h2{font-size:20px;margin:0 0 16px}
p{margin:4px 0;color:var(--muted)}
.eyebrow{font-size:13px;font-weight:700;letter-spacing:2px;color:#7ce0d1}
.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(155px,1fr));gap:12px;margin:28px 0}
.card,.section{border:1px solid var(--line);border-radius:14px;background:var(--panel);padding:18px}
.card strong{display:block;font-size:32px;line-height:1.3;letter-spacing:-.04em}
.card span{color:var(--muted);font-size:14px}
.section{margin:16px 0}
.legend{display:flex;flex-wrap:wrap;gap:10px}
.badge{display:inline-block;border-radius:99px;padding:3px 10px;border:1px solid currentColor;font-size:12px;font-weight:700;white-space:nowrap}
.info{color:#9cc4ff}.warning{color:#ffd077}.error{color:#ffae91}.critical{color:#ff879c}
.timeline-title{display:flex;justify-content:space-between;gap:12px;font-size:12px;color:var(--muted)}
.timeline-row{display:grid;grid-template-columns:minmax(130px,1fr) minmax(80px,1.25fr);gap:18px;align-items:center;margin:10px 0}
.timeline-name{font-size:14px;overflow-wrap:anywhere}
.track{height:13px;border:1px solid var(--line);border-radius:99px;background:#0e1421;position:relative}
.bar{position:absolute;top:1px;bottom:1px;min-width:2px;border-radius:99px;background:currentColor}
.table-wrap{overflow:auto}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:10px 12px;vertical-align:top;border-bottom:1px solid var(--line);overflow-wrap:anywhere}
th{color:var(--muted);font-size:12px;letter-spacing:.05em}
td time{white-space:nowrap}
.split{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.note{font-size:13px;color:var(--muted)}
@media(max-width:650px){.split{grid-template-columns:1fr;gap:0}.timeline-row{gap:8px}}
@media print{body{background:white;color:black}.card,.section{background:white;break-inside:avoid}.note,p,th,.card span,.timeline-title{color:#444}}
"""


def html_table(headers: tuple[str, ...], rows: list[tuple[str, ...]]) -> str:
    columns = "".join(f"<th scope='col'>{html.escape(label)}</th>" for label in headers)
    content = "".join(
        "<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>"
        for row in rows
    )
    if not rows:
        content = f"<tr><td colspan='{len(headers)}'>Nenhum registro.</td></tr>"
    return (
        f"<div class='table-wrap'><table><thead><tr>{columns}</tr></thead>"
        f"<tbody>{content}</tbody></table></div>"
    )


def format_html(summary: dict) -> str:
    esc = html.escape
    cards = (
        ("Registros de entrada", summary["alert_records"]),
        ("Grupos encontrados", summary["total_incident_groups"]),
        ("Grupos exibidos", summary["incident_groups"]),
        ("Registros exibidos", summary["included_records"]),
        ("Hosts afetados", summary["affected_hosts"]),
        ("Serviços afetados", summary["affected_services"]),
    )
    metric_cards = "".join(
        f"<div class='card'><strong>{number}</strong><span>{label}</span></div>"
        for label, number in cards
    )
    labels = {"info": "Informativo", "warning": "Atenção", "error": "Erro", "critical": "Crítico"}
    legend = "".join(
        f"<span class='badge {level}'>{labels[level]}: {summary['severity_groups'][level]}</span>"
        for level in SEVERITIES
    )
    incident_rows = []
    timeline = "<p>Nenhum grupo corresponde aos filtros.</p>"
    if summary["incidents"]:
        first = min(parse_timestamp(item["first_seen"]) for item in summary["incidents"])
        last = max(parse_timestamp(item["last_seen"]) for item in summary["incidents"])
        span = max((last - first).total_seconds(), 1)
        bars = []
        for item in summary["incidents"]:
            start = parse_timestamp(item["first_seen"])
            end = parse_timestamp(item["last_seen"])
            left = (start - first).total_seconds() / span * 100
            width = (end - start).total_seconds() / span * 100
            level = item["highest_severity"]
            name = f"{item['service']} / {item['alert']}"
            stamp = f"{item['first_seen']} a {item['last_seen']}"
            bars.append(
                f"<div class='timeline-row'><span class='timeline-name'>"
                f"{esc(name)}</span><div class='track' role='img' aria-label='{esc(stamp, quote=True)}'>"
                f"<span class='bar {level}' style='left:{min(left, 99.8):.4f}%;"
                f"width:{width:.4f}%'></span></div></div>"
            )
            incident_rows.append(
                (
                    esc(item["service"]),
                    esc(item["alert"]),
                    f"<span class='badge {level}'>{labels[level]}</span>",
                    f"<time datetime='{item['first_seen']}'>{item['first_seen']}</time>",
                    f"<time datetime='{item['last_seen']}'>{item['last_seen']}</time>",
                    f"{item['duration_seconds']:g} s",
                    str(item["records"]),
                    esc(", ".join(item["hosts"])),
                )
            )
        timeline = (
            f"<div class='timeline-title'><span>{utc_string(first)}</span>"
            f"<span>{utc_string(last)}</span></div>" + "".join(bars)
        )
    incidents = html_table(
        ("Serviço", "Alerta", "Severidade", "Primeiro horário UTC", "Último horário UTC",
         "Intervalo", "Registros", "Hosts"),
        incident_rows,
    )
    services = html_table(
        ("Serviço", "Grupos", "Registros"),
        [(esc(item["service"]), str(item["groups"]), str(item["records"]))
         for item in summary["services"]],
    )
    hosts = html_table(
        ("Host", "Grupos associados"),
        [(esc(item["host"]), str(item["groups"])) for item in summary["host_impact"]],
    )
    service_filter = esc(summary["filters"]["service"] or "Todos")
    level_filter = labels[summary["filters"]["min_severity"]]
    return f"""<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Alerta Triagem — Relatório de monitoramento</title>
<style>{REPORT_STYLE}</style>
</head>
<body>
<main>
<header>
<div class="eyebrow">NOC / RELATÓRIO OFFLINE</div>
<h1>Alerta Triagem</h1>
<p>Janela de inatividade: {summary['window_minutes']} min · Serviço: {service_filter} · Severidade mínima: {level_filter}</p>
</header>
<div class="metrics">{metric_cards}</div>
<section class="section"><h2>Distribuição por severidade</h2><div class="legend">{legend}</div>
<p class="note">A severidade de cada grupo é a maior observada entre seus registros.</p></section>
<section class="section"><h2>Linha do tempo</h2>{timeline}
<p class="note">O comprimento indica o intervalo entre registros, não confirma indisponibilidade.</p></section>
<section class="section"><h2>Grupos de incidentes</h2>{incidents}</section>
<div class="split">
<section class="section"><h2>Impacto por serviço</h2>{services}</section>
<section class="section"><h2>Impacto por host</h2>{hosts}</section>
</div>
<p class="note">Relatório local · Sem conexões externas · Horários em UTC.</p>
</main>
</body>
</html>"""


def positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("window must be a positive integer") from exc
    if number < 1:
        raise argparse.ArgumentTypeError("window must be a positive integer")
    return number


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Group repeated monitoring alerts in an offline CSV export."
    )
    parser.add_argument("csv_file", type=Path)
    parser.add_argument("--window-minutes", type=positive_int, default=10)
    parser.add_argument("--format", choices=("text", "json", "html"), default="text")
    parser.add_argument("--service", help="show only incident groups of one service")
    parser.add_argument("--min-severity", choices=SEVERITIES, default="info")
    parser.add_argument("--output", type=Path, help="create a new report file")
    args = parser.parse_args(argv)
    try:
        events = load_alerts(args.csv_file)
        summary = build_summary(events, args.window_minutes, args.service, args.min_severity)
    except (OSError, UnicodeError, csv.Error, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.format == "json":
        report = json.dumps(summary, ensure_ascii=False, indent=2)
    elif args.format == "html":
        report = format_html(summary)
    else:
        report = format_text(summary)

    if args.output is None:
        print(report)
    else:
        try:
            with args.output.open("x", encoding="utf-8", newline="\n") as target:
                target.write(report + "\n")
        except OSError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
