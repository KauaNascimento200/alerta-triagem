import React, { useEffect, useState } from "react";
import { filterAlerts, formatTimestamp, request } from "./api.js";

const fields = {
  timestamp: "Horário ISO 8601 com fuso",
  service: "Serviço",
  alert: "Alerta",
  severity: "Severidade",
  host: "Host",
};
const levels = { info: "Informativo", warning: "Atenção", error: "Erro", critical: "Crítico" };

function Chip({ value }) {
  return <span className={`chip ${value}`}>{levels[value]}</span>;
}

function Table({ headers, children, empty }) {
  return (
    <div className="table-wrap">
      <table>
        <thead><tr>{headers.map((header) => <th key={header} scope="col">{header}</th>)}</tr></thead>
        <tbody>{empty ? <tr><td colSpan={headers.length}>Nenhum registro.</td></tr> : children}</tbody>
      </table>
    </div>
  );
}

export function Dashboard({ state, busy, navigate, open, loadSample }) {
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState("");
  const alerts = filterAlerts(state.alerts, query, severity);
  const { summary } = state;
  const metrics = [
    ["Registros", summary.alert_records],
    ["Grupos de incidentes", summary.incident_groups],
    ["Hosts", summary.affected_hosts],
    ["Serviços", summary.affected_services],
    ["Grupos críticos", summary.severity_groups.critical],
  ];

  return <>
    <h1>Monitoramento e triagem</h1>
    <p className="subtitle">Organize alertas locais e consolide ocorrências sem perder os registros originais.</p>
    <div className="metrics">{metrics.map(([label, value]) => (
      <div className="metric" key={label}><strong>{value}</strong><span>{label}</span></div>
    ))}</div>
    <section className="panel">
      <div className="toolbar">
        <h2>Registros de alerta</h2>
        <div className="actions">
          <button onClick={() => navigate({ mode: "new" })} disabled={busy}>Novo alerta</button>
          {!state.alerts.length && <button className="secondary" onClick={loadSample} disabled={busy}>Carregar exemplo</button>}
        </div>
      </div>
      <div className="filters">
        <label>Pesquisar<input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Serviço, alerta, host ou ID" /></label>
        <label>Severidade<select value={severity} onChange={(event) => setSeverity(event.target.value)}>
          <option value="">Todas</option>
          {Object.entries(levels).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
        </select></label>
      </div>
      <Table headers={["ID", "Horário UTC", "Serviço", "Alerta", "Severidade", "Host", "Ações"]} empty={!alerts.length}>
        {alerts.map((item) => <tr key={item.id}>
          <td>{item.id}</td><td>{formatTimestamp(item.timestamp)}</td>
          <td>{item.service}</td><td>{item.alert}</td><td><Chip value={item.severity} /></td><td>{item.host}</td>
          <td><div className="actions">
            <button className="link" disabled={busy} onClick={() => open(item.id, "detail")}>Ver</button>
            <button className="link" disabled={busy} onClick={() => open(item.id, "edit")}>Editar</button>
            <button className="link danger-text" disabled={busy} onClick={() => open(item.id, "delete")}>Excluir</button>
          </div></td>
        </tr>)}
      </Table>
      <p className="note">A lista mostra {alerts.length} de {state.alerts.length} registros. Os indicadores consideram todos os alertas registrados.</p>
    </section>
    <section className="panel">
      <div className="toolbar"><h2>Grupos de incidentes</h2><a className="btn secondary" href="/report" target="_blank" rel="noreferrer">Relatório visual</a></div>
      <p className="note">Janela de inatividade: {summary.window_minutes} minutos. Todos os horários estão em UTC.</p>
      <Table headers={["Serviço", "Alerta", "Severidade", "Primeiro registro", "Último registro", "Registros", "Hosts"]} empty={!summary.incidents.length}>
        {summary.incidents.map((item, index) => <tr key={`${item.service}-${item.alert}-${item.first_seen}-${index}`}>
          <td>{item.service}</td><td>{item.alert}</td><td><Chip value={item.highest_severity} /></td>
          <td>{formatTimestamp(item.first_seen)}</td><td>{formatTimestamp(item.last_seen)}</td>
          <td>{item.records}</td><td>{item.hosts.join(", ")}</td>
        </tr>)}
      </Table>
    </section>
  </>;
}

export function AlertForm({ record, busy, save, cancel }) {
  const [values, setValues] = useState(() => record || { timestamp: new Date().toISOString(), service: "", alert: "", severity: "info", host: "" });
  return <>
    <h1>{record ? "Editar alerta" : "Novo alerta"}</h1>
    <form className="panel narrow" onSubmit={(event) => { event.preventDefault(); save(values); }}>
      <fieldset disabled={busy}>
        {Object.entries(fields).map(([name, label]) => (
          <label key={name}>{label}
            {name === "severity" ?
              <select required value={values[name]} onChange={(event) => setValues({ ...values, [name]: event.target.value })}>
                {Object.entries(levels).map(([value, text]) => <option key={value} value={value}>{text}</option>)}
              </select> :
              <input required maxLength={name === "timestamp" ? 64 : 200} value={values[name]}
                onChange={(event) => setValues({ ...values, [name]: event.target.value })} />}
          </label>
        ))}
        <div className="actions"><button type="submit">Salvar</button><button className="secondary" type="button" onClick={cancel}>Cancelar</button></div>
      </fieldset>
    </form>
  </>;
}

function Detail({ record, busy, navigate }) {
  return <>
    <h1>Alerta #{record.id}</h1>
    <div className="panel narrow">
      <dl>{Object.entries(fields).map(([name, label]) => <React.Fragment key={name}><dt>{label}</dt><dd>{name === "severity" ? <Chip value={record[name]} /> : record[name]}</dd></React.Fragment>)}</dl>
      <div className="actions">
        <button disabled={busy} onClick={() => navigate({ mode: "edit", record })}>Editar</button>
        <button disabled={busy} className="danger" onClick={() => navigate({ mode: "delete", record })}>Excluir</button>
        <button disabled={busy} className="secondary" onClick={() => navigate({ mode: "dashboard" })}>Voltar</button>
      </div>
    </div>
  </>;
}

export function DeleteForm({ record, busy, remove, cancel }) {
  const [confirmed, setConfirmed] = useState(false);
  return <>
    <h1>Excluir alerta #{record.id}</h1>
    <form className="panel narrow" onSubmit={(event) => { event.preventDefault(); if (confirmed) remove(); }}>
      <p className="warning-box">Esta ação remove apenas o registro selecionado.</p>
      <p>{record.service} / {record.alert} · {record.host}</p>
      <fieldset disabled={busy}>
        <label className="check"><input type="checkbox" checked={confirmed} required onChange={(event) => setConfirmed(event.target.checked)} /> Confirmo a exclusão deste registro.</label>
        <div className="actions"><button type="submit" className="danger" disabled={!confirmed}>Excluir definitivamente</button><button type="button" className="secondary" onClick={cancel}>Cancelar</button></div>
      </fieldset>
    </form>
  </>;
}

function ImportForm({ busy, submit, cancel }) {
  const [content, setContent] = useState("");
  return <>
    <h1>Importar CSV</h1>
    <form className="panel narrow" onSubmit={(event) => { event.preventDefault(); submit(content); }}>
      <p>Cole uma exportação CSV com cabeçalho. Os registros são adicionados apenas se a validação de todo o lote for aprovada.</p>
      <fieldset disabled={busy}>
        <label>CSV<textarea required maxLength={200000} value={content} onChange={(event) => setContent(event.target.value)} placeholder="timestamp,service,alert,severity,host" /></label>
        <div className="actions"><button type="submit">Importar</button><button className="secondary" type="button" onClick={cancel}>Cancelar</button></div>
      </fieldset>
    </form>
  </>;
}

export default function App() {
  const [state, setState] = useState(null);
  const [screen, setScreen] = useState({ mode: "dashboard" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const dashboard = { mode: "dashboard" };

  async function load() {
    setBusy(true);
    setError("");
    try { setState(await request("/api/state")); }
    catch (failure) { setError(failure.message); }
    finally { setBusy(false); }
  }

  useEffect(() => { load(); }, []);

  function navigate(next) {
    setError("");
    setNotice("");
    setScreen(next);
  }

  async function open(id, mode) {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const data = await request(`/api/alerts/${id}`);
      setScreen({ mode, record: data.alert });
    } catch (failure) { setError(failure.message); }
    finally { setBusy(false); }
  }

  async function mutate(path, method, body, successMessage) {
    if (busy || !state) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await request(path, { method, body, token: state.csrf });
      setScreen(dashboard);
      setNotice(successMessage);
      try { setState(await request("/api/state")); }
      catch { setState(null); setError("Operação concluída, mas não foi possível atualizar o painel. Recarregue os dados."); }
    } catch (failure) { setError(failure.message); }
    finally { setBusy(false); }
  }

  const record = screen.record;

  return <>
    <nav><div>
      <strong>Alerta Triagem · NOC</strong>
      <button className="nav-link" disabled={busy} onClick={() => navigate(dashboard)}>Painel</button>
      <button className="nav-link" disabled={busy || !state} onClick={() => navigate({ mode: "new" })}>Novo alerta</button>
      <button className="nav-link" disabled={busy || !state} onClick={() => navigate({ mode: "import" })}>Importar CSV</button>
      <a href="/report" target="_blank" rel="noreferrer">Relatório</a>
    </div></nav>
    <main aria-busy={busy}>
      {notice && <p className="success-box" role="status">{notice}</p>}
      {error && <p className="error-box" role="alert">{error}</p>}
      {!state ? <section className="panel"><h1>Carregando painel</h1><p>Buscando registros no banco local.</p><button disabled={busy} onClick={load}>Tentar novamente</button></section>
        : screen.mode === "dashboard" ? <Dashboard state={state} busy={busy} navigate={navigate} open={open} loadSample={() => mutate("/api/sample", "POST", {}, "Exemplo carregado.")} />
          : screen.mode === "new" || screen.mode === "edit" ? <AlertForm key={record?.id || "new"} record={record} busy={busy} cancel={() => navigate(dashboard)}
            save={(values) => mutate(record ? `/api/alerts/${record.id}` : "/api/alerts", record ? "PUT" : "POST", values, record ? "Alerta atualizado." : "Alerta cadastrado.")} />
            : screen.mode === "detail" ? <Detail record={record} busy={busy} navigate={navigate} />
              : screen.mode === "delete" ? <DeleteForm record={record} busy={busy} cancel={() => navigate({ mode: "detail", record })}
                remove={() => mutate(`/api/alerts/${record.id}`, "DELETE", { confirm: true }, "Alerta excluído.")} />
                : <ImportForm busy={busy} cancel={() => navigate(dashboard)} submit={(csv) => mutate("/api/import", "POST", { csv }, "Registros importados.")} />}
    </main>
  </>;
}
