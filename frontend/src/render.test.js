import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import test from "node:test";
import assert from "node:assert/strict";
import { Dashboard, AlertForm, DeleteForm } from "../.preview-render/App.js";

const record = {
  id: 3, timestamp: "2026-12-27T13:00:00Z", service: "api",
  alert: "<script>alert('x')</script>", severity: "critical", host: "api-01",
};

test("dashboard React exibe dados, métricas e ações de CRUD escapando conteúdo", () => {
  const state = {
    alerts: [record],
    summary: {
      alert_records: 1, incident_groups: 1, affected_hosts: 1,
      affected_services: 1, severity_groups: { critical: 1 },
      window_minutes: 10,
      incidents: [{ service: "api", alert: record.alert, highest_severity: "critical",
        first_seen: record.timestamp, last_seen: record.timestamp, records: 1, hosts: [record.host] }],
    },
  };
  const html = renderToStaticMarkup(React.createElement(Dashboard, { state, busy: false }));
  assert.match(html, /Registros de alerta/);
  assert.match(html, /Grupos de incidentes/);
  assert.match(html, /Novo alerta/);
  assert.match(html, /Editar/);
  assert.match(html, /Excluir/);
  assert.match(html, /&lt;script&gt;/);
  assert.doesNotMatch(html, /<script>/);
});

test("formulário React de edição apresenta valores do registro", () => {
  const html = renderToStaticMarkup(React.createElement(AlertForm, { record, busy: false }));
  assert.match(html, /Editar alerta/);
  assert.match(html, /value="api-01"/);
  assert.match(html, /value="critical" selected=""/);
  assert.doesNotMatch(html, /<script>/);
});

test("confirmação de exclusão inicia desmarcada e bloqueia botão", () => {
  const html = renderToStaticMarkup(React.createElement(DeleteForm, { record, busy: false }));
  assert.match(html, /Excluir alerta #3/);
  assert.match(html, /type="checkbox"/);
  assert.doesNotMatch(html, /checked=""/);
  assert.match(html, /type="submit"[^>]*disabled=""/);
});
