import test from "node:test";
import assert from "node:assert/strict";
import { filterAlerts, formatTimestamp, request } from "./api.js";

test("GET usa credenciais de mesma origem sem enviar token", async () => {
  const data = await request("/api/state", {}, async (path, options) => {
    assert.equal(path, "/api/state");
    assert.equal(options.method, "GET");
    assert.equal(options.credentials, "same-origin");
    assert.equal(options.headers["X-CSRF-Token"], undefined);
    assert.equal(options.body, undefined);
    return { ok: true, json: async () => ({ alerts: [] }) };
  });
  assert.deepEqual(data, { alerts: [] });
});

test("mutações enviam JSON e token CSRF", async () => {
  await request("/api/alerts/1", { method: "DELETE", token: "sample", body: { confirm: true } }, async (path, options) => {
    assert.equal(path, "/api/alerts/1");
    assert.equal(options.method, "DELETE");
    assert.equal(options.headers["Content-Type"], "application/json");
    assert.equal(options.headers["X-CSRF-Token"], "sample");
    assert.deepEqual(JSON.parse(options.body), { confirm: true });
    return { ok: true, json: async () => ({ deleted: true }) };
  });
});

test("rotas de escrita sem token são bloqueadas antes da conexão", async () => {
  await assert.rejects(request("/api/alerts", { method: "POST" }, () => {
    throw new Error("não deveria conectar");
  }), /Token de sessão ausente/);
});

test("erros JSON do servidor são apresentados", async () => {
  await assert.rejects(request("/api/state", {}, async () => ({
    ok: false, json: async () => ({ error: "Registro inválido." }),
  })), /Registro inválido/);
});

test("respostas não JSON são detectadas", async () => {
  await assert.rejects(request("/api/state", {}, async () => ({
    ok: true, json: async () => { throw new SyntaxError("JSON inválido"); },
  })), /resposta inválida/);
});

test("busca e severidade são filtros combináveis", () => {
  const alerts = [
    { id: 1, service: "API", alert: "Timeout", severity: "critical", host: "host-1" },
    { id: 2, service: "Pagamento", alert: "HighLatency", severity: "warning", host: "host-2" },
  ];
  assert.deepEqual(filterAlerts(alerts, " api ", "critical"), [alerts[0]]);
  assert.deepEqual(filterAlerts(alerts, "2", ""), [alerts[1]]);
  assert.deepEqual(filterAlerts(alerts, "API", "warning"), []);
  assert.equal(formatTimestamp("2026-12-27T13:00:00Z"), "2026-12-27 13:00:00 UTC");
});
