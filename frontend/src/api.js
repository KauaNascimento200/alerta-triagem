export async function request(path, { method = "GET", body, token } = {}, fetcher = fetch) {
  const headers = { Accept: "application/json" };
  const options = { method, headers, credentials: "same-origin" };
  if (method !== "GET") {
    if (!token) throw new Error("Token de sessão ausente. Recarregue o painel.");
    headers["Content-Type"] = "application/json";
    headers["X-CSRF-Token"] = token;
    options.body = JSON.stringify(body ?? {});
  }

  const response = await fetcher(path, options);
  let data;
  try {
    data = await response.json();
  } catch {
    throw new Error("O servidor enviou uma resposta inválida.");
  }

  if (!response.ok) {
    throw new Error(typeof data?.error === "string" ? data.error : "Não foi possível concluir a operação.");
  }
  return data;
}

export function filterAlerts(alerts, query, severity) {
  const term = query.trim().toLocaleLowerCase("pt-BR");
  return alerts.filter((item) => {
    const matchesSeverity = !severity || item.severity === severity;
    const matchesQuery = !term || [String(item.id), item.service, item.alert, item.host]
      .some((value) => value.toLocaleLowerCase("pt-BR").includes(term));
    return matchesSeverity && matchesQuery;
  });
}

export function formatTimestamp(value) {
  return value.replace("T", " ").replace(/Z$/, " UTC");
}
