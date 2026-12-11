// Sync loop shared by the extension and the end-to-end test. `client` is a WasmClient;
// `http(method, path, body)` resolves to {status, text}. Mirrors Client::sync in the core.

export async function apiCall(server, token, method, path, body) {
  const res = await fetch(server.replace(/\/+$/, "") + path, {
    method,
    headers: { ...(token ? { authorization: `Bearer ${token}` } : {}), ...(body ? { "content-type": "application/json" } : {}) },
    body,
  });
  return { status: res.status, text: await res.text() };
}

/** Throws Error(code) for non-2xx so callers can show the server's error code (never values). */
export async function apiJson(server, token, method, path, body) {
  const r = await apiCall(server, token, method, path, body);
  let data = null;
  try {
    data = JSON.parse(r.text);
  } catch {}
  if (r.status >= 400) throw new Error(data?.error || `server error ${r.status}`);
  return data;
}

export async function sync(client, http) {
  const pull = async () => {
    const r = await http("GET", `/v1/sync?since=${client.cursor()}`);
    if (r.status !== 200) throw new Error(`sync failed: ${r.status}`);
    return client.applyPull(r.text);
  };
  const warnings = [...(await pull())];
  for (let pass = 0; pass < 2; pass++) {
    for (const op of JSON.parse(client.pushOps())) {
      const r = await http(op.method, `/v1/items/${op.id}`, op.body);
      if (r.status === 200) client.ackPush(op.id, JSON.parse(r.text).rev);
      else if (r.status === 409) client.resolveConflict(op.id, JSON.stringify(JSON.parse(r.text).current));
      else throw new Error(`push failed: ${r.status}`);
    }
  }
  warnings.push(...(await pull()));
  return warnings;
}
