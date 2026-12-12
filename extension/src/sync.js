// Talks to the sync server for the background worker and the end-to-end test. The core's
// flows decide every request and read every answer (design.md §4.1); this file only sends them.

export async function apiCall(server, token, method, path, body) {
  const res = await fetch(server.replace(/\/+$/, "") + path, {
    method,
    headers: { ...(token ? { authorization: `Bearer ${token}` } : {}), ...(body ? { "content-type": "application/json" } : {}) },
    body,
  });
  return { status: res.status, text: await res.text() };
}

/**
 * Runs a core flow: sends each request it names and hands it the answer, until it names
 * none. `next(status, body)` is the flow's `next`. It throws the server's error code, or
 * "server error <status>", when the server refuses a request.
 */
export async function drive(server, token, next) {
  let req = next();
  while (req) {
    const { method, path, body } = JSON.parse(req);
    const r = await apiCall(server, token, method, path, body ?? undefined);
    req = next(r.status, r.text);
  }
}
