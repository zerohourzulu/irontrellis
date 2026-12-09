import { createServer } from "node:http";

/** Serves a fake Rekor v2 log on 127.0.0.1 (and a 404 everywhere else, as a server without the v2 API answers). */
const serve = async (t, log) => {
  const server = createServer(async (req, res) => {
    let body = "";
    for await (const chunk of req) body += chunk;
    const answer = await log.fetch(`http://x${req.url}`, { method: req.method, body });
    // Tiles are binary: send their bytes as they are.
    const binary = req.url.startsWith("/api/v2/tile/") && typeof answer.arrayBuffer === "function";
    res.writeHead(answer.status, { "content-type": binary ? "application/octet-stream" : "application/json", ...Object.fromEntries(answer.headers ?? []) });
    res.end(binary ? Buffer.from(await answer.arrayBuffer()) : await answer.text());
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  t.after(() => server.close());
  return `http://127.0.0.1:${server.address().port}`;
};
const pemOf = (log) => log.publicKey.export({ type: "spki", format: "pem" });

export { serve, pemOf };
