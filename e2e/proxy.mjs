// Lightweight same-origin reverse proxy for local/CI Playwright UAT.
// Mirrors production ingress topology:
//   - /kratos and /kratos/* (prefix stripped) -> Kratos Public (host-only cookies)
//   - everything else                         -> attest server
// Hydra intentionally runs on a separate origin (port 14444) so Chromium
// strictly enforces cross-origin Content-Security-Policy form-action rules.

import http from 'node:http';

const listenHost = process.env.PROXY_HOST || '127.0.0.1';
const listenPort = Number(process.env.PROXY_PORT || 18420);
const attestPort = Number(process.env.ATTEST_PORT || 18421);
const kratosPort = Number(process.env.KRATOS_PORT || 14433);

const server = http.createServer((req, res) => {
  const rawUrl = req.url || '/';
  const isKratos = rawUrl === '/kratos' || rawUrl.startsWith('/kratos/') || rawUrl.startsWith('/kratos?');
  const targetPort = isKratos ? kratosPort : attestPort;
  let targetPath = rawUrl;
  if (isKratos) {
    targetPath = rawUrl.slice('/kratos'.length) || '/';
    if (!targetPath.startsWith('/')) targetPath = '/' + targetPath;
  }

  const headers = { ...req.headers };
  headers['x-forwarded-host'] = req.headers.host || `${listenHost}:${listenPort}`;
  headers['x-forwarded-proto'] = 'http';
  headers['x-forwarded-port'] = String(listenPort);

  const proxyReq = http.request(
    {
      hostname: '127.0.0.1',
      port: targetPort,
      path: targetPath,
      method: req.method,
      headers,
    },
    (proxyRes) => {
      res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
      proxyRes.pipe(res);
    },
  );

  proxyReq.on('error', (err) => {
    res.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' });
    res.end(`proxy upstream error: ${err.message}\n`);
  });

  req.pipe(proxyReq);
});

server.listen(listenPort, listenHost, () => {
  console.log(`uat proxy listening on http://${listenHost}:${listenPort} (attest=${attestPort}, kratos=${kratosPort})`);
});

for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => {
    server.close(() => process.exit(0));
  });
}
