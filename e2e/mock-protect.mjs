// Self-signed HTTPS + WSS mock UniFi Protect Integration API v1 server for Playwright UAT.
// Supports:
//   - REST device discovery (/meta/info, /cameras, /sensors)
//   - POST /__control/add-devices to simulate adding new hardware mid-test
//   - RFC 6455 WSS /proxy/protect/integration/v1/subscribe/events
//   - POST /__control/emit-event to push a live Protect event to connected WSS clients

import https from 'node:https';
import crypto from 'node:crypto';
import fs from 'node:fs';

const port = Number(process.env.MOCK_PROTECT_PORT || 19443);
const apiKey = process.env.MOCK_PROTECT_API_KEY || 'test-protect-api-key-123';
const certFile = process.env.MOCK_PROTECT_CERT;
const keyFile = process.env.MOCK_PROTECT_KEY;

if (!certFile || !keyFile) {
  console.error('MOCK_PROTECT_CERT and MOCK_PROTECT_KEY are required');
  process.exit(1);
}

const cameras = [
  {
    id: 'cam-living',
    name: 'Living Room',
    type: 'UVC G6 Instant',
    state: 'CONNECTED',
    isMicEnabled: true,
    smartDetectSettings: { objectTypes: ['person', 'face'] },
    featureFlags: { hasMic: true },
  },
  {
    id: 'cam-kitchen',
    name: 'Kitchen',
    type: 'UVC G6 Turret',
    state: 'CONNECTED',
    isMicEnabled: true,
    smartDetectSettings: { objectTypes: ['person', 'face'] },
    featureFlags: { hasMic: true },
  },
  {
    id: 'cam-garage',
    name: 'Garage Offline',
    type: 'UVC G4 Doorbell Pro',
    state: 'DISCONNECTED',
    isMicEnabled: false,
    smartDetectSettings: { objectTypes: ['person'] },
    featureFlags: { hasMic: true },
  },
];

const sensors = [
  {
    id: 'sen-hall',
    name: 'Hallway Motion',
    type: 'USL-Motion-US',
    state: 'CONNECTED',
    featureFlags: { motion: { channelCount: 2 } },
  },
  {
    id: 'sen-door',
    name: 'Front Door Entry',
    type: 'USL-Entry-US',
    state: 'CONNECTED',
    featureFlags: { open: { channelCount: 1 } },
  },
];

/** @type {Set<import('node:stream').Duplex>} */
const wsClients = new Set();
let eventSeq = 1;

function encodeWSFrame(opcode, payloadBuf) {
  const len = payloadBuf.length;
  let header;
  if (len < 126) {
    header = Buffer.from([0x80 | opcode, len]);
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x80 | opcode;
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x80 | opcode;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payloadBuf]);
}

function sendWSText(sock, obj) {
  const frame = encodeWSFrame(0x1, Buffer.from(JSON.stringify(obj), 'utf8'));
  try {
    sock.write(frame);
  } catch {
    wsClients.delete(sock);
  }
}

function handleWSClientFrames(sock) {
  let buf = Buffer.alloc(0);
  sock.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    while (buf.length >= 2) {
      const opcode = buf[0] & 0x0f;
      const masked = (buf[1] & 0x80) !== 0;
      let payloadLen = buf[1] & 0x7f;
      let offset = 2;
      if (payloadLen === 126) {
        if (buf.length < 4) return;
        payloadLen = buf.readUInt16BE(2);
        offset = 4;
      } else if (payloadLen === 127) {
        if (buf.length < 10) return;
        payloadLen = Number(buf.readBigUInt64BE(2));
        offset = 10;
      }
      const maskLen = masked ? 4 : 0;
      if (buf.length < offset + maskLen + payloadLen) return;
      const mask = masked ? buf.subarray(offset, offset + 4) : null;
      const payload = Buffer.from(buf.subarray(offset + maskLen, offset + maskLen + payloadLen));
      if (mask) {
        for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4];
      }
      buf = buf.subarray(offset + maskLen + payloadLen);

      if (opcode === 0x8) {
        // Close
        try { sock.write(encodeWSFrame(0x8, Buffer.alloc(0))); } catch { /* ignore */ }
        sock.end();
        wsClients.delete(sock);
        return;
      }
      if (opcode === 0x9) {
        // Ping -> Pong
        try { sock.write(encodeWSFrame(0xA, payload)); } catch { /* ignore */ }
      }
    }
  });
  const cleanup = () => wsClients.delete(sock);
  sock.on('close', cleanup);
  sock.on('error', cleanup);
}

const server = https.createServer(
  {
    cert: fs.readFileSync(certFile),
    key: fs.readFileSync(keyFile),
  },
  (req, res) => {
    const url = req.url || '/';
    if (req.method === 'POST' && url === '/__control/add-devices') {
      if (!cameras.some((c) => c.id === 'cam-office')) {
        cameras.push({
          id: 'cam-office',
          name: 'Office New',
          type: 'UVC G6 Instant',
          state: 'CONNECTED',
          isMicEnabled: true,
          smartDetectSettings: { objectTypes: ['person', 'face'] },
          featureFlags: { hasMic: true },
        });
      }
      if (!sensors.some((s) => s.id === 'sen-laundry')) {
        sensors.push({
          id: 'sen-laundry',
          name: 'Laundry New',
          type: 'USL-Motion-US',
          state: 'CONNECTED',
          featureFlags: { motion: { channelCount: 2 } },
        });
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ cameras: cameras.length, sensors: sensors.length }));
      return;
    }

    if (req.method === 'POST' && url === '/__control/emit-event') {
      let body = '';
      req.on('data', (c) => { body += c; });
      req.on('end', () => {
        let opts = {};
        try { opts = body ? JSON.parse(body) : {}; } catch { opts = {}; }
        const ev = {
          type: 'add',
          item: {
            id: opts.id || `ws-ev-${eventSeq++}`,
            modelKey: 'event',
            type: opts.type || 'smartDetectZone',
            device: opts.device || 'cam-living',
            start: Date.now(),
            smartDetectTypes: opts.smartDetectTypes || ['person', 'face'],
          },
        };
        for (const sock of wsClients) {
          sendWSText(sock, ev);
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ sent: wsClients.size, id: ev.item.id }));
      });
      return;
    }

    if (req.headers['x-api-key'] !== apiKey) {
      res.writeHead(401, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'unauthorized' }));
      return;
    }

    res.setHeader('content-type', 'application/json');
    if (url === '/proxy/protect/integration/v1/meta/info') {
      res.writeHead(200);
      res.end(JSON.stringify({ applicationVersion: '7.4.119' }));
      return;
    }
    if (url === '/proxy/protect/integration/v1/cameras') {
      res.writeHead(200);
      res.end(JSON.stringify(cameras));
      return;
    }
    if (url === '/proxy/protect/integration/v1/sensors') {
      res.writeHead(200);
      res.end(JSON.stringify(sensors));
      return;
    }
    const rtspMatch = /^\/proxy\/protect\/integration\/v1\/cameras\/([^/]+)\/rtsps-stream$/.exec(url);
    if (rtspMatch && cameras.some((c) => c.id === decodeURIComponent(rtspMatch[1]))) {
      res.writeHead(200);
      res.end(JSON.stringify({
        high: 'rtsps://127.0.0.1:7441/mock-high-secret',
        medium: 'rtsps://127.0.0.1:7441/mock-med-secret',
        low: null,
        package: null,
      }));
      return;
    }
    res.writeHead(404);
    res.end(JSON.stringify({ error: 'not found' }));
  },
);

server.on('upgrade', (req, socket) => {
  const url = req.url || '/';
  if (url !== '/proxy/protect/integration/v1/subscribe/events' || req.headers['x-api-key'] !== apiKey) {
    socket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
    socket.destroy();
    return;
  }
  const key = req.headers['sec-websocket-key'];
  if (!key || typeof key !== 'string') {
    socket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
    socket.destroy();
    return;
  }
  const accept = crypto
    .createHash('sha1')
    .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
    .digest('base64');
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\n' +
    'Connection: Upgrade\r\n' +
    `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
  );
  wsClients.add(socket);
  handleWSClientFrames(socket);
});

server.listen(port, '127.0.0.1', () => {
  console.log(`mock protect (REST+WSS) listening on https://127.0.0.1:${port}`);
});

for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => {
    for (const sock of wsClients) sock.destroy();
    server.close(() => process.exit(0));
  });
}
