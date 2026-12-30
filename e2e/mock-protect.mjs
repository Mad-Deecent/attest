// Self-signed HTTPS mock UniFi Protect Integration API v1 server for Playwright UAT.
// Supports initial device discovery plus POST /__control/add-devices to simulate
// adding new hardware mid-test for auto-discovery verification.

import https from 'node:https';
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
    res.writeHead(404);
    res.end(JSON.stringify({ error: 'not found' }));
  },
);

server.listen(port, '127.0.0.1', () => {
  console.log(`mock protect listening on https://127.0.0.1:${port}`);
});

for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => server.close(() => process.exit(0)));
}
