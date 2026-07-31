import net from 'node:net';
import { pathToFileURL } from 'node:url';

function port(value, name) {
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535) {
    throw new Error(`${name} must be an integer between 1 and 65535`);
  }
  return parsed;
}

export function relayConfig(env = process.env) {
  const listenHost = env.RELAY_LISTEN_HOST;
  const targetHost = env.RELAY_TARGET_HOST;
  if (!listenHost || !net.isIP(listenHost)) throw new Error('RELAY_LISTEN_HOST must be an IP address');
  if (!targetHost) throw new Error('RELAY_TARGET_HOST is required');
  return {
    listenHost,
    listenPort: port(env.RELAY_LISTEN_PORT, 'RELAY_LISTEN_PORT'),
    targetHost,
    targetPort: port(env.RELAY_TARGET_PORT, 'RELAY_TARGET_PORT'),
  };
}

export function createRelay(config) {
  return net.createServer(client => {
    const upstream = net.connect({ host: config.targetHost, port: config.targetPort });
    client.on('error', () => upstream.destroy());
    upstream.on('error', () => client.destroy());
    client.pipe(upstream).pipe(client);
  });
}

export function startRelay(config) {
  const server = createRelay(config);
  server.on('error', error => {
    console.error(`KAI upstream relay failed: ${error.code || 'UNKNOWN'}`);
    process.exitCode = 1;
  });
  server.listen(config.listenPort, config.listenHost, () => {
    console.log(`KAI upstream relay listening on ${config.listenHost}:${config.listenPort}`);
  });
  return server;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  startRelay(relayConfig());
}
