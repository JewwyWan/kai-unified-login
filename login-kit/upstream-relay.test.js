import assert from 'node:assert/strict';
import net from 'node:net';
import test from 'node:test';
import { createRelay, relayConfig } from './upstream-relay.js';

test('relayConfig validates addresses and ports', () => {
  assert.deepEqual(relayConfig({
    RELAY_LISTEN_HOST: '172.17.0.1',
    RELAY_LISTEN_PORT: '49152',
    RELAY_TARGET_HOST: '127.0.0.1',
    RELAY_TARGET_PORT: '3000',
  }), {
    listenHost: '172.17.0.1',
    listenPort: 49152,
    targetHost: '127.0.0.1',
    targetPort: 3000,
  });
  assert.throws(() => relayConfig({
    RELAY_LISTEN_HOST: 'not-an-ip',
    RELAY_LISTEN_PORT: '49152',
    RELAY_TARGET_HOST: '127.0.0.1',
    RELAY_TARGET_PORT: '3000',
  }));
});

test('relay forwards a TCP stream', async t => {
  const upstream = net.createServer(socket => socket.pipe(socket));
  await new Promise(resolve => upstream.listen(0, '127.0.0.1', resolve));
  t.after(() => upstream.close());

  const relay = createRelay({
    listenHost: '127.0.0.1',
    listenPort: 0,
    targetHost: '127.0.0.1',
    targetPort: upstream.address().port,
  });
  await new Promise(resolve => relay.listen(0, '127.0.0.1', resolve));
  t.after(() => relay.close());

  const response = await new Promise((resolve, reject) => {
    const socket = net.connect(relay.address().port, '127.0.0.1', () => socket.write('kai'));
    let value = '';
    socket.setEncoding('utf8');
    socket.on('data', chunk => {
      value += chunk;
      socket.end();
      resolve(value);
    });
    socket.on('error', reject);
  });
  assert.equal(response, 'kai');
});
