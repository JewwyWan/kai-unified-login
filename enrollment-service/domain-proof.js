import { timingSafeEqual } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { request as httpsRequest } from 'node:https';
import { checkServerIdentity } from 'node:tls';
import {
  domainVerificationPath,
  domainVerificationToken,
  requirePublicDnsAddresses,
} from './lib.js';

export function proofRequestOptions(hostname, proofPath, address, family, timeout) {
  return {
    protocol: 'https:',
    hostname: address,
    family,
    port: 443,
    method: 'GET',
    path: proofPath,
    servername: hostname,
    checkServerIdentity: (_servername, cert) => checkServerIdentity(hostname, cert),
    headers: {
      Host: hostname,
      Accept: 'text/plain',
      'User-Agent': 'KAI-Enrollment-Domain-Proof/1.0',
    },
    timeout,
  };
}

export function fetchProofFromAddress(
  hostname,
  proofPath,
  address,
  family,
  { request = httpsRequest, timeout = 10_000 } = {},
) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (callback, value) => {
      if (settled) return;
      settled = true;
      callback(value);
    };
    const outgoing = request(
      proofRequestOptions(hostname, proofPath, address, family, timeout),
      response => {
        const chunks = [];
        let size = 0;
        response.on('data', chunk => {
          if (settled) return;
          size += chunk.length;
          if (size > 512) {
            const error = new Error('域名证明响应过大');
            finish(reject, error);
            outgoing.destroy(error);
          } else {
            chunks.push(chunk);
          }
        });
        response.on('end', () => {
          if (response.statusCode !== 200) {
            finish(reject, new Error(`域名证明返回 HTTP ${response.statusCode || 0}`));
            return;
          }
          finish(resolve, Buffer.concat(chunks).toString('utf8').trim());
        });
        response.on('error', error => finish(reject, error));
      },
    );
    outgoing.on('timeout', () => outgoing.destroy(new Error('域名证明请求超时')));
    outgoing.on('error', error => finish(reject, error));
    outgoing.end();
  });
}

export async function verifyDomainControl(
  row,
  key,
  {
    lookupFn = lookup,
    fetchProof = fetchProofFromAddress,
    timeout = 10_000,
  } = {},
) {
  const origin = new URL(row.app_origin);
  const addresses = requirePublicDnsAddresses(
    await lookupFn(origin.hostname, { all: true, verbatim: true }),
  );
  const expected = domainVerificationToken(key, row);
  const proofPath = domainVerificationPath(row.id);
  const failures = [];
  for (const item of addresses.slice(0, 8)) {
    try {
      const actual = await fetchProof(
        origin.hostname,
        proofPath,
        item.address,
        item.family,
        { timeout },
      );
      const left = Buffer.from(expected);
      const right = Buffer.from(actual);
      if (left.length === right.length && timingSafeEqual(left, right)) return;
      failures.push('证明内容不匹配');
    } catch (error) {
      failures.push(String(error?.message || '请求失败'));
    }
  }
  throw new Error(`域名控制验证失败：${failures[0] || '无法读取证明'}`);
}
