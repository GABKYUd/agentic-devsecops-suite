// Bounded host-only HTTP transport. Endpoint configuration is trusted operator
// input, never a value supplied by a token, model or network response.
import https from 'node:https';
import http from 'node:http';
import { TextDecoder } from 'node:util';

export function configuredUrl(value, { localHttp = false } = {}) {
  if (typeof value !== 'string' || value.length > 2048) throw new Error('INVALID_ENDPOINT');
  const url = new URL(value);
  if (url.username || url.password || url.search || url.hash ||
      !(url.href === value || url.href === value + '/') ||
      !(url.protocol === 'https:' || localHttp && url.protocol === 'http:' && url.hostname === '127.0.0.1'))
    throw new Error('INVALID_ENDPOINT');
  return url;
}

export function parseJsonStrict(bytes) {
  const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  const value = JSON.parse(text);
  // JSON.parse validates syntax; explicitly reject repeated names within each
  // object (including differently escaped equivalent names).
  const stack = [];
  for (const match of text.matchAll(/"(?:[^"\\]|\\.)*"|[{}\[\]]/gs)) {
    const part = match[0];
    if (part === '{') stack.push(new Set());
    else if (part === '[') stack.push(null);
    else if (part === '}' || part === ']') stack.pop();
    else if (/^\s*:/.test(text.slice(match.index + part.length))) {
      const keys = stack.at(-1), key = JSON.parse(part);
      if (!keys || keys.has(key)) throw new Error('INVALID_JSON_RESPONSE');
      keys.add(key);
    }
  }
  return value;
}

export function requestJson(endpoint, { method = 'GET', headers = {}, body, ca, localHttp = false,
  timeoutMs = 5000, maxResponse = 128 * 1024 } = {}) {
  const url = configuredUrl(endpoint, { localHttp });
  if (!['GET', 'POST'].includes(method) ||
      !Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 60_000 ||
      !Number.isSafeInteger(maxResponse) || maxResponse < 1 || maxResponse > 512 * 1024 ||
      body !== undefined && (typeof body !== 'string' || Buffer.byteLength(body) > 128 * 1024) ||
      method === 'GET' && body !== undefined) return Promise.reject(new Error('INVALID_REQUEST'));
  const transport = url.protocol === 'https:' ? https : http;
  return new Promise((resolve, reject) => {
    let timer;
    const fail = () => { clearTimeout(timer); reject(new Error('INTEGRATION_REQUEST_FAILED')); };
    const req = transport.request(url, {
      method, agent: false, ...(url.protocol === 'https:' ? { rejectUnauthorized: true, minVersion: 'TLSv1.2', ...(ca ? { ca } : {}) } : {}),
      headers: { Accept: 'application/json', ...headers, ...(body !== undefined ? { 'Content-Length': Buffer.byteLength(body) } : {}) }
    }, res => {
      // Never follow redirects or expose error/response bodies.
      if (res.statusCode !== 200 && res.statusCode !== 201 && res.statusCode !== 202 ||
          !/^application\/json(?:\s*;|$)/i.test(res.headers['content-type'] || '')) {
        res.destroy(); req.destroy(); fail(); return;
      }
      let size = 0;
      const chunks = [];
      res.on('data', chunk => {
        size += chunk.length;
        if (size > maxResponse) { res.destroy(); req.destroy(); fail(); } else chunks.push(chunk);
      });
      res.on('error', fail);
      res.on('aborted', fail);
      res.on('end', () => {
        clearTimeout(timer);
        try { resolve(parseJsonStrict(Buffer.concat(chunks))); } catch { fail(); }
      });
    });
    req.on('error', fail);
    timer = setTimeout(() => { req.destroy(); fail(); }, timeoutMs);
    req.end(body);
  });
}
