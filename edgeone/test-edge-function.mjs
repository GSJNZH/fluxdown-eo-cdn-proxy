// 本地模拟 EdgeOne 边缘函数运行时，验证 edge-function.js 的逻辑
// 运行：node test-proxy.mjs（Node 18+，自带 Web Crypto / fetch / Request / Response）
import assert from 'node:assert/strict';

const SECRET = 'unit-test-secret';
const PROXY_HOST = 'eo-proxy.example.com';

// ---- 模拟 EO 边缘函数全局 ----
globalThis.env = { PROXY_SECRET: SECRET };
let listener = null;
globalThis.addEventListener = (type, fn) => {
  if (type !== 'fetch') throw new Error('only fetch event is supported');
  listener = fn;
};

const upstreamRequests = [];
globalThis.fetch = async (input, init = {}) => {
  const url = typeof input === 'string' ? input : input.url;
  upstreamRequests.push({
    url,
    method: init.method,
    headers: init.headers,
    timeout: init.eo && init.eo.timeoutSetting,
  });
  const method = init.method || 'GET';
  return new Response(method === 'HEAD' ? null : 'upstream-body', {
    status: 206,
    headers: {
      'content-range': 'bytes 0-12/13',
      'cache-control': 'public, max-age=315360000',
      'expires': 'Fri, 19 Dec 2036 06:26:32 GMT',
      'server': 'Apache',
      'etag': '"abc123"',
    },
  });
};

// 加载函数文件：顶层 addEventListener 会被调用，注册 listener
await import(new URL('./edge-function.js', import.meta.url).href);
assert.ok(listener, 'fetch listener should be registered');

async function dispatch(url, { method = 'GET', headers = {} } = {}) {
  let result;
  const request = new Request(url, { method, headers });
  listener({
    request,
    respondWith(promise) {
      result = promise;
    },
  });
  return result;
}

function b64url(str) {
  return Buffer.from(str, 'utf8').toString('base64url');
}

async function sign(payloadB64, secret = SECRET) {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payloadB64));
  return Buffer.from(sig).toString('hex');
}

async function makeToken(payload, secret = SECRET) {
  const payloadB64 = b64url(JSON.stringify(payload));
  return `${payloadB64}.${await sign(payloadB64, secret)}`;
}

const fresh = () => ({ jti: 'abc', exp: Math.floor(Date.now() / 1000) + 300 });

// 1. 无 token → 401
let res = await dispatch(`https://${PROXY_HOST}/dl-abc123.example-cdn.com/download/?fid=1`);
assert.equal(res.status, 401);

// 2. 签名错误 → 403
res = await dispatch(`https://${PROXY_HOST}/dl-abc123.example-cdn.com/download/?fid=1&token=${b64url(JSON.stringify(fresh()))}.${'0'.repeat(64)}`);
assert.equal(res.status, 403);
assert.equal(await res.text(), 'Invalid signature');

// 3. 过期 → 403
const expired = await makeToken({ jti: 'old', exp: Math.floor(Date.now() / 1000) - 10 });
res = await dispatch(`https://${PROXY_HOST}/dl-abc123.example-cdn.com/download/?fid=1&token=${expired}`);
assert.equal(res.status, 403);
assert.equal(await res.text(), 'Token expired');

// 4. 非法/内网目标域名 → 403（公网其他域名现在是允许的）
const tok = await makeToken(fresh());
for (const badHost of ['localhost', 'foo.local', '127.0.0.1', 'printer.lan', 'bad_host.com']) {
  res = await dispatch(`https://${PROXY_HOST}/${badHost}/download/?fid=1&token=${tok}`);
  assert.equal(res.status, 403, `${badHost} should be rejected`);
}
res = await dispatch(`https://${PROXY_HOST}/foo.local/download/?fid=1&token=${tok}`);
assert.equal(await res.text(), 'Target host not allowed');

// 5. 合法 GET：动态域名 + 删除 token + 保留 fid/sign + Range 透传 + 超时配置
upstreamRequests.length = 0;
res = await dispatch(
  `https://${PROXY_HOST}/dl-abc123.example-cdn.com/download/?fid=1&sign=abc&token=${tok}`,
  { headers: { range: 'bytes=0-', 'user-agent': 'probe/1.0' } }
);
assert.equal(res.status, 206);
assert.equal(await res.text(), 'upstream-body');
assert.equal(upstreamRequests.length, 1);
const up = upstreamRequests[0];
assert.equal(up.url, 'https://dl-abc123.example-cdn.com/download/?fid=1&sign=abc');
assert.equal(up.timeout.readTimeout, 300000);
assert.equal(up.timeout.writeTimeout, 300000);
assert.equal(up.headers.range, 'bytes=0-');
assert.equal(up.headers['user-agent'], 'probe/1.0');
assert.equal(up.headers.host, undefined, 'Host must not be copied from proxy request');
// 响应头：强制 no-store 并去掉源站特征头，保留 ETag 供续传
assert.equal(res.headers.get('cache-control'), 'private, no-store');
assert.equal(res.headers.get('expires'), null);
assert.equal(res.headers.get('server'), null);
assert.equal(res.headers.get('etag'), '"abc123"');
assert.equal(res.headers.get('content-range'), 'bytes 0-12/13');

// 6. 任意公网 https 域名也可代理（动态域名）
res = await dispatch(`https://${PROXY_HOST}/dl-x9y8.example-cdn.com/download/?fid=2&token=${tok}`);
assert.equal(res.status, 206);
assert.equal(upstreamRequests[1].url, 'https://dl-x9y8.example-cdn.com/download/?fid=2');

res = await dispatch(`https://${PROXY_HOST}/cdn.example.com/files/a%20b.zip?x=1&token=${tok}`);
assert.equal(res.status, 206);
assert.equal(upstreamRequests[2].url, 'https://cdn.example.com/files/a%20b.zip?x=1');

// 6b. 配置 ALLOWED_HOSTS 时按后缀白名单收紧
globalThis.env = { PROXY_SECRET: SECRET, ALLOWED_HOSTS: 'example-cdn.com, example.org' };
res = await dispatch(`https://${PROXY_HOST}/cdn.example.com/file.zip?token=${tok}`);
assert.equal(res.status, 403);
res = await dispatch(`https://${PROXY_HOST}/sub.example.org/file.zip?token=${tok}`);
assert.equal(res.status, 206);
globalThis.env = { PROXY_SECRET: SECRET };

// 7. HEAD：不崩，正常转发
upstreamRequests.length = 0;
res = await dispatch(
  `https://${PROXY_HOST}/dl-abc123.example-cdn.com/download/?fid=1&token=${tok}`,
  { method: 'HEAD' }
);
assert.equal(res.status, 206);
assert.equal(res.body, null);
assert.equal(upstreamRequests[0].method, 'HEAD');

// 8. 环境变量缺失 → 500 ENV_MISSING（隔离“读环境变量”环节）
const saved = globalThis.env;
globalThis.env = {};
res = await dispatch(`https://${PROXY_HOST}/dl-abc123.example-cdn.com/download/?fid=1&token=${tok}`);
assert.equal(res.status, 500);
assert.match(await res.text(), /ENV_MISSING/);
globalThis.env = saved;

// 9. 回源抛异常 → 502 UPSTREAM_ERROR（隔离“fetch 回源”环节）
const realFetch = globalThis.fetch;
globalThis.fetch = async () => { throw new Error('connect timeout'); };
res = await dispatch(`https://${PROXY_HOST}/dl-abc123.example-cdn.com/download/?fid=1&token=${tok}`);
assert.equal(res.status, 502);
assert.match(await res.text(), /UPSTREAM_ERROR/);
globalThis.fetch = realFetch;

console.log('All 9 cases passed.');
