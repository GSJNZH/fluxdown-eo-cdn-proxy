// 本地模拟 EdgeOne 边缘函数运行时，验证 edge-function.js 的逻辑
// 运行：node edgeone/test-edge-function.mjs（Node 18+，自带 Web Crypto / fetch / Request / Response）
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

const nowSec = () => Math.floor(Date.now() / 1000);

async function makeTokenForPayload(payload, secret = SECRET) {
  const payloadB64 = b64url(JSON.stringify(payload));
  return `${payloadB64}.${await sign(payloadB64, secret)}`;
}

// 为原始目标 URL 生成带 h/p 绑定的合法 token
async function tokenFor(targetUrl, overrides = {}) {
  const u = new URL(targetUrl);
  return makeTokenForPayload({
    jti: 'abc',
    exp: nowSec() + 300,
    h: u.hostname.toLowerCase(),
    p: u.pathname || '/',
    ...overrides,
  });
}

// 1. 无 token → 401
let res = await dispatch(`https://${PROXY_HOST}/dl-abc123.example-cdn.com/download/?fid=1`);
assert.equal(res.status, 401);

// 2. 签名错误 → 403
const targetA = 'https://dl-abc123.example-cdn.com/download/?fid=1';
const validA = await tokenFor(targetA);
res = await dispatch(`https://${PROXY_HOST}/dl-abc123.example-cdn.com/download/?fid=1&token=${validA.replace(/.$/, (c) => (c === '0' ? '1' : '0'))}`);
assert.equal(res.status, 403);
assert.equal(await res.text(), 'Invalid signature');

// 3. 过期 → 403
const expired = await tokenFor(targetA, { exp: nowSec() - 10 });
res = await dispatch(`https://${PROXY_HOST}/dl-abc123.example-cdn.com/download/?fid=1&token=${expired}`);
assert.equal(res.status, 403);
assert.equal(await res.text(), 'Token expired');

// 4. 旧格式 token（没有 h/p 绑定）→ 403 Malformed payload
const legacy = await makeTokenForPayload({ jti: 'old', exp: nowSec() + 300 });
res = await dispatch(`https://${PROXY_HOST}/dl-abc123.example-cdn.com/download/?fid=1&token=${legacy}`);
assert.equal(res.status, 403);
assert.equal(await res.text(), 'Malformed payload');

// 5. token 绑定目标主机和路径：换主机或换路径 → 403 Token target mismatch
const targetOther = 'https://evil.example.org/download/?fid=1';
const tokOther = await tokenFor(targetOther);
res = await dispatch(`https://${PROXY_HOST}/evil.example.org/download/?fid=1&token=${tokOther}`);
assert.equal(res.status, 206, '绑定目标本身的 token 应可用');

const tokA = await tokenFor(targetA);
res = await dispatch(`https://${PROXY_HOST}/other.example.org/download/?fid=1&token=${tokA}`);
assert.equal(res.status, 403);
assert.equal(await res.text(), 'Token target mismatch');

res = await dispatch(`https://${PROXY_HOST}/dl-abc123.example-cdn.com/other-path/?fid=1&token=${tokA}`);
assert.equal(res.status, 403);
assert.equal(await res.text(), 'Token target mismatch');

// 6. 非法/内网目标域名 → 403（公网其他域名允许）
for (const badHost of ['localhost', 'foo.local', '127.0.0.1', 'printer.lan', 'bad_host.com']) {
  res = await dispatch(`https://${PROXY_HOST}/${badHost}/download/?fid=1&token=${validA}`);
  assert.equal(res.status, 403, `${badHost} should be rejected`);
  assert.equal(await res.text(), 'Target host not allowed');
}

// 7. 合法 GET：动态域名 + 原文删除 token + 保留查询编码（%20、flag） + Range 透传 + 超时配置
upstreamRequests.length = 0;
const rawTarget = 'https://dl-abc123.example-cdn.com/download/?fid=1&sign=a%20b&flag';
const rawToken = await tokenFor(rawTarget);
res = await dispatch(
  `https://${PROXY_HOST}/dl-abc123.example-cdn.com/download/?fid=1&sign=a%20b&flag&token=${rawToken}`,
  { headers: { range: 'bytes=0-', 'user-agent': 'probe/1.0' } }
);
assert.equal(res.status, 206);
assert.equal(await res.text(), 'upstream-body');
assert.equal(upstreamRequests.length, 1);
const up = upstreamRequests[0];
assert.equal(up.url, rawTarget, '查询串必须按原始编码转发（%20 不能变成 +，flag 不能补 =）');
assert.equal(up.timeout.connectTimeout, 5000);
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

// 8. 任意公网 https 域名也可代理（动态域名）
const targetB = 'https://dl-x9y8.example-cdn.com/download/?fid=2';
const tokB = await tokenFor(targetB);
res = await dispatch(`https://${PROXY_HOST}/dl-x9y8.example-cdn.com/download/?fid=2&token=${tokB}`);
assert.equal(res.status, 206);
assert.equal(upstreamRequests[1].url, targetB);

// 9. 配置 ALLOWED_HOSTS 时按后缀白名单收紧
globalThis.env = { PROXY_SECRET: SECRET, ALLOWED_HOSTS: 'example-cdn.com, example.org' };
const blockedTarget = 'https://cdn.example.com/file.zip';
const blockedTok = await tokenFor(blockedTarget);
res = await dispatch(`https://${PROXY_HOST}/cdn.example.com/file.zip?token=${blockedTok}`);
assert.equal(res.status, 403);
assert.equal(await res.text(), 'Target host not allowed');

const allowedTarget = 'https://sub.example.org/file.zip';
const allowedTok = await tokenFor(allowedTarget);
res = await dispatch(`https://${PROXY_HOST}/sub.example.org/file.zip?token=${allowedTok}`);
assert.equal(res.status, 206);

// 9b. ALLOWED_HOSTS = '*' 表示放行任意合规公网域名（但仍拒绝内网/IP）
globalThis.env = { PROXY_SECRET: SECRET, ALLOWED_HOSTS: '*' };
const wildcardTarget = 'https://files.example.net/path/a.bin?x=1';
const wildcardTok = await tokenFor(wildcardTarget);
res = await dispatch(`https://${PROXY_HOST}/files.example.net/path/a.bin?x=1&token=${wildcardTok}`);
assert.equal(res.status, 206, 'wildcard ALLOWED_HOSTS should allow public host');
res = await dispatch(`https://${PROXY_HOST}/127.0.0.1/path/a.bin?token=${wildcardTok}`);
assert.equal(res.status, 403, 'wildcard ALLOWED_HOSTS must still reject IP');
globalThis.env = { PROXY_SECRET: SECRET };

// 10. HEAD：不崩，正常转发
upstreamRequests.length = 0;
res = await dispatch(`https://${PROXY_HOST}/dl-abc123.example-cdn.com/download/?fid=1&token=${tokA}`, { method: 'HEAD' });
assert.equal(res.status, 206);
assert.equal(res.body, null);
assert.equal(upstreamRequests[0].method, 'HEAD');
assert.equal(upstreamRequests[0].url, targetA);

// 10b. 配置 PROXY_PATH_PREFIX：仅接受带指定前缀的路径，其余 404；token 仍绑定目标主机/路径
for (const prefix of ['secret-path', '/a/b/']) {
  const norm = prefix.replace(/^\/+|\/+$/g, '');
  globalThis.env = { PROXY_SECRET: SECRET, PROXY_PATH_PREFIX: prefix };
  upstreamRequests.length = 0;

  res = await dispatch(`https://${PROXY_HOST}/dl-abc123.example-cdn.com/download/?fid=1&token=${tokA}`);
  assert.equal(res.status, 404, 'missing prefix should be 404');

  res = await dispatch(`https://${PROXY_HOST}/${norm}x/dl-abc123.example-cdn.com/download/?fid=1&token=${tokA}`);
  assert.equal(res.status, 404, 'prefix must match a full path segment');

  res = await dispatch(`https://${PROXY_HOST}/${norm}/dl-abc123.example-cdn.com/download/?fid=1&token=${tokA}`);
  assert.equal(res.status, 206);
  assert.equal(upstreamRequests.length, 1);
  assert.equal(upstreamRequests[0].url, targetA, 'prefix must be stripped before upstream fetch');
}
globalThis.env = { PROXY_SECRET: SECRET };

// 11. 环境变量缺失 → 500 ENV_MISSING（隔离“读环境变量”环节）
const saved = globalThis.env;
globalThis.env = {};
res = await dispatch(`https://${PROXY_HOST}/dl-abc123.example-cdn.com/download/?fid=1&token=${tokA}`);
assert.equal(res.status, 500);
assert.match(await res.text(), /ENV_MISSING/);
globalThis.env = saved;

// 12. 回源抛异常 → 502 UPSTREAM_ERROR（隔离“fetch 回源”环节）
const realFetch = globalThis.fetch;
globalThis.fetch = async () => { throw new Error('connect timeout'); };
res = await dispatch(`https://${PROXY_HOST}/dl-abc123.example-cdn.com/download/?fid=1&token=${tokA}`);
assert.equal(res.status, 502);
assert.match(await res.text(), /UPSTREAM_ERROR/);
globalThis.fetch = realFetch;

console.log('All 13 cases passed.');
