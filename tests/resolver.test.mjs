import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import os from 'node:os';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const code = fs.readFileSync(path.join(ROOT, 'resolver.js'), 'utf8');
const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'manifest.json'), 'utf8'));

const SECRET = 'unit-test-secret-密钥-🔑';
const PROXY_BASE = 'https://proxy.example.com';
const ORIGIN = 'https://dl-abc123.example-cdn.com/download/?fid=42&sign=abc%2Fdef&expire=1893456000';

// 模拟 FluxDown 的 QuickJS 沙箱：没有 URL / TextEncoder / crypto / setTimeout
function loadResolver(settings, logs = []) {
  const sandbox = { btoa, atob };
  const context = vm.createContext(sandbox);
  // 安装时的编译检查：空白上下文（无 flux、无 console）中求值顶层代码
  vm.runInContext(code, context, { filename: 'resolver.js' });
  sandbox.flux = {
    settings: settings || {},
    logger: { info: (msg) => logs.push(String(msg)) },
  };
  return {
    resolve: vm.runInContext('resolve', context),
    logs,
  };
}

function baseSettings(overrides = {}) {
  return {
    proxyBase: PROXY_BASE,
    secret: SECRET,
    hijackLinks: ORIGIN,
    maxConnections: 4,
    ttlMinutes: 720,
    ...overrides,
  };
}

function parseProxyUrl(proxyUrl) {
  const u = new URL(proxyUrl);
  const token = u.searchParams.get('token');
  assert.ok(token, 'proxy url should contain token');
  const dot = token.indexOf('.');
  assert.ok(dot > 0, 'token should have payload.signature form');
  return {
    u,
    token,
    payloadB64: token.slice(0, dot),
    sigHex: token.slice(dot + 1),
  };
}

function verifyToken(proxyUrl, secret, ttlMinutes, expectedPrefix = '') {
  const { u, token, payloadB64, sigHex } = parseProxyUrl(proxyUrl);

  // 用 Node WebCrypto 等价的 HMAC-SHA256 反向验签
  const expected = crypto.createHmac('sha256', Buffer.from(secret, 'utf8'))
    .update(Buffer.from(payloadB64, 'utf8'))
    .digest('hex');
  assert.equal(sigHex, expected);

  const json = Buffer.from(payloadB64.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
  const payload = JSON.parse(json);
  assert.match(payload.jti, /^[0-9a-f]{16}$/);
  const now = Math.floor(Date.now() / 1000);
  assert.ok(payload.exp >= now + ttlMinutes * 60 - 10, 'exp too small');
  assert.ok(payload.exp <= now + ttlMinutes * 60 + 10, 'exp too large');

  // 可选路径前缀：校验后剥掉前缀，再解析目标主机与路径
  let rawPath = u.pathname.replace(/^\/+/, '');
  const prefix = String(expectedPrefix || '').replace(/^\/+|\/+$/g, '');
  if (prefix) {
    assert.ok(rawPath.startsWith(prefix + '/'), `proxy path should start with prefix ${prefix}/`);
    rawPath = rawPath.slice(prefix.length + 1);
  }

  // 目标主机与路径绑定在 token 内，防止 token 被换到其他站点/路径复用
  const m = /^([^/]+)(\/.*)?$/.exec(rawPath);
  assert.ok(m, 'proxy path should start with target host');
  assert.equal(payload.h, m[1].toLowerCase(), 'payload.h should bind target host');
  assert.equal(payload.p, m[2] || '/', 'payload.p should bind target path');

  // 去掉 token 后应能还原出原始目标 URL（且原查询参数顺序不变）
  const params = new URLSearchParams(u.search);
  params.delete('token');
  const target = 'https://' + rawPath + (params.toString() ? '?' + params.toString() : '');
  return { u, token, payload, target };
}

// ---------- manifest ----------

test('manifest: 基础字段与 resolver 声明合法', () => {
  assert.match(manifest.identity, /^[a-z0-9_-]+@[a-z0-9_-]+$/);
  assert.equal(manifest.identity.includes('.'), false);
  assert.match(manifest.version, /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/);
  assert.ok(manifest.name && manifest.name.trim());
  assert.equal(manifest.resolvers.length, 1);
  assert.deepEqual(manifest.resolvers[0].match.urls, ['http*']);
  assert.equal(manifest.resolvers[0].entry, 'resolver.js');
  assert.ok(fs.existsSync(path.join(ROOT, manifest.resolvers[0].entry)));
  assert.equal(manifest.permissions, undefined);
  assert.equal(manifest.interceptors, undefined);
});

test('manifest: 设置项只保留劫持链接列表（无正则设置），控件与本地化合法', () => {
  const keys = manifest.settings.map((s) => s.key);
  assert.deepEqual(keys, ['proxyBase', 'proxyPathPrefix', 'secret', 'hijackLinks', 'maxConnections', 'ttlMinutes']);
  assert.equal(keys.includes('patterns'), false);
  assert.equal(JSON.stringify(manifest).includes('正则'), false);

  const allowedWidgetType = {
    text: 'string',
    password: 'string',
    textarea: 'string',
    toggle: 'boolean',
    number: 'number',
  };
  for (const s of manifest.settings) {
    assert.equal(allowedWidgetType[s.widget], s.type, `widget/type mismatch for ${s.key}`);
    if ('min' in s || 'max' in s) assert.equal(s.type, 'number');
    assert.ok(s.localizations && s.localizations.en && s.localizations.zh, `missing localizations for ${s.key}`);
    assert.ok(s.localizations.en.title && s.localizations.zh.title);
  }
  const byKey = Object.fromEntries(manifest.settings.map((s) => [s.key, s]));
  assert.equal(byKey.secret.widget, 'password');
  assert.equal('default' in byKey.secret, false);
  // 代理地址不内置任何默认域名
  assert.equal('default' in byKey.proxyBase, false);
  assert.equal(byKey.proxyPathPrefix.type, 'string');
  assert.equal(byKey.proxyPathPrefix.widget, 'text');
  assert.equal('default' in byKey.proxyPathPrefix, false);
  assert.equal(byKey.hijackLinks.widget, 'textarea');
  assert.equal('default' in byKey.hijackLinks, false);
  assert.equal(byKey.maxConnections.type, 'number');
  assert.equal(byKey.maxConnections.widget, 'number');
  assert.equal(byKey.maxConnections.default, '4');
  assert.equal(byKey.maxConnections.min, 1);
  assert.equal(byKey.maxConnections.max, 16);
  assert.equal(byKey.ttlMinutes.default, '720');
});

test('仓库文件不含本机路径、用户名或非示例域名', () => {
  const home = os.homedir();
  const username = os.userInfo().username;
  const allowedHosts = new Set([
    'fluxdown.com', 'www.fluxdown.com',
    'github.com', 'www.github.com',
    'cloud.tencent.com', 'edgeone.ai', 'www.tencentcloud.com',
    'example.com', 'www.example.com',
    'example.org', 'www.example.org',
    'example.net', 'www.example.net',
    'example-cdn.com', 'www.example-cdn.com',
  ]);
  const allFiles = ['manifest.json', 'resolver.js', 'README.md', 'package.json', 'scripts/pack.mjs', 'tests/resolver.test.mjs'];
  const urlCheckedFiles = ['manifest.json', 'resolver.js', 'README.md'];

  for (const file of allFiles) {
    const text = fs.readFileSync(path.join(ROOT, file), 'utf8');
    assert.ok(!text.includes(home), `${file} should not contain local home path`);
    if (username && username.length >= 4) {
      assert.ok(!text.toLowerCase().includes(username.toLowerCase()), `${file} should not contain local username`);
    }
    if (!urlCheckedFiles.includes(file)) continue;

    const urls = text.match(/https?:\/\/[A-Za-z0-9\-._~:/?#\[\]@!$&()*+,;=%]+/g) || [];
    for (const raw of urls) {
      const cleaned = raw.replace(/[.,;:]+$/, '');
      let host = '';
      try {
        host = new URL(cleaned.replace(/\*/g, 'wildcard')).hostname.toLowerCase();
      } catch (err) {
        continue;
      }
      const allowed = host === 'example' || host.endsWith('.example') ||
        [...allowedHosts].some((h) => host === h || host.endsWith('.' + h));
      assert.ok(allowed, `${file} contains non-example URL host: ${host}`);
    }
  }
});

// ---------- 劫持链接命中与 token ----------

test('劫持列表精确命中：改写为代理链接，token 签名/过期时间/目标还原均正确', () => {
  const logs = [];
  const { resolve } = loadResolver(baseSettings(), logs);
  const result = resolve({ url: ORIGIN });
  assert.ok(result && typeof result.url === 'string');
  assert.ok(result.url.startsWith(
    'https://proxy.example.com/dl-abc123.example-cdn.com/download/?fid=42&sign=abc%2Fdef&expire=1893456000&token='
  ));

  const { u, token, payload, target } = verifyToken(result.url, SECRET, 720);
  assert.equal(u.protocol, 'https:');
  assert.equal(u.hostname, 'proxy.example.com');
  assert.equal(u.pathname, '/dl-abc123.example-cdn.com/download/');
  assert.equal(u.searchParams.getAll('token').length, 1);
  assert.equal(u.searchParams.get('fid'), '42');
  assert.equal(u.searchParams.get('sign'), 'abc/def');
  assert.equal(u.searchParams.get('expire'), '1893456000');
  assert.equal(target, ORIGIN);
  assert.ok(payload.exp <= Math.floor(Date.now() / 1000) + 720 * 60 + 2);

  // 日志只记录域名与路径，不泄露密钥、token、查询参数
  assert.equal(logs.length, 1);
  assert.ok(logs[0].includes('dl-abc123.example-cdn.com/download/'));
  assert.ok(!logs[0].includes(SECRET));
  assert.ok(!logs[0].includes(token));
  assert.ok(!logs[0].includes('sign='));
});

test('未命中劫持列表：返回 null 且不产生任何日志/计算', () => {
  const logs = [];
  const { resolve } = loadResolver(baseSettings(), logs);
  assert.equal(resolve({ url: 'https://other.example.org/video.mp4' }), null);
  assert.equal(resolve({ url: 'https://dl-abc123.example-cdn.com/download/?fid=43' }), null);
  assert.equal(resolve({ url: '' }), null);
  assert.equal(resolve({}), null);
  assert.equal(logs.length, 0);
});

test('劫持列表为空时不做任何改写', () => {
  const { resolve } = loadResolver(baseSettings({ hijackLinks: '' }));
  assert.equal(resolve({ url: ORIGIN }), null);
  const nullList = loadResolver({ proxyBase: PROXY_BASE, secret: SECRET, hijackLinks: null, ttlMinutes: 720 });
  assert.equal(nullList.resolve({ url: ORIGIN }), null);
});

test('Unicode / 长 / 短 / 带首尾空格的密钥均与 Node crypto 验签一致（密钥按 trim 处理）', () => {
  for (const secret of [SECRET, 'a'.repeat(64), 'short', 'x'.repeat(100), '  padded  ']) {
    const trimmed = secret.trim();
    const { resolve } = loadResolver(baseSettings({ secret }));
    const result = resolve({ url: ORIGIN });
    verifyToken(result.url, trimmed, 720);
  }
});

test('每次调用都生成新的 jti 与新的 token', () => {
  const { resolve } = loadResolver(baseSettings());
  const a = verifyToken(resolve({ url: ORIGIN }).url, SECRET, 720);
  const b = verifyToken(resolve({ url: ORIGIN }).url, SECRET, 720);
  assert.notEqual(a.payload.jti, b.payload.jti);
  assert.notEqual(a.token, b.token);
});

// ---------- 劫持链接列表解析 ----------

test('劫持列表：支持多行、注释、空行、CRLF、* 通配符，匹配不区分大小写', () => {
  const hijackLinks = [
    '# 需要劫持的链接列表',
    '',
    'HTTPS://DL-ABC123.EXAMPLE-CDN.COM/DOWNLOAD/?FID=*',
    'https://other.example.org/files/report.pdf',
    'https://files.example.net/releases/*',
    'https://dl-*.example-cdn.com/download/*',
  ].join('\r\n');
  const { resolve } = loadResolver(baseSettings({ hijackLinks }));

  assert.ok(resolve({ url: ORIGIN }), 'case-insensitive wildcard should match');
  assert.ok(resolve({ url: 'https://other.example.org/files/report.pdf?dl=1' }) === null, 'exact line should not match extra query');
  assert.ok(resolve({ url: 'https://other.example.org/files/report.pdf' }), 'exact second line should match');
  assert.ok(resolve({ url: 'https://files.example.net/releases/v1/app.zip' }), 'wildcard line should match');
  assert.equal(resolve({ url: 'https://files.example.net/other/app.zip' }), null);
  assert.ok(resolve({ url: 'https://dl-xyz999.example-cdn.com/download/?fid=1' }), 'domain wildcard should match');
  assert.equal(resolve({ url: 'https://dl-xyz999.example-cdn.com/other/?fid=1' }), null);
});

test('劫持列表中的 * 可匹配任意字符，特殊字符按字面量匹配', () => {
  const { resolve } = loadResolver(baseSettings({
    hijackLinks: 'https://files.example.net/a.b+c(1)?x=1&y=*',
  }));
  assert.ok(resolve({ url: 'https://files.example.net/a.b+c(1)?x=1&y=2' }));
  // * 可以吞掉后续查询参数
  assert.ok(resolve({ url: 'https://files.example.net/a.b+c(1)?x=1&y=2&z=3' }));
  // 未转义的正则特殊字符不会生效：点号必须匹配字面量 .
  assert.equal(resolve({ url: 'https://files.example.net/axbxc1?x=1&y=2' }), null);
  assert.equal(resolve({ url: 'https://files.example.net/a.b+c(1)?x=2&y=2' }), null);
});

// ---------- 安全边界 ----------

test('只处理 https 公网域名且命中列表的链接：跳过 http、IP、localhost、内网域名、带端口/凭据/非 http 协议', () => {
  const { resolve } = loadResolver(baseSettings({ hijackLinks: '*://*/*' }));
  const skipped = [
    'http://dl-abc123.example-cdn.com/download/?fid=1',
    'https://localhost/download/?fid=1',
    'https://127.0.0.1/download/?fid=1',
    'https://printer.local/download/?fid=1',
    'https://service.internal/download/?fid=1',
    'https://nas.lan/download/?fid=1',
    'https://box.home.arpa/download/?fid=1',
    'https://dl-abc123.example-cdn.com:8443/download/?fid=1',
    'https://user:pass@dl-abc123.example-cdn.com/download/?fid=1',
    'ftp://dl-abc123.example-cdn.com/download/?fid=1',
  ];
  for (const url of skipped) {
    assert.equal(resolve({ url }), null, `should skip: ${url}`);
  }
  assert.ok(resolve({ url: ORIGIN }));
  assert.ok(resolve({ url: 'https://a.b.co/download/?fid=1' }));
});

test('原链接自带的 token 参数会被移除并只保留新 token', () => {
  const { resolve } = loadResolver(baseSettings({
    hijackLinks: '*://*/*',
  }));
  const url = 'https://dl-abc123.example-cdn.com/download/?token=old-token&fid=42&token=second&sign=abc';
  const result = resolve({ url });
  const { u, token } = parseProxyUrl(result.url);
  assert.equal(u.searchParams.getAll('token').length, 1);
  assert.equal(u.searchParams.get('token'), token);
  assert.ok(!result.url.includes('old-token'));
  assert.ok(!result.url.includes('second'));
  assert.ok(result.url.indexOf('fid=42') < result.url.indexOf('sign=abc'));
  assert.ok(result.url.indexOf('sign=abc') < result.url.indexOf('token='));
});

test('原链接的 #fragment 保留在 token 之后', () => {
  const { resolve } = loadResolver(baseSettings({ hijackLinks: '*://*/*' }));
  const url = 'https://dl-abc123.example-cdn.com/download/?fid=1#part2';
  const result = resolve({ url });
  const { u } = parseProxyUrl(result.url);
  assert.equal(u.hash, '#part2');
  assert.equal(u.searchParams.get('fid'), '1');
});

test('查询参数原样保留（不重新编码）', () => {
  const { resolve } = loadResolver(baseSettings({ hijackLinks: '*://*/*' }));
  const url = 'https://dl-abc123.example-cdn.com/download/?sign=a%2Fb%2Bc&name=%E4%B8%AD%E6%96%87&empty=&flag';
  const result = resolve({ url });
  assert.ok(result.url.includes('?sign=a%2Fb%2Bc&name=%E4%B8%AD%E6%96%87&empty=&flag&token='));
});

// ---------- 配置与错误 ----------

test('命中劫持列表但未配置代理地址/密钥时报错，并指出缺少哪一项', () => {
  assert.throws(() => loadResolver(baseSettings({ proxyBase: '', secret: '' })).resolve({ url: ORIGIN }),
    /「CDN 代理地址」和「HMAC 密钥」/);
  assert.throws(() => loadResolver(baseSettings({ proxyBase: '' })).resolve({ url: ORIGIN }),
    /「CDN 代理地址」/);
  assert.throws(() => loadResolver(baseSettings({ secret: '' })).resolve({ url: ORIGIN }),
    /「HMAC 密钥」/);
  assert.throws(() => loadResolver({ hijackLinks: '*://*/*' }).resolve({ url: ORIGIN }),
    /尚未配置/);
});

test('未命中劫持列表时，即使未配置代理地址/密钥也不报错', () => {
  const { resolve } = loadResolver({ hijackLinks: ORIGIN });
  assert.equal(resolve({ url: 'https://other.example.org/video.mp4' }), null);
});

test('代理地址可省略协议/带末尾斜杠；带路径或非法格式时报错', () => {
  const plainHost = loadResolver(baseSettings({ proxyBase: 'proxy.example.com/' }));
  assert.ok(plainHost.resolve({ url: ORIGIN }).url.startsWith('https://proxy.example.com/dl-abc123.example-cdn.com/download/?'));
  verifyToken(plainHost.resolve({ url: ORIGIN }).url, SECRET, 720);

  const withHttp = loadResolver(baseSettings({ proxyBase: 'http://proxy.example.com:8080/' }));
  assert.ok(withHttp.resolve({ url: ORIGIN }).url.startsWith('http://proxy.example.com:8080/dl-abc123.example-cdn.com/download/?'));

  for (const bad of ['https://proxy.example.com/prefix', 'https://proxy.example.com/?x=1', 'ftp://proxy.example.com', 'not a host', 'https://127.0.0.1', 'https://proxy.example.com:99999']) {
    assert.throws(() => loadResolver(baseSettings({ proxyBase: bad })).resolve({ url: ORIGIN }),
      /「CDN 代理地址」格式无效/, `should reject proxyBase: ${bad}`);
  }
});

test('token 有效时长：自定义、默认值与上限钳制', () => {
  verifyToken(loadResolver(baseSettings({ ttlMinutes: 15 })).resolve({ url: ORIGIN }).url, SECRET, 15);
  verifyToken(loadResolver(baseSettings({ ttlMinutes: null })).resolve({ url: ORIGIN }).url, SECRET, 720);
  verifyToken(loadResolver(baseSettings({ ttlMinutes: 999999 })).resolve({ url: ORIGIN }).url, SECRET, 43200);
  verifyToken(loadResolver(baseSettings({ ttlMinutes: 0 })).resolve({ url: ORIGIN }).url, SECRET, 720);
});

test('命中劫持列表时返回 request.maxConnections，默认 4 并钳制到 1..16', () => {
  const cases = [
    [4, 4],
    [2, 2],
    [1, 1],
    [16, 16],
    [99, 16],
    [0, 4],
    [-3, 4],
    [null, 4],
    ['8', 4],
    [2.9, 2],
  ];
  for (const [input, expected] of cases) {
    const { resolve } = loadResolver(baseSettings({ maxConnections: input }));
    const result = resolve({ url: ORIGIN });
    assert.ok(result && result.url);
    assert.equal(result.request.maxConnections, expected, `maxConnections input=${JSON.stringify(input)}`);
    assert.deepEqual(Object.keys(result.request), ['maxConnections']);
  }
  // 未命中列表时不返回任何改写，也不带 request 补丁
  const { resolve } = loadResolver(baseSettings({ maxConnections: 2 }));
  assert.equal(resolve({ url: 'https://other.example.org/video.mp4' }), null);
});

test('路径前缀：可选、规范化首尾斜杠，token 的 h/p 仍只绑定目标主机与路径', () => {
  const cases = [
    ['secret-path', 'secret-path'],
    ['/secret-path/', 'secret-path'],
    ['a/b', 'a/b'],
    ['/a/b/', 'a/b'],
  ];
  for (const [input, normalized] of cases) {
    const { resolve } = loadResolver(baseSettings({ proxyPathPrefix: input }));
    const result = resolve({ url: ORIGIN });
    assert.ok(result && result.url.startsWith(`https://proxy.example.com/${normalized}/dl-abc123.example-cdn.com/download/?`),
      `prefix ${input} should appear in proxy url`);
    const vt = verifyToken(result.url, SECRET, 720, normalized);
    assert.equal(vt.payload.h, 'dl-abc123.example-cdn.com');
    assert.equal(vt.payload.p, '/download/', 'token path binding must exclude the route prefix');
    assert.equal(vt.target, ORIGIN);
  }

  for (const empty of ['', '   ', '/', null, undefined]) {
    const { resolve } = loadResolver(baseSettings({ proxyPathPrefix: empty }));
    const result = resolve({ url: ORIGIN });
    assert.ok(result.url.startsWith('https://proxy.example.com/dl-abc123.example-cdn.com/download/?'));
    verifyToken(result.url, SECRET, 720);
  }

  for (const bad of ['a?b', 'a b', 'a#b', 'https://x', 'a//b', '/a/../b']) {
    const { resolve } = loadResolver(baseSettings({ proxyPathPrefix: bad }));
    assert.throws(() => resolve({ url: ORIGIN }), /「路径前缀」格式无效/, `should reject prefix: ${bad}`);
  }
});

test('顶层代码可在没有 flux / console 的空白上下文中求值（安装编译检查）', () => {
  const sandbox = { btoa, atob };
  const context = vm.createContext(sandbox);
  assert.doesNotThrow(() => vm.runInContext(code, context, { filename: 'resolver.js' }));
  assert.equal(vm.runInContext('typeof resolve', context), 'function');
});
