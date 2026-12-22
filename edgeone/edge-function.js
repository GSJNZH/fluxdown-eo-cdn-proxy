// EdgeOne 边缘函数（EO 边缘函数，非 Pages / Makers Edge Functions）
// 部署位置：EdgeOne 控制台 → 站点 → 边缘函数 → 函数管理 → eo-cdn-proxy
//
// 与 Cloudflare Workers 的关键差异：
//   1. 入口必须是 addEventListener('fetch', ...)，不支持 export default function (request, env)
//   2. 环境变量通过全局对象 env 读取（env.PROXY_SECRET），没有 context.env
//   3. 环境变量/密钥创建或修改后，必须在控制台点“部署”才会生效
//
// URL 形式：
//   https://your-proxy.example.com[/<路径前缀>]/<目标域名><原路径>?<原查询参数>&token=<payloadB64>.<sigHex>
// 路径前缀可选：设置环境变量 PROXY_PATH_PREFIX 后，只有 /<前缀>/... 会被处理，其余返回 404。

// 目标域名：默认允许任意公网 https 域名（仍受 HMAC token 保护，不是开放代理）
// 如果设置了环境变量 ALLOWED_HOSTS（如 "example-cdn.com,example.org" 逗号分隔），
// 则只允许这些域名及其子域名。
const HOSTNAME_RE = /^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const BLOCKED_SUFFIXES = ['.local', '.localhost', '.internal', '.lan', '.home.arpa', '.arpa'];
const TOKEN_HEX_RE = /^[0-9a-f]{64}$/;

// 回源超时：建立连接 5s / 读取响应 300s / 发送请求 300s（均为毫秒，最大 300000）
// 大文件分段下载时适当放宽读/写超时，避免慢节点中途断流
const UPSTREAM_TIMEOUT = {
  connectTimeout: 5000,
  readTimeout: 300000,
  writeTimeout: 300000,
};

// 可选路径前缀：去掉首尾斜杠；未配置时返回空串（兼容旧链接）
function normalizePathPrefix(raw) {
  if (typeof raw !== 'string') return '';
  return raw.trim().replace(/^\/+|\/+$/g, '');
}

// 需要透传给源站的请求头（不要透传 Host、token）
const PASS_HEADERS = [
  'range',
  'if-range',
  'if-none-match',
  'if-modified-since',
  'user-agent',
  'accept',
  'accept-language',
  'referer',
];

addEventListener('fetch', (event) => {
  event.respondWith(handleRequest(event.request));
});

function plain(status, message) {
  return new Response(message, {
    status,
    headers: { 'content-type': 'text/plain; charset=utf-8' },
  });
}

function b64urlToBytes(input) {
  let b64 = input.replace(/-/g, '+').replace(/_/g, '/');
  while (b64.length % 4 !== 0) b64 += '=';
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

// 按原始字符串删除 token 查询参数，保留其余参数的原始编码（不把 %20 变成 +，不给 flag 补 =）
function stripTokenParamRaw(search) {
  let query = search || '';
  if (query.charAt(0) === '?') query = query.slice(1);
  if (!query) return '';
  const parts = query.split('&');
  const kept = [];
  for (let i = 0; i < parts.length; i += 1) {
    const seg = parts[i];
    if (!seg) continue;
    const eq = seg.indexOf('=');
    const key = eq === -1 ? seg : seg.slice(0, eq);
    if (key === 'token') continue;
    kept.push(seg);
  }
  return kept.join('&');
}

function bytesToHex(buffer) {
  const bytes = new Uint8Array(buffer);
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

async function hmacHex(secret, message) {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const signature = await crypto.subtle.sign('HMAC', key, encoder.encode(message));
  return bytesToHex(signature);
}

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function handleRequest(request) {
  let stage = 'parse-url';

  try {
    const url = new URL(request.url);

    // ---------- 0. 可选路径前缀 ----------
    // 只影响路由；路径前缀不参与 token 签名，token 的 h/p 仍绑定目标主机与目标路径。
    stage = 'parse-prefix';
    let pathPrefix = '';
    try {
      pathPrefix = normalizePathPrefix(env.PROXY_PATH_PREFIX);
    } catch (err) {
      pathPrefix = '';
    }
    let routePath = url.pathname;
    if (pathPrefix) {
      const prefixWithSlash = '/' + pathPrefix;
      if (routePath === prefixWithSlash || !routePath.startsWith(prefixWithSlash + '/')) {
        return plain(404, 'Not Found');
      }
      routePath = routePath.slice(prefixWithSlash.length); // 仍以 "/" 开头
    }

    const token = url.searchParams.get('token');
    if (!token) return plain(401, 'Missing token');

    // ---------- 1. 读取密钥 ----------
    stage = 'read-secret';
    let secret;
    try {
      // EO 边缘函数：环境变量是全局对象 env，不是函数参数，也不是 context.env
      secret = env.PROXY_SECRET;
    } catch (err) {
      return plain(500, 'ENV_MISSING: PROXY_SECRET is not readable');
    }
    if (!secret || typeof secret !== 'string') {
      return plain(500, 'ENV_MISSING: PROXY_SECRET is empty');
    }

    // ---------- 2. 校验签名 ----------
    stage = 'verify-signature';
    const dot = token.indexOf('.');
    if (dot <= 0 || dot === token.length - 1) return plain(403, 'Malformed token');

    const payloadB64 = token.slice(0, dot);
    const sigHex = token.slice(dot + 1).toLowerCase();
    if (!TOKEN_HEX_RE.test(sigHex)) return plain(403, 'Malformed token');

    const expectedSig = await hmacHex(secret, payloadB64);
    if (!timingSafeEqual(expectedSig, sigHex)) {
      return plain(403, 'Invalid signature');
    }

    // ---------- 3. 校验 payload 与过期时间 ----------
    stage = 'parse-payload';
    let payload;
    try {
      const json = new TextDecoder().decode(b64urlToBytes(payloadB64));
      payload = JSON.parse(json);
    } catch (err) {
      return plain(403, 'Malformed payload');
    }
    if (!payload || typeof payload.exp !== 'number') {
      return plain(403, 'Malformed payload');
    }
    if (typeof payload.h !== 'string' || typeof payload.p !== 'string') {
      return plain(403, 'Malformed payload');
    }
    if (Date.now() > payload.exp * 1000) {
      return plain(403, 'Token expired');
    }

    // ---------- 4. 解析目标域名与剩余路径 ----------
    stage = 'parse-target';
    const rawPath = routePath.replace(/^\/+/, '');
    const slash = rawPath.indexOf('/');
    const rawTargetHost = (slash === -1 ? rawPath : rawPath.slice(0, slash)).toLowerCase();
    const restPath = slash === -1 ? '/' : rawPath.slice(slash); // 以 / 开头

    // 默认放行任意合规公网域名；如配置了 ALLOWED_HOSTS 则按后缀白名单收紧
    const isAllowedHost = (function checkHost(host) {
      if (!HOSTNAME_RE.test(host)) return false; // 排除 IP、单段主机名、非法字符
      for (let i = 0; i < BLOCKED_SUFFIXES.length; i += 1) {
        if (host === BLOCKED_SUFFIXES[i].slice(1) || host.endsWith(BLOCKED_SUFFIXES[i])) {
          return false;
        }
      }
      let allowedRaw;
      try {
        allowedRaw = env.ALLOWED_HOSTS;
      } catch (e) {
        allowedRaw = '';
      }
      if (!allowedRaw || typeof allowedRaw !== 'string') return true;
      const list = allowedRaw.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
      if (!list.length) return true;
      // 配置 * 表示允许任意合规公网域名（仍受 HMAC token 与 h/p 绑定保护）
      if (list.indexOf('*') !== -1) return true;
      return list.some((suffix) => {
        const s = suffix.replace(/^\.+/, '');
        return host === s || host.endsWith('.' + s);
      });
    })(rawTargetHost);

    if (!isAllowedHost) {
      return plain(403, 'Target host not allowed');
    }

    // token 绑定目标主机与路径：防止拿到代理链接的人把域名/路径换成其他站点继续使用额度
    if (payload.h !== rawTargetHost || payload.p !== restPath) {
      return plain(403, 'Token target mismatch');
    }

    // 转发查询参数，但必须删除 token；按原文删除，避免 URLSearchParams 重新编码改变原直链
    const qs = stripTokenParamRaw(url.search);
    const targetUrl = `https://${rawTargetHost}${restPath}${qs ? `?${qs}` : ''}`;

    // ---------- 5. 回源 ----------
    stage = 'upstream-fetch';
    const headers = {};
    for (let i = 0; i < PASS_HEADERS.length; i += 1) {
      const name = PASS_HEADERS[i];
      const value = request.headers.get(name);
      if (value) headers[name] = value;
    }
    // 不手动设置 Host：让 fetch 根据 targetUrl 自动生成正确的 Host。
    // 也不整包透传 request.headers，避免把代理域名的 Host 带给源站。

    const init = {
      method: request.method,
      headers,
      redirect: 'follow',
      eo: { timeoutSetting: UPSTREAM_TIMEOUT },
    };

    const upstream = await fetch(targetUrl, init);

    // 代理返回的是带短期 token 的私有内容：禁止缓存，避免 token 过期后仍命中缓存；
    // 同时去掉会暴露源站信息或带来副作用的上游响应头，保留 ETag / Last-Modified / Content-Range 供续传使用。
    const outHeaders = new Headers();
    upstream.headers.forEach((value, name) => outHeaders.set(name, value));
    outHeaders.set('cache-control', 'private, no-store');
    outHeaders.delete('expires');
    outHeaders.delete('pragma');
    outHeaders.delete('set-cookie');
    outHeaders.delete('via');
    outHeaders.delete('x-powered-by');
    outHeaders.delete('x-aspnet-version');
    outHeaders.delete('server');

    // 流式透传响应体，避免 arrayBuffer()/text() 把大文件读进内存
    return new Response(upstream.body, {
      status: upstream.status,
      statusText: upstream.statusText,
      headers: outHeaders,
    });
  } catch (err) {
    // 20 次 console 调用上限内只打一条，便于在函数日志里定位阶段
    console.error(`[eo-cdn-proxy][stage=${stage}]`, err && (err.stack || err.message || String(err)));
    return plain(502, `UPSTREAM_ERROR (stage=${stage})`);
  }
}
