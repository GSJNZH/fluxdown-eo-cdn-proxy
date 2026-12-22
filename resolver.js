// FluxDown resolver：把「劫持链接列表」中命中的下载链接改写为 EdgeOne 边缘函数（CDN 代理）链接。
//
// 运行环境：FluxDown 的 QuickJS 沙箱（没有 URL / TextEncoder / crypto / setTimeout），
// 因此这里自带 UTF-8、SHA-256、HMAC-SHA256、base64url 的纯 JS 实现。
// 注意：顶层代码不能访问 flux / console，所有逻辑都放在 resolve(ctx) 内部。
//
// Token 算法（需与代理端校验逻辑一致）：
//   payloadB64 = base64url(UTF-8(JSON.stringify({ jti, exp, h, p })))   // h=目标主机, p=目标路径
//   token      = payloadB64 + "." + hex(HMAC-SHA256(UTF-8(secret), payloadB64))
//
// 代理链接：
//   <proxyBase>[/<路径前缀>]/<目标域名><目标路径>?<原查询参数（去掉 token）>&token=<token>

var EO_HOSTNAME_RE = /^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
var EO_BLOCKED_SUFFIXES = ['.local', '.localhost', '.internal', '.lan', '.home.arpa', '.arpa'];
var EO_HEX = '0123456789abcdef';

var EO_SHA256_K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
];

function eoRotr(value, bits) {
  return (value >>> bits) | (value << (32 - bits));
}

// SHA-256（输入、输出都是普通数字数组，元素为 0..255）
function eoSha256Bytes(message) {
  var h0 = 0x6a09e667;
  var h1 = 0xbb67ae85;
  var h2 = 0x3c6ef372;
  var h3 = 0xa54ff53a;
  var h4 = 0x510e527f;
  var h5 = 0x9b05688c;
  var h6 = 0x1f83d9ab;
  var h7 = 0x5be0cd19;

  var len = message.length;
  var bitLenHi = Math.floor(len / 536870912);
  var bitLenLo = (len << 3) >>> 0;

  var padded = message.slice();
  padded.push(0x80);
  while (padded.length % 64 !== 56) padded.push(0);
  padded.push(
    (bitLenHi >>> 24) & 0xff, (bitLenHi >>> 16) & 0xff, (bitLenHi >>> 8) & 0xff, bitLenHi & 0xff,
    (bitLenLo >>> 24) & 0xff, (bitLenLo >>> 16) & 0xff, (bitLenLo >>> 8) & 0xff, bitLenLo & 0xff
  );

  var w = new Array(64);
  for (var offset = 0; offset < padded.length; offset += 64) {
    for (var i = 0; i < 16; i += 1) {
      var j = offset + i * 4;
      w[i] = ((padded[j] << 24) | (padded[j + 1] << 16) | (padded[j + 2] << 8) | padded[j + 3]) | 0;
    }
    for (i = 16; i < 64; i += 1) {
      var x = w[i - 15];
      var y = w[i - 2];
      var s0 = eoRotr(x, 7) ^ eoRotr(x, 18) ^ (x >>> 3);
      var s1 = eoRotr(y, 17) ^ eoRotr(y, 19) ^ (y >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }

    var a = h0;
    var b = h1;
    var c = h2;
    var d = h3;
    var e = h4;
    var f = h5;
    var g = h6;
    var h = h7;

    for (i = 0; i < 64; i += 1) {
      var S1 = eoRotr(e, 6) ^ eoRotr(e, 11) ^ eoRotr(e, 25);
      var ch = (e & f) ^ (~e & g);
      var temp1 = (h + S1 + ch + EO_SHA256_K[i] + w[i]) | 0;
      var S0 = eoRotr(a, 2) ^ eoRotr(a, 13) ^ eoRotr(a, 22);
      var maj = (a & b) ^ (a & c) ^ (b & c);
      var temp2 = (S0 + maj) | 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) | 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) | 0;
    }

    h0 = (h0 + a) | 0;
    h1 = (h1 + b) | 0;
    h2 = (h2 + c) | 0;
    h3 = (h3 + d) | 0;
    h4 = (h4 + e) | 0;
    h5 = (h5 + f) | 0;
    h6 = (h6 + g) | 0;
    h7 = (h7 + h) | 0;
  }

  var out = [];
  var words = [h0, h1, h2, h3, h4, h5, h6, h7];
  for (var n = 0; n < words.length; n += 1) {
    out.push(
      (words[n] >>> 24) & 0xff,
      (words[n] >>> 16) & 0xff,
      (words[n] >>> 8) & 0xff,
      words[n] & 0xff
    );
  }
  return out;
}

// HMAC-SHA256，返回 64 位小写十六进制字符串
function eoHmacSha256Hex(keyBytes, messageBytes) {
  var key = keyBytes.slice();
  if (key.length > 64) key = eoSha256Bytes(key);
  while (key.length < 64) key.push(0);

  var ipad = new Array(64);
  var opad = new Array(64);
  for (var i = 0; i < 64; i += 1) {
    ipad[i] = key[i] ^ 0x36;
    opad[i] = key[i] ^ 0x5c;
  }

  var inner = eoSha256Bytes(ipad.concat(messageBytes));
  var digest = eoSha256Bytes(opad.concat(inner));

  var hex = '';
  for (i = 0; i < digest.length; i += 1) {
    hex += EO_HEX.charAt((digest[i] >>> 4) & 0x0f) + EO_HEX.charAt(digest[i] & 0x0f);
  }
  return hex;
}

// 字符串按 UTF-8 编码为字节数组（正确处理代理对）
function eoUtf8Encode(str) {
  var out = [];
  for (var i = 0; i < str.length; i += 1) {
    var code = str.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff && i + 1 < str.length) {
      var next = str.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        code = 0x10000 + ((code - 0xd800) << 10) + (next - 0xdc00);
        i += 1;
      }
    }
    if (code < 0x80) {
      out.push(code);
    } else if (code < 0x800) {
      out.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
    } else if (code < 0x10000) {
      out.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
    } else {
      out.push(
        0xf0 | (code >> 18),
        0x80 | ((code >> 12) & 0x3f),
        0x80 | ((code >> 6) & 0x3f),
        0x80 | (code & 0x3f)
      );
    }
  }
  return out;
}

function eoBase64UrlFromBytes(bytes) {
  var binary = '';
  for (var i = 0; i < bytes.length; i += 1) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function eoRandomHex(byteCount) {
  var out = '';
  for (var i = 0; i < byteCount; i += 1) {
    var n = Math.floor(Math.random() * 256) & 0xff;
    out += EO_HEX.charAt((n >>> 4) & 0x0f) + EO_HEX.charAt(n & 0x0f);
  }
  return out;
}

// 解析下载链接，拆出 scheme / host / path / query / hash；不做任何网络请求
function eoParseDownloadUrl(raw) {
  if (typeof raw !== 'string' || !raw) return null;
  if (/[\s\u0000-\u001f]/.test(raw)) return null;

  var m = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/([^\/?#]*)([^?#]*)(\?[^#]*)?(#[\s\S]*)?$/.exec(raw);
  if (!m) return null;

  var authority = m[2];
  // 不支持 userinfo 和端口：代理链接的路径格式只能携带纯主机名
  if (!authority || authority.indexOf('@') !== -1 || authority.indexOf(':') !== -1) return null;

  var host = authority.toLowerCase();
  if (!eoIsAllowedTargetHost(host)) return null;

  var path = m[3] || '/';
  if (path.charAt(0) !== '/') path = '/' + path;

  return {
    scheme: m[1].toLowerCase(),
    host: host,
    path: path,
    query: m[4] ? m[4].slice(1) : '',
    hash: m[5] || ''
  };
}

function eoIsAllowedTargetHost(host) {
  if (!EO_HOSTNAME_RE.test(host)) return false;
  for (var i = 0; i < EO_BLOCKED_SUFFIXES.length; i += 1) {
    var suffix = EO_BLOCKED_SUFFIXES[i];
    if (host === suffix.slice(1) || host.slice(-suffix.length) === suffix) return false;
  }
  return true;
}

// 规范化用户填写的代理地址：允许省略 https://、允许末尾斜杠；不允许路径、查询或端口之外的多余内容
function eoNormalizeProxyBase(raw) {
  var s = String(raw == null ? '' : raw).trim();
  if (!s) return '';
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(s)) s = 'https://' + s;

  var m = /^(https?):\/\/([^\/?#]+)\/?$/i.exec(s);
  if (!m) return '';

  var scheme = m[1].toLowerCase();
  var pm = /^([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+)(?::(\d{1,5}))?$/.exec(m[2]);
  if (!pm) return '';

  var host = pm[1].toLowerCase();
  if (!EO_HOSTNAME_RE.test(host)) return '';

  if (pm[2]) {
    var port = parseInt(pm[2], 10);
    if (!(port >= 1 && port <= 65535)) return '';
    return scheme + '://' + host + ':' + port;
  }
  return scheme + '://' + host;
}

// 可选路径前缀：规范化并校验（去掉首尾斜杠；只允许 URL-safe 字符，可多段）
function eoNormalizePathPrefix(raw) {
  var s = String(raw == null ? '' : raw).trim();
  if (!s) return '';
  s = s.replace(/^\/+|\/+$/g, '');
  if (!s) return '';
  if (!/^[A-Za-z0-9._~-]+(?:\/[A-Za-z0-9._~-]+)*$/.test(s)) return null;
  var segs = s.split('/');
  for (var i = 0; i < segs.length; i += 1) {
    if (segs[i] === '.' || segs[i] === '..') return null;
  }
  return s;
}

function eoEscapeRegex(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// 每行一条链接：精确匹配（不区分大小写），* 作为通配符；# 开头为注释
function eoCompileHijackLinks(raw) {
  if (typeof raw !== 'string' || !raw.trim()) return [];
  var lines = raw.split(/\r?\n/);
  var out = [];
  for (var i = 0; i < lines.length; i += 1) {
    var line = lines[i].trim();
    if (!line || line.charAt(0) === '#') continue;

    var parts = line.split('*');
    var src = '';
    for (var j = 0; j < parts.length; j += 1) {
      if (j > 0) src += '.*';
      src += eoEscapeRegex(parts[j]);
    }
    out.push(new RegExp('^' + src + '$', 'i'));
  }
  return out;
}

// 转发给源站前必须去掉 token，这里与原查询参数保持同样的顺序与编码方式
function eoStripTokenParam(query) {
  if (!query) return '';
  var parts = query.split('&');
  var kept = [];
  for (var i = 0; i < parts.length; i += 1) {
    var seg = parts[i];
    if (!seg) continue;
    var eq = seg.indexOf('=');
    var key = eq === -1 ? seg : seg.slice(0, eq);
    if (key === 'token') continue;
    kept.push(seg);
  }
  return kept.join('&');
}

function eoCreateToken(secret, ttlMinutes, host, path) {
  var nowSec = Math.floor(Date.now() / 1000);
  var exp = nowSec + ttlMinutes * 60;
  // h / p 绑定目标主机与路径，防止 token 被换到其他站点复用
  var payload = { jti: eoRandomHex(8), exp: exp, h: host, p: path };
  var payloadB64 = eoBase64UrlFromBytes(eoUtf8Encode(JSON.stringify(payload)));
  var sigHex = eoHmacSha256Hex(eoUtf8Encode(secret), eoUtf8Encode(payloadB64));
  return { token: payloadB64 + '.' + sigHex, exp: exp };
}

function resolve(ctx) {
  var rawUrl = ctx && typeof ctx.url === 'string' ? ctx.url.trim() : '';
  if (!rawUrl) return null;

  var parsed = eoParseDownloadUrl(rawUrl);
  // 代理端固定按 https 回源；只处理 https 且为合规公网域名的链接
  if (!parsed || parsed.scheme !== 'https') return null;

  var settings = (typeof flux !== 'undefined' && flux && flux.settings) || {};
  var hijackRegexes = eoCompileHijackLinks(settings.hijackLinks);
  // 未配置劫持链接，或当前链接不在劫持列表中：立即放行，不计算 token、不写日志、不发请求
  if (!hijackRegexes.length) return null;

  var matched = false;
  for (var i = 0; i < hijackRegexes.length; i += 1) {
    if (hijackRegexes[i].test(rawUrl)) {
      matched = true;
      break;
    }
  }
  if (!matched) return null;

  var proxyBaseRaw = typeof settings.proxyBase === 'string' ? settings.proxyBase.trim() : '';
  var proxyBase = eoNormalizeProxyBase(proxyBaseRaw);
  var prefixRaw = typeof settings.proxyPathPrefix === 'string' ? settings.proxyPathPrefix.trim() : '';
  var pathPrefix = eoNormalizePathPrefix(prefixRaw);
  var secret = typeof settings.secret === 'string' ? settings.secret.trim() : '';

  if (proxyBaseRaw && !proxyBase) {
    throw new Error('「CDN 代理地址」格式无效（应为 https://your-domain.example，不要带路径或查询参数）');
  }
  if (prefixRaw && pathPrefix === null) {
    throw new Error('「路径前缀」格式无效（只能包含字母、数字和 - . _ ~，可用 / 分隔多段，不要带 ? 或 #）');
  }
  if (!proxyBase || !secret) {
    var missing = [];
    if (!proxyBase) missing.push('CDN 代理地址');
    if (!secret) missing.push('HMAC 密钥');
    throw new Error('链接已命中代理规则，但尚未配置「' + missing.join('」和「') + '」，请先在插件设置中填写');
  }

  var ttlMinutes = 720;
  if (typeof settings.ttlMinutes === 'number' && isFinite(settings.ttlMinutes) && settings.ttlMinutes >= 1) {
    ttlMinutes = Math.floor(Math.min(settings.ttlMinutes, 43200));
  }

  // 限制代理链接的并发连接数：EdgeOne 免费版并发过高会返回 503/403，导致引擎判定为服务器限流并退化为单连接
  var maxConnections = 4;
  if (typeof settings.maxConnections === 'number' && isFinite(settings.maxConnections) && settings.maxConnections >= 1) {
    maxConnections = Math.floor(Math.min(settings.maxConnections, 16));
  }

  var tokenInfo = eoCreateToken(secret, ttlMinutes, parsed.host, parsed.path);
  var query = eoStripTokenParam(parsed.query);
  // 可选路径前缀（仅用于路由隔离；token 的 h/p 仍绑定目标主机与目标路径）
  var routeBase = pathPrefix ? proxyBase + '/' + pathPrefix : proxyBase;
  var proxyUrl = routeBase + '/' + parsed.host + parsed.path + '?' +
    (query ? query + '&' : '') + 'token=' + tokenInfo.token + parsed.hash;

  try {
    if (flux && flux.logger && typeof flux.logger.info === 'function') {
      // 日志只记录域名与路径，不输出密钥、查询参数或 token
      flux.logger.info('已改写为 CDN 代理链接：' + parsed.host + parsed.path + '（token 有效至 ' + new Date(tokenInfo.exp * 1000).toISOString() + '）');
    }
  } catch (e) { /* 日志失败不影响改写结果 */ }

  return { url: proxyUrl, request: { maxConnections: maxConnections } };
}
