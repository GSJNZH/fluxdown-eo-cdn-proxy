# FluxDown × EdgeOne CDN 链接代理

一套可自托管的下载链接代理方案，包含三部分：

1. **FluxDown 解析器插件**（`manifest.json` + `resolver.js`）：当下载链接命中你维护的「劫持链接列表」时，自动改写为带 **HMAC-SHA256 短期 token** 的代理链接；未命中的链接原样下载（前提是该链接绑定到本插件，见[多插件共存](#多插件共存重要)）。
2. **EdgeOne 边缘函数**（`edgeone/edge-function.js`）：部署在腾讯云 EdgeOne（EO）站点上的边缘函数，负责验签、检查过期时间、动态解析目标域名并流式回源。
3. **本地 CDN 链接生成器**（`edgeone/token-generator.html`）：纯浏览器本地页面，用于手工生成/测试带 token 的代理链接。

> 仓库内不包含任何真实代理域名、密钥或个人信息；所有示例均使用 `example.com` / `example-cdn.com`。

---

## 目录

- [功能与限制](#功能与限制)
- [工作原理](#工作原理)
- [仓库结构](#仓库结构)
- [快速开始](#快速开始)
  - [第一步：准备域名并接入 EdgeOne](#第一步准备域名并接入-edgeone)
  - [第二步：部署 EdgeOne 边缘函数](#第二步部署-edgeone-边缘函数)
  - [第三步：配置七层规则（重要）](#第三步配置七层规则重要)
  - [第四步：安装并配置 FluxDown 插件](#第四步安装并配置-fluxdown-插件)
  - [第五步：验证](#第五步验证)
- [Token 协议](#token-协议)
- [常见问题排查](#常见问题排查)
- [注意事项与安全建议](#注意事项与安全建议)
- [免责声明](#免责声明)
- [开发与测试](#开发与测试)
- [发布与上架](#发布与上架)
- [License](#license)

---

## 功能与限制

**能做什么**

- 只对「劫持链接列表」中命中的链接走代理；其他链接完全不受影响。
- 动态提取目标域名，不写死源站：`https://<你的代理域名>/<目标域名><原路径>?<原查询参数>&token=...`。
- 短期 HMAC-SHA256 token（默认 12 小时，可调），过期即失效；密钥只保存在你的 EdgeOne 环境变量和本机插件设置中。
- 目标域名防 SSRF：只允许公网 HTTPS 域名，拒绝 `localhost`、单段主机名、IP 直连及 `.local` / `.lan` / `.internal` / `.home.arpa` / `.arpa` 等内网后缀；还可用 `ALLOWED_HOSTS` 进一步收紧。
- 流式回源、透传 `Range` 请求，支持分段下载与断点续传；响应强制 `Cache-Control: private, no-store`。
- 自由设置最大并发连接数（默认 4），避免触发 EdgeOne 免费版的并发限流。
- 通过 `identity` 排序尽量避免抢占其他解析器插件；但 FluxDown 的“单解析器绑定”规则仍需了解，见[多插件共存](#多插件共存重要)。
- 可选**随机路径前缀**（环境变量 `PROXY_PATH_PREFIX`）：只有 `/<前缀>/...` 才会被函数处理，其余返回 404，降低随机扫描命中函数的概率（仅减少暴露面，不是认证机制）。

**不做什么**

- 不代理 HLS/DASH 清单里的子分片（它们不经过 resolver）。
- 不提供任何绕过付费、DRM、会员权限或访问控制的能力；它只转发现有带签名的直链。
- 不保证速度、可用性或免费套餐长期不变；EdgeOne 的套餐与配额以官方为准。

---

## 工作原理

```
FluxDown 开始/恢复下载任务
        │
        ▼
resolver resolve(ctx)
        │  读取插件设置：CDN 代理地址 / 路径前缀 / HMAC 密钥 / 劫持链接列表 / 并发数 / TTL
        │  用原始完整 URL 与劫持列表（精确或 * 通配符）匹配
        ├── 未命中 ──────────────▶ 返回 null，FluxDown 按原链接直接下载
        │
        ▼ 命中
本地生成 token = base64url(payload) + "." + hex(HMAC-SHA256(secret, payloadB64))
        │  token 绑定目标主机 h 与路径 p，换域名/换路径都会验签失败
payload = { jti: 随机标识, exp: 过期时间(Unix 秒), h: 目标主机(小写), p: 目标路径 }
        │
        ▼ 返回改写后的 URL 及 request.maxConnections
https://<代理域名>[/<路径前缀>]/<目标域名><原路径>?<原查询参数（不含旧 token）>&token=<token>
        │
        ▼ EdgeOne 边缘函数 eo-cdn-proxy
检查 token 是否存在 → 读取 env.PROXY_SECRET → HMAC 验签 → 检查 exp
→ 解析首段目标域名并做白名单/SSRF 校验 → 删除 token → 携带 Range 等必要请求头回源
        ▼
返回源站响应（强制 no-store，去掉源站特征头，保留 ETag / Content-Range）
```

**为什么需要代理端**：很多网盘的下载直链带 `sign`/`fid`/`expire` 等会过期的参数，并且按来源 IP 或 UA 限速/校验。EdgeOne 边缘函数作为中间层，既能用你自己的域名和节点回源，又能在边缘校验短时 token，避免代理被陌生人当作开放代理滥用。

---

## 仓库结构

```text
.
├── README.md                      本文档
├── LICENSE                        MIT
├── manifest.json                  FluxDown 插件清单
├── resolver.js                    插件入口（纯 JS 实现 SHA-256 / HMAC / base64url）
├── package.json                   npm test / npm run pack
├── scripts/pack.mjs               零依赖打包脚本，生成 dist/<identity>-<version>.fxplug
├── tests/resolver.test.mjs        插件单元测试（含隐私扫描）
├── edgeone/
│   ├── edge-function.js           EdgeOne 边缘函数代码（EO 边缘函数，非 Pages/Makers）
│   ├── token-generator.html       本地 CDN 链接生成器（纯前端）
│   └── test-edge-function.mjs     模拟 EO 运行时的函数测试
└── .github/workflows/release.yml  推送 v* 标签时自动测试、打包并创建 Release
```

---

## 快速开始

### 前置条件

- 一个**你自己拥有**的公网域名，并已接入 EdgeOne 站点（免费版即可；请按所在地法规与平台要求完成备案/实名等要求）。
- Node.js 18+（仅本地运行测试、打包或生成密钥需要；直接下载 Release 的 `.fxplug` 可不装）。
- 已安装 [FluxDown](https://fluxdown.com/)（支持 resolver 插件的版本；本项目在 `0.6.15-rc.1` 上实测通过）。
- 一个自认为安全的随机密钥（建议 32 字节 / 64 位十六进制）。生成方式示例：

```bash
openssl rand -hex 32
# 或
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

> 下文出现的 `your-proxy.example.com` 代表**你自己的代理域名**，请全部替换为真实域名。不要把真实域名、密钥或控制台凭证提交到公开仓库。

### 第一步：准备域名并接入 EdgeOne

1. 在 EdgeOne 控制台添加你的站点（例如 `example.com`）。
2. 为该站点添加加速域名，例如 `your-proxy.example.com`。
3. 按控制台提示到 DNS 服务商添加 CNAME 记录，指向控制台给出的 CNAME 地址，并等待域名状态变为「已生效 / online」。
4. 建议只用一个子域名专门做代理（例如 `your-proxy.example.com`），不要和博客、图床等业务混用，便于单独配置缓存与安全规则。
5. 证书：使用 EdgeOne 默认免费证书即可，记得确认自动续期正常。

### 第二步：部署 EdgeOne 边缘函数

> 注意：这里用的是 **EdgeOne 站点的「边缘函数」（Functions）**，不是 EdgeOne Pages / Makers 的 Edge Functions，两者入口写法不同。

1. 控制台进入站点 → **边缘函数** → **新建函数**，名称例如 `eo-cdn-proxy`。
2. 把 `edgeone/edge-function.js` 的全部内容粘贴为函数代码，保存并**部署**。
3. 在函数的**环境变量与密钥**中添加：

   | 变量名 | 类型 | 说明 |
   |---|---|---|
   | `PROXY_SECRET` | **Secret** | 必填，必须与 FluxDown 插件里的「HMAC 密钥」完全一致（建议 64 位十六进制） |
   | `ALLOWED_HOSTS` | 普通字符串 | 可选，逗号分隔的域名后缀白名单，例如 `example-cdn.com,example.org`；设置后只允许这些域名及其子域名。留空/不设置或填 `*` 则允许任意合规公网域名（仍必须验签并匹配 token 的 `h`/`p`） |
   | `PROXY_PATH_PREFIX` | 普通字符串 | 可选的路由路径前缀，例如 `8f3a9c2e7b1d4f60`（可多段如 `a/b`，不要带 `?` `#`）。配合下方触发规则，只有 `/<前缀>/...` 的请求会进入函数；需与 FluxDown 插件「路径前缀」完全一致。建议使用 16 位以上随机串，不要用业务词 |

   **重要**：环境变量保存后必须再点一次**部署**才生效；Secret 类型保存后不可查看，填错只能删除重建再部署。
4. 添加**触发规则**：
   - 未设置路径前缀时：条件为「HOST 等于 `your-proxy.example.com`」→ 执行函数 `eo-cdn-proxy`。
   - 设置了 `PROXY_PATH_PREFIX` 时：在**同一条触发规则**里添加两个条件（AND 关系）：
     - **HOST 等于** `your-proxy.example.com`
     - **URL Path 等于** `/<前缀>/*`（URL Path 支持通配符，`*` 匹配前缀下的任意路径）
     
     这样只有匹配前缀的请求才会进入函数；不匹配的请求不会执行函数，会继续按后续规则/默认回源处理，也不消耗边缘函数调用额度。
5. 触发规则保存后同样按控制台提示部署/生效。
6. 函数内部仍会做一次防御性前缀校验：如果直接命中函数但路径不以 `PROXY_PATH_PREFIX` 开头，返回 `404 Not Found`，不会读取密钥或回源。路径前缀仅影响路由，不会写入 token。

**强烈建议**：如果你的代理只服务固定几个源站，把 `ALLOWED_HOSTS` 设置好（例如只允许你的网盘直链域名）。不要留成任意公网域名后又把代理地址公开，否则即使有 token，也可能被用于访问其他站点（虽然仍需有效 token，但风险更大）。

### 第三步：配置七层规则（重要）

给代理域名 `your-proxy.example.com` 新建一条**七层规则 / 站点加速规则**，至少包含：

- **节点缓存 TTL：不缓存（No Cache）**；
- **不要使用「忽略查询字符串」的自定义 Cache Key**；如果已有此类缓存键规则，请删除；
- **Range 回源：开启**（保证大文件分段下载与续传）。

**为什么必须不缓存**：代理 URL 里真正区分文件和鉴权的是查询参数（例如 `fid`、`sign`、`token`）。如果缓存键忽略查询字符串、节点缓存又很长，会出现：

- 不同文件共用同一个缓存键，下载到错误内容；
- token 过期或无效的请求命中缓存，直接绕过函数验签。

代理本身就不适合做节点缓存；不缓存不会明显影响速度，却避免了串文件和鉴权绕过。

### 第四步：安装并配置 FluxDown 插件

**安装（任选一种）**

1. **安装 Release 包**：下载本仓库 Releases 里的 `.fxplug` 文件，在 FluxDown 中打开插件开发/安装入口，选择该 `.fxplug` 安装。
2. **开发模式安装**：FluxDown 的插件页启用开发模式后，选择本项目目录（目录根部有 `manifest.json`）。
3. **自行打包**：`npm run pack` 后安装生成的 `dist/zz-eo-cdn-proxy@fluxdown-resolver-1.0.2.fxplug`。

**配置插件**（安装后点插件行的齿轮）：

| 设置项 | 填写内容 |
|---|---|
| **CDN 代理地址** | 你的代理域名，例如 `your-proxy.example.com` 或 `https://your-proxy.example.com`。不要带路径或查询参数。此项没有默认值，必须自己填写。 |
| **路径前缀（可选）** | 与 EdgeOne 环境变量 `PROXY_PATH_PREFIX` 一致的路由前缀，例如 `8f3a9c2e7b1d4f60`；首尾斜杠会自动去掉。留空表示不使用前缀。建议随机字符串，不要用业务词。 |
| **HMAC 密钥** | 与 EdgeOne 环境变量 `PROXY_SECRET` 完全一致的值。`password` 控件，仅保存在本机，不参与配置同步。 |
| **劫持链接列表** | 每行一条需要走代理的链接；精确匹配（不区分大小写），支持 `*` 通配符，`#` 开头为注释。 |
| **最大并发连接数** | 默认 `4`（范围 1–16）。EdgeOne 免费版并发过高容易返回 403/503；遇到限流可降到 2–3，或设为 1 强制单连接。 |
| **Token 有效时长（分钟）** | 默认 `720`（12 小时），范围 1–43200。每次任务开始或恢复时都会重新签发。 |

**劫持链接列表示例**

```text
# 精确匹配（包含查询参数）
https://files.example.com/download/abc123?sign=xyz

# 通配符：该目录下所有链接
https://files.example.com/releases/*

# 通配符：某域名下全部链接
https://*.example.com/*

# 通配符：动态子域名的下载路径
https://dl-*.example-cdn.com/download/*
```

匹配规则：

- 整行与**原始完整 URL** 比较（包括查询参数），不区分大小写；`*` 匹配任意长度字符（包括 `/`、`?`、`&` 等）。
- 只有 `*` 是通配符，`.`、`+`、`?`、`(` 等字符按字面量处理。
- 只处理 `https://` 链接；`http://`、IP 直连、`localhost` 及内网后缀会被跳过。
- 列表为空或未命中时本插件返回 `null`，不计算 token、不写日志、不发请求；FluxDown 会按**原始链接**直接下载（不会转交给其他解析器插件，见[多插件共存](#多插件共存重要)）。

### 第五步：验证

1. **手工生成一条链接**：用浏览器打开 `edgeone/token-generator.html`，填写原始下载链接、代理域名、密钥、有效时长，点击「生成 CDN 链接」。页面完全在本地计算，不会上传任何数据。
2. **命令行验证**（把 URL 换成你刚生成的代理链接）：

```bash
# 合法 token + Range 请求：预期 HTTP 206（若源站不支持 Range 则 200）
curl -i -H "Range: bytes=0-1023" "https://your-proxy.example.com/dl-abc123.example-cdn.com/download/?fid=1&sign=abc&token=..."

# 不带 token：预期 401 Missing token
curl -i "https://your-proxy.example.com/dl-abc123.example-cdn.com/download/?fid=1&sign=abc"
```

3. **在 FluxDown 中验证**：把一个在劫持列表里的链接加入下载任务，日志中应出现类似 `已改写为 CDN 代理链接`；不在列表里的链接应无改写日志、直连下载。

---

## Token 协议

如果你想用其他语言或平台实现代理端，只要遵守下面的协议即可与插件配合。

**插件设置 `secret`** 必须与代理端读取的密钥一致。生成 token：

```text
payload    = JSON({
  "jti": 16位十六进制随机串,
  "exp": Unix秒级过期时间,
  "h":   目标主机（小写，如 dl-abc123.example-cdn.com）,
  "p":   目标路径（以 / 开头，如 /download/）
})
payloadB64 = base64url(UTF-8(JSON.stringify(payload)))   // 去掉末尾 '='
sigHex     = hex_lowercase(HMAC-SHA256(key=UTF-8(secret), message=UTF-8(payloadB64)))
token      = payloadB64 + "." + sigHex
```

**目标绑定（v1.0.1 起）**：`h` 和 `p` 存在签名保护的 payload 里，代理端必须比较请求路径中提取出的目标主机/路径与 `h`/`p` 是否完全一致，不一致返回 `403 Token target mismatch`；缺少 `h`/`p` 的旧 token 返回 `403 Malformed payload`。这样即使代理链接被转发，对方也不能把域名或路径换成别的站点继续使用你的代理额度。

**代理 URL 格式**：

```text
https://<代理域名>[/<路径前缀>]/<目标域名><目标路径>?<原查询参数去掉 token>&token=<token>
```

- 若配置了路径前缀，代理端应先校验并剥离 `/<路径前缀>`，再解析目标域名与目标路径；token 的 `h`/`p` 只绑定目标主机与目标路径，不包含路径前缀。

- 目标域名从路径第一段提取，必须为合法公网 https 域名；转发时从查询参数中删除 `token`，保留其余参数与编码。
- 代理端读取密钥：EdgeOne 边缘函数中是**全局对象** `env.PROXY_SECRET`（不是函数第二参数，也不是 `context.env`）。
- 建议校验 `exp` 时用秒级时间戳比较，并做常量时间签名比较。

**代理端状态码约定（本项目实现）**：

| 状态码 | 响应正文 | 含义 |
|---|---|---|
| 401 | `Missing token` | URL 没有 `token` 参数 |
| 500 | `ENV_MISSING: ...` | 未读取到 `PROXY_SECRET`（环境变量未配置或未部署） |
| 403 | `Malformed token` / `Invalid signature` / `Token expired` / `Malformed payload` | token 格式、签名、有效期校验失败，或旧版 token 缺少 `h`/`p` 绑定 |
| 403 | `Token target mismatch` | token 中绑定的目标主机/路径与请求 URL 不一致 |
| 404 | `Not Found` | 配置了 `PROXY_PATH_PREFIX`，但请求路径不以该前缀开头 |
| 403 | `Target host not allowed` | 目标域名非法、内网地址或被 `ALLOWED_HOSTS` 拒绝 |
| 502 | `UPSTREAM_ERROR (stage=...)` | 回源失败；`stage` 表示失败阶段，便于排查日志 |
| 206/200 | 源站响应 | 正常代理 |

---

## 常见问题排查

### 1. 所有探测都返回 545

EdgeOne 的 545 表示**边缘函数执行异常**（通常是运行时错误），不是源站错误。常见原因：

- 入口写成了 Cloudflare Workers 风格的 `export default async function (request, env)` —— EO 边缘函数必须用 `addEventListener('fetch', event => { event.respondWith(handleRequest(event.request)); })`；
- 把 `env` 当函数参数接收或读取 `context.env.PROXY_SECRET` —— EO 中是全局对象 `env.PROXY_SECRET`；
- 调用了未定义的函数 / 变量（如 `hmacHex` 没有定义）导致 `ReferenceError`；
- 环境变量或代码修改后没有点**部署**；
- 函数抛出了未捕获异常（网络错误、超时等）。

**排查方式**：在 EdgeOne 控制台查看该函数的日志/监控，用响应头中的 `X-NWS-LOG-UUID` 或时间窗口筛选；本项目函数 `catch` 里会输出带 `[eo-cdn-proxy][stage=...]` 的一行错误日志，能定位到具体阶段（读取密钥、验签、解析域名、回源等）。

### 2. 返回 403 `Invalid signature`

- FluxDown 插件里的「HMAC 密钥」与 EdgeOne 环境变量 `PROXY_SECRET` 不一致；
- 修改了 EO 环境变量但没有重新部署；
- 复制时带了不可见空格或换行（插件会自动 `trim`，但 EO 侧如果带空格仍会不匹配）；
- 用了旧 token 或误用了其他环境/站点的密钥。

建议：重新生成一个 64 位十六进制密钥，在 EO 环境变量里设为 `PROXY_SECRET`，保存→**部署**，然后在 FluxDown 插件设置中粘贴同一个值（前后不要有空格），再重新开始/恢复任务（会重新签发 token）。

**另外**：若返回 403 `Token target mismatch`，说明 token 中绑定的目标主机或路径与 URL 中的不一致。常见于手动改动了代理链接的域名/路径，或插件与边缘函数版本不一致（v1.0.1 起两者都要求 token 带 `h`/`p` 绑定）。请同时更新插件与边缘函数并重新部署，然后重新开始/恢复任务。

### 3. 返回 403 `Token expired`

Token 已超过设置的有效时长。重新开始/恢复任务即可重新签发；如果长时间下载经常中断后过期，可适当增大「Token 有效时长」，但不宜设置过长。

### 4. 返回 403 `Target host not allowed`

- 原始链接是 `http://`、IP 直连或内网域名；
- 原始链接的域名不在 `ALLOWED_HOSTS` 白名单内；
- 想代理新的域名时，记得把该域名（后缀）加入 EO 环境变量 `ALLOWED_HOSTS` 并重新部署，或者清空该变量。

### 5. FluxDown 分段下载不了 / 日志出现 403、503 后降为单连接

EdgeOne 免费版对同一域名的并发连接较敏感，高并发时边缘节点会返回 `503 Service Temporarily Unavailable` 或 `403`，函数偶尔返回 `502 UPSTREAM_ERROR (stage=upstream-fetch)`。FluxDown 的自适应引擎会因此把连接数逐级降到 1，并**记住**这个域名的连接上限（通常 24 小时），之后新任务也只敢用 1 条连接。

处理方式：

1. 插件设置「最大并发连接数」保持 `4`；如果仍频繁 403/503，可尝试 `2` 或 `3`；设为 `1` 表示强制单连接。
2. 不要同时开太多下载任务：多个任务的总并发会叠加，更容易触发限流。
3. 如果连接已被 FluxDown 记成 1：在 FluxDown「设置 → 下载 → 连接 → 已学习的服务器策略」里清空（或类似「清空已学习策略」入口），再重新开始任务；切换代理域名或出口 IP 后也建议清空一次。
4. 多域名（如 `cdn1`、`cdn2` 两个子域名）如果解析到同一组 EdgeOne 节点、共用同一函数，并不会提升单文件速度，反而增加限流概率；只建议作为备用切换。

### 6. `probes failed: plain GET=403`

如果探测请求本身没有带有效 token，函数按设计返回 403/401，这是正常的。验证时请使用生成器或插件生成带 token 的完整链接。

### 7. 下载到的文件内容不对 / 过期 token 仍能下载

检查代理域名的七层规则是否**关闭了节点缓存**并删除了忽略查询字符串的 Cache Key，参见[第三步](#第三步配置七层规则重要)。同时确认函数返回头已被强制改为 `private, no-store`（本项目函数代码已处理）。

---

## 注意事项与安全建议

1. **不要公开你的代理域名、密钥和控制台凭证**。公开仓库只应包含示例域名；部署后的真实域名、`PROXY_SECRET`、Cloudflare/EdgeOne 的 API 凭证等一律不要写进代码、截图或 Issue。
2. **密钥强度**：`PROXY_SECRET` 至少 32 字节随机数；不要用生日、手机号、简单字符串。怀疑泄露时立即在 EdgeOne 重建环境变量并重新部署，同时更新 FluxDown 插件设置。
3. **限制目标域名**：强烈建议设置 `ALLOWED_HOSTS`，只允许实际需要的源站域名后缀。即使 token 泄露，也能限制代理不被用于访问其他站点。
4. **Token 不是加密**：URL 中的 `token` 和原始参数对中间链路和接收方可见；token 只用于证明「该请求由持有密钥的人签发且在有效期内」，并绑定目标主机与路径（v1.0.1 起）。查询参数（如 `fid`、`sign`）未纳入签名，拿到代理链接的人仍可修改同一路径下的查询参数；请结合 `ALLOWED_HOSTS` 与较短有效期使用，不要用它保护高度敏感内容。
5. **本地生成器的 Cookie**：`token-generator.html` 为了便利会把**代理域名、有效时长、路径前缀和密钥**一起保存在本机 Cookie + localStorage 中自动填充，前端页面无法给 Cookie 加 `HttpOnly`。请只在可信设备使用；公共电脑上取消勾选「记住」或点「清空」，或者直接不用页面、只靠 FluxDown 插件。不要把带真实密钥的页面部署到公网。
6. **不要使用默认占位域名直接发请求**：`your-proxy.example.com` 只是示例，必须换成你自己的域名。
7. **免费套餐限制**：EdgeOne 免费版的边缘函数调用次数、CPU 时间、并发和流量均有额度/限制，且可能调整；高并发时可能限流或失败。需要稳定的大流量请参考官方套餐说明。
8. **合规使用**：仅用于你有权访问、且有权通过代理下载的内容与链接。遵守目的地网站的服务条款、版权与当地法律法规；不要用于盗版、绕过 DRM/付费、入侵、扫描、攻击或任何违法用途。请遵守 EdgeOne 与 FluxDown 的服务协议。
9. **域名与备案**：使用中国大陆节点时，域名通常需要按法规完成 ICP 备案；海外节点亦须遵守适用法律与平台规则。请自行确认并承担域名、备案、DNS 配置责任。
13. **路径前缀不是安全边界**：SSL 证书与 CT 日志只公开域名，不包含路径；随机路径前缀可以降低被扫描器直接命中函数的概率，但任何一条代理链接、日志或截图都会暴露它。不要把路径前缀当作密码，核心防护仍是 HMAC token、`h/p` 目标绑定、`ALLOWED_HOSTS` 与短 TTL。

### 多插件共存（重要）

FluxDown 的解析器插件按 `manifest.json` 的 `match.urls` 匹配。同一条链接同时匹配多个已启用的解析器插件时，引擎**只会为它绑定一个解析器**，而不是依次尝试：

- **交互式下载**：会弹出插件选择框，由你选择；可按站点记住选择（「设置 → 扩展 → 站点默认」）。
- **无人值守下载**（RSS、远程派发等）：使用站点默认；没有设置默认时取 `identity` 字典序最小的插件。
- 本插件使用 `match.urls: ["http*"]` 且 `identity` 以 `zz-` 开头，所以**默认绑定和无人值守选择时通常排在最后**，让位给 GitHub 加速、音乐解析等其他解析器插件。
- **但这不是“未命中就交给下一个插件”**：一旦某条链接绑定到本插件（你手动选了本插件、把它设成了该站点默认，或它是唯一匹配的解析器），本插件对不在劫持列表的链接会返回 `null`，FluxDown 会按**原始链接**直接下载，**不会再去调用其他解析器插件**。如果你希望某个站点固定由其他插件解析，请在「站点默认」里指定，或在弹窗中选择正确的插件。
- **为什么不改用拦截器的 `prepare` 阶段？** FluxDown 的 `RequestPatch.url` 明确要求**同主机、同协议**，本插件需要把源站域名改写为自己的代理域名（跨主机），所以必须用 resolver；这是引擎限制下的取舍。
- 如果无法接受该限制，可以自行把 `manifest.json` 的 `match.urls` 从 `["http*"]` 收窄为只匹配你实际要劫持的源站（例如 `["https://dl-*.example-cdn.com/*"]`），这样就不会与其他插件的匹配范围重叠；代价是每换一个源站都要更新 manifest 并重新安装插件。
11. **修改规则或环境变量后要部署**：EdgeOne 边缘函数的代码、环境变量、触发规则，以及七层规则，修改后都需要保存并等待生效/部署；必要时在控制台查看状态。
12. **日志与隐私**：插件日志只记录被改写链接的域名和路径，不输出密钥、token 或完整查询参数；EdgeOne 函数日志可能包含错误堆栈，请勿公开分享包含敏感信息的日志。

---

## 免责声明

本项目按「现状」提供，不附带任何明示或暗示的担保，包括但不限于适销性、特定用途适用性、无侵权及可用性保证。

- 本项目仅提供下载链接改写与代理的技术实现示例；作者**不托管、不提供、不认可**任何具体下载内容或第三方资源。
- 使用者应自行确保对所代理的链接、内容、域名、EdgeOne 站点与 FluxDown 插件拥有合法权利，并遵守所有适用的法律法规、平台规则与第三方服务条款。因使用或滥用本项目（包括但不限于代理违法内容、侵犯版权、绕过访问控制、泄露密钥、违反套餐规则、域名被吊销、账号被封禁等）造成的一切后果与责任，由使用者自行承担，作者不承担任何责任。
- 第三方名称（如 FluxDown、EdgeOne、腾讯云等）仅用于说明兼容性或部署环境，相关商标归其各自权利人所有；本项目与这些公司/项目无隶属或背书关系。
- 本项目的安全机制（HMAC token、过期时间、域名白名单、SSRF 过滤等）只能降低风险，不能保证绝对安全；请自行审查代码并在生产环境前做充分测试与加固。
- 使用本项目即表示你已阅读、理解并同意上述内容；如不同意，请勿使用。

---

## 开发与测试

需要 Node.js 18+，无第三方依赖。

```bash
npm test        # 运行插件单元测试 + EdgeOne 边缘函数模拟测试
npm run pack    # 生成 dist/zz-eo-cdn-proxy@fluxdown-resolver-1.0.2.fxplug
```

- 插件测试在模拟的 QuickJS 沙箱（没有 `URL` / `TextEncoder` / `crypto` / `setTimeout`）中加载 `resolver.js`，验证匹配、token 签名、TTL、并发上限、配置错误提示和仓库隐私扫描。
- 函数测试通过模拟 `addEventListener` / `env` / `fetch` 运行 `edgeone/edge-function.js`，覆盖 401/403/404/500/502/206、HEAD、Range、ALLOWED_HOSTS、`PROXY_PATH_PREFIX`、动态域名与响应头清理。

调试建议：先用 `edgeone/token-generator.html` 生成一条链接手工 `curl` 验证函数；再在 FluxDown 里用 MCP 或界面新建任务观察日志。

---

## 发布与上架

**GitHub Release**：把 `manifest.json` 的 `version` 改为新版本（严格 `MAJOR.MINOR.PATCH`），提交后打标签并推送，例如：

```bash
git tag v1.0.0
git push origin v1.0.0
```

仓库自带 `.github/workflows/release.yml`，会在标签推送时运行测试、打包 `.fxplug` 并创建 Release（附件恰好一个 `.fxplug`）。

**上架 FluxDown 插件市场**（[fluxdown-plugin-index](https://github.com/zerx-lab/fluxdown-plugin-index)）：

1. 确认已有公开 GitHub Release，且附件恰好一个 `.fxplug`（非草稿、非预发布）。
2. Fork `zerx-lab/fluxdown-plugin-index`，在 `registry.json` 的插件数组中追加：

   ```json
   { "id": "zz-eo-cdn-proxy@fluxdown-resolver", "repo": "GSJNZH/fluxdown-eo-cdn-proxy", "tags": ["resolver", "proxy", "cdn", "edgeone"] }
   ```

3. 提交 PR；`registry-check` 机器人会下载你的 Latest Release 做完整准入校验并评论结果，维护者审核合并后 Stage 自动收录。之后发新 Release 即自动更新，无需再提 PR。

> 把仓库改成自己的用户名/仓库名时，请同步修改上面的 `repo` 字段；`id` 必须与 `manifest.json` 的 `identity` 完全一致。每个仓库只能发布一个插件。

---

## License

[MIT](./LICENSE)
