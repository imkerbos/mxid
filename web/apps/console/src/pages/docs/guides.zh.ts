// Integration guides — Chinese content. Type definitions live in
// ./types.ts; per-language content files only export GUIDES.

import type { Guide } from './types'

export const GUIDES: Guide[] = [
  /* ─────────────── 部署 / Ops ─────────────── */
  {
    slug: 'prod-deploy',
    app: '生产环境部署',
    protocol: 'deploy',
    difficulty: 2,
    tags: ['部署', 'nginx', '单域名', 'TLS'],
    summary: 'MXID 推荐单域名 path-routing：一个 https 域名跑 portal + console + API + 协议端点。',
    steps: [
      {
        title: '1. 域名规划',
        body: `**单域名模型**（推荐 80% 场景）：

\`\`\`
https://id.example.com/             ← portal SPA（用户登录页）
https://id.example.com/admin/       ← console SPA（管理端）
https://id.example.com/api/         ← REST API
https://id.example.com/protocol/    ← OIDC / SAML / CAS endpoint
\`\`\`

issuer = portal_url = 同一个域名。OIDC \`iss\` claim 和 SAML EntityID 都用这个。

**关键约束**：\`issuer_url\` **必须** = portal 用户看到的域名，否则 RP 校验 \`iss\` 会失败。`,
      },
      {
        title: '2. 后端 config.prod.yaml',
        body: `\`\`\`yaml
server:
  port: 8080
  mode: release
  issuer_url:  "https://id.example.com"
  portal_url:  "https://id.example.com"
  console_url: "https://id.example.com/admin"

session:
  cookie_secure: true        # https 强制
  cookie_domain: "id.example.com"

crypto:
  # 32-byte AES-256 master key，必须用 env override
  # export MXID_CRYPTO_KEY_ENCRYPTION_KEY=<base64>
  key_encryption_key: ""
\`\`\``,
      },
      {
        title: '3. nginx 反向代理',
        body: `\`\`\`nginx
server {
  listen 443 ssl http2;
  server_name id.example.com;

  ssl_certificate     /etc/letsencrypt/live/id.example.com/fullchain.pem;
  ssl_certificate_key /etc/letsencrypt/live/id.example.com/privkey.pem;

  # —— Portal SPA build（用户登录页）——
  root /var/www/mxid/portal;
  index index.html;
  location / {
    try_files $uri /index.html;
  }

  # —— Console SPA build（管理端）——
  location /admin/ {
    alias /var/www/mxid/console/;
    try_files $uri $uri/ /admin/index.html;
  }

  # —— Backend（API + 协议 endpoint）——
  location ~ ^/(api|protocol|openapi)/ {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For  $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_read_timeout 60s;
  }
}

# HTTP → HTTPS 重定向
server {
  listen 80;
  server_name id.example.com;
  return 301 https://$host$request_uri;
}
\`\`\``,
      },
      {
        title: '4. 前端 build',
        body: `\`\`\`bash
# Portal
cd web/apps/portal
pnpm build
# 产出 dist/ → 拷到 /var/www/mxid/portal/

# Console
cd web/apps/console
pnpm build
# 产出 dist/ → 拷到 /var/www/mxid/console/
\`\`\`

**Console base path 调整**：因为部署在 \`/admin/\`，build 前在 \`vite.config.ts\` 设 \`base: '/admin/'\`，否则静态资源 404。`,
      },
      {
        title: '5. 双域名变体（可选）',
        body: `如果想把 console 放到独立域名（内网/VPN 限制）：

\`\`\`yaml
server:
  issuer_url:  "https://id.example.com"
  portal_url:  "https://id.example.com"
  console_url: "https://admin-id.example.com"
\`\`\`

\`admin-id.example.com\` 单独 nginx server block，root 指 console build，可加 IP 白名单 / mTLS。issuer 和 portal 保持原域名不变。

**注意**：跨域 cookie 不能共享 — console 和 portal 必须各自登录。当前实现 cookie 绑定到 \`portal_url\` 域，**双域名场景需要后续做 token 跨域桥接**（目前未实现，建议先用单域名）。`,
      },
      {
        title: '6. 验证清单',
        body: `\`\`\`
✓  https://id.example.com/                       portal 登录页
✓  https://id.example.com/admin/                 console 管理页
✓  https://id.example.com/api/v1/system/info     返回正确 URLs
✓  https://id.example.com/health                 backend 健康
✓  OIDC discovery（全局）：
    https://id.example.com/protocol/oidc/.well-known/openid-configuration
✓  SAML metadata（per app）：
    https://id.example.com/protocol/saml/<app_code>/metadata
✓  CAS login（per app）：
    https://id.example.com/protocol/cas/<app_code>/login?service=...
\`\`\`

\`system/info\` 输出应该是：
\`\`\`json
{
  "issuer_url":  "https://id.example.com",
  "portal_url":  "https://id.example.com",
  "console_url": "https://id.example.com/admin"
}
\`\`\``,
      },
    ],
    notes: [
      'crypto.key_encryption_key 务必用 env 注入，不要写进 yaml 提交仓库',
      'cookie_secure=true 后必须走 https，否则浏览器拒收 cookie 会全程登录失败',
      '反代必须传 X-Forwarded-Proto，否则 backend 生成的回调 URL 用 http 不是 https',
      '升级 console base path 后清浏览器缓存，否则旧 /assets/ 路径会 404',
    ],
  },

  /* ─────────────── 协议参考 ─────────────── */
  {
    slug: 'oidc-protocol-reference',
    app: 'OIDC 协议参考',
    protocol: 'oidc',
    difficulty: 1,
    tags: ['协议', '参考', 'OpenID Connect'],
    summary: 'MXID 实现 OpenID Connect Core 1.0 + Discovery 1.0。端点全局共享，应用通过 client_id 区分。',
    steps: [
      {
        title: '1. Endpoint 总览',
        body: `所有 OIDC endpoint 在 MXID 是**全局**的（不带 app_code），多个应用共享同一组 URL，通过 \`client_id\` 区分。

\`\`\`
Issuer                {{ISSUER}}/protocol/oidc
Discovery             {{ISSUER}}/protocol/oidc/.well-known/openid-configuration
JWKS                  {{ISSUER}}/protocol/oidc/jwks

Authorize             {{ISSUER}}/protocol/oidc/authorize        GET / POST
Token                 {{ISSUER}}/protocol/oidc/token            POST
UserInfo              {{ISSUER}}/protocol/oidc/userinfo         GET / POST
Revocation            {{ISSUER}}/protocol/oidc/revoke           POST  (RFC 7009)
Introspection         {{ISSUER}}/protocol/oidc/introspect       POST  (RFC 7662)
End Session           {{ISSUER}}/protocol/oidc/end-session      GET   (OIDC RP-Initiated Logout)
\`\`\``,
      },
      {
        title: '2. Discovery 文档（OIDC Discovery 1.0）',
        body: `任何 OIDC RP 集成 MXID，第一步都是拉这一份 JSON：

\`\`\`bash
curl {{ISSUER}}/protocol/oidc/.well-known/openid-configuration
\`\`\`

关键字段：

\`\`\`json
{
  "issuer": "{{ISSUER}}/protocol/oidc",
  "authorization_endpoint": "{{ISSUER}}/protocol/oidc/authorize",
  "token_endpoint": "{{ISSUER}}/protocol/oidc/token",
  "userinfo_endpoint": "{{ISSUER}}/protocol/oidc/userinfo",
  "jwks_uri": "{{ISSUER}}/protocol/oidc/jwks",
  "end_session_endpoint": "{{ISSUER}}/protocol/oidc/end-session",
  "response_types_supported": ["code"],
  "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
  "id_token_signing_alg_values_supported": ["RS256"],
  "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "private_key_jwt", "none"],
  "code_challenge_methods_supported": ["S256"],
  "backchannel_logout_supported": true,
  "scopes_supported": ["openid", "profile", "email", "phone", "address", "groups", "offline_access"]
}
\`\`\`

**当前引擎能力矩阵**（zitadel/oidc v3）：

| 项 | 支持情况 |
|----|----------|
| \`response_type\` | **仅 \`code\`**（授权码 + PKCE S256）。implicit / hybrid 已在 v1.2.0 移除（OAuth 2.1） |
| \`grant_type\` | \`authorization_code\`、\`refresh_token\`、\`client_credentials\` |
| 客户端认证 | \`client_secret_basic\`、\`client_secret_post\`、\`private_key_jwt\`、\`none\`（公共客户端 + PKCE） |
| **不支持** | \`client_secret_jwt\`（HS256）—— 密钥单向 bcrypt 存储无法 HMAC；请用 \`private_key_jwt\` |
| refresh token | 必须请求 **\`offline_access\`** scope 才签发 |
| 后台通道登出 | 支持（离职 / JIT 到期强制登出下游应用） |

⚠️ **反代必须传 \`X-Forwarded-Proto: https\`**（Helm 值 \`routing.forwardedProtoHttps\`；nginx 在每个 \`location\` 里显式 \`proxy_set_header\`）。TLS 在边缘卸载后后端只看到 http，与 https issuer 不匹配 → discovery / authorize 全部 **403**（客户端常表现为 \`ParseException: Unexpected token <!doctype html>\`，因为 403 落到了 SPA 的 index.html）。`,
      },
      {
        title: '3. JWKS（签名公钥）',
        body: `RP 验证 id_token 签名时从这里拉公钥：

\`\`\`bash
curl {{ISSUER}}/protocol/oidc/jwks
\`\`\`

返回标准 JWK Set。MXID 用 RS256，每个租户独立密钥对（per-tenant rotation），\`kid\` 字段用于 RP 选择对应公钥。`,
      },
      {
        title: '4. Authorize 请求（典型 code flow + PKCE）',
        body: `\`\`\`
GET {{ISSUER}}/protocol/oidc/authorize?
    response_type=code
    &client_id=<your_client_id>
    &redirect_uri=<your_callback>
    &scope=openid+profile+email
    &state=<csrf_token>
    &code_challenge=<base64url(sha256(verifier))>
    &code_challenge_method=S256
    &nonce=<random>
\`\`\`

\`code_challenge_method=plain\` **不支持**（OAuth 2.1 BCP 强制 S256）。

公共客户端（SPA / 移动 app）：\`client_secret\` 留空，仅 PKCE 验证。`,
      },
      {
        title: '5. Token 交换',
        body: `\`\`\`bash
curl -X POST {{ISSUER}}/protocol/oidc/token \\
  -d "grant_type=authorization_code" \\
  -d "code=<from_callback>" \\
  -d "redirect_uri=<same_as_authorize>" \\
  -d "client_id=<id>" \\
  -d "client_secret=<secret>" \\
  -d "code_verifier=<original_verifier>"
\`\`\`

返回：\`access_token\`、\`id_token\`（RS256 签名 JWT）、\`expires_in\`、\`token_type=Bearer\`。**\`refresh_token\` 只有在 authorize 请求带了 \`offline_access\` scope 时才会返回** —— 这是「拿不到 refresh token」最常见的原因。

\`access_token\` 是**不透明 bearer token**（不是 JWT），别在本地解析；资源服务器走 \`/introspect\`（RFC 7662）校验。这是有意为之：不透明 token 可即时吊销，自包含 JWT 则要等过期。`,
      },
      {
        title: '6. id_token 含 tenant_code',
        body: `多租户消歧：每个 id_token / userinfo 自动注入 \`tenant_code\` claim。

\`\`\`json
{
  "sub": "alice@acme",
  "preferred_username": "alice",
  "email": "alice@example.com",
  "tenant_code": "acme",
  "iss": "{{ISSUER}}/protocol/oidc",
  "aud": "<client_id>",
  "iat": 1733678400,
  "exp": 1733679300
}
\`\`\`

共享应用（cross-tenant）务必读 \`tenant_code\` 区分用户来源。`,
      },
      {
        title: '7. 角色权限（app_roles claim）',
        body: `用户对该应用的**有效角色 code** 以 \`app_roles\` claim（字符串数组）注入 id_token 和 userinfo：

\`\`\`json
{ "sub": "alice@acme", "app_roles": ["admin", "dev"] }
\`\`\`

- **JIT 临时提权的角色排在数组最前**（\`app_roles[0]\`）。取"单个主角色"的 SP（如 Grafana 的 \`role_attribute_path\`）读 \`app_roles[0]\` 即拿到当前提权角色；求权限并集的 SP（如 Jenkins matrix）遍历整个数组即可。
- 角色到期（JIT 授权失效）后，该角色自动从 \`app_roles\` 消失。
- 无任何角色绑定时回退到应用的默认角色。
- SP 侧示例（Grafana generic_oauth）：\`role_attribute_path: app_roles[0] == 'admin' && 'Admin' || 'Viewer'\`。`,
      },
      {
        title: '8. End Session（RP-Initiated Logout）',
        body: `\`\`\`
GET {{ISSUER}}/protocol/oidc/end-session?
    id_token_hint=<id_token>
    &post_logout_redirect_uri=<your_app_url>
    &state=<optional>
\`\`\`

会清除 MXID 端用户会话，然后重定向回 \`post_logout_redirect_uri\`。`,
      },
    ],
    notes: [
      'access_token 是不透明 bearer token（走 /introspect 校验，可即时吊销）；id_token 才是 RS256 签名 JWT —— 别去解析 access_token',
      'access_token 默认 15m（900s）、refresh_token 默认 7d（604800s）、id_token 默认 1h；每个应用可在协议信息 tab 的 token_endpoint TTL 字段（protocol_config.access_token_ttl / refresh_token_ttl）覆盖',
      'refresh_token 必须请求 offline_access scope 才会签发',
      'client_secret_jwt 不支持（密钥 bcrypt 单向存储）；JWT 客户端认证请用 private_key_jwt',
      'response_type 仅 code —— implicit / hybrid 已在 v1.2.0 移除，改 protocol_config 也开不回来',
      '同一个用户在不同 app 下 sub 可能不同：subject_strategy=pairwise 会按 client_id hash',
      '反代必须传 X-Forwarded-Proto: https，否则整个 OIDC 面 403',
    ],
  },
  {
    slug: 'saml-protocol-reference',
    app: 'SAML 协议参考',
    protocol: 'saml',
    difficulty: 2,
    tags: ['协议', '参考', 'SAML 2.0'],
    summary: 'MXID 实现 SAML 2.0 Web Browser SSO Profile。每个 SAML 应用一组 endpoint（per app_code）。',
    steps: [
      {
        title: '1. Endpoint 总览',
        body: `SAML endpoint **按 app_code 隔离**，每个应用有自己的 metadata / SSO / SLO URL。

\`\`\`
IDP Metadata          {{ISSUER}}/protocol/saml/<app_code>/metadata      GET
SSO Redirect          {{ISSUER}}/protocol/saml/<app_code>/sso           GET  (HTTP-Redirect binding)
SSO POST              {{ISSUER}}/protocol/saml/<app_code>/sso           POST (HTTP-POST binding)
SLO                   {{ISSUER}}/protocol/saml/<app_code>/slo           GET / POST
\`\`\`

把 \`<app_code>\` 换成 console 里创建应用时填的编码，例如 \`jira\` / \`confluence\` / \`aws\`。`,
      },
      {
        title: '2. IDP Metadata',
        body: `每个 SAML SP 配置时都需要 IDP metadata XML：

\`\`\`bash
curl {{ISSUER}}/protocol/saml/jira/metadata
\`\`\`

XML 包含：
- \`<EntityDescriptor entityID="{{ISSUER}}">\` —— **IdP EntityID 就是 issuer 根**（不带 \`/protocol/saml/...\` 后缀），且**所有 SAML 应用共用同一个 EntityID**，按应用变化的只有 SSO / SLO 地址
- \`<KeyDescriptor use="signing">\` 公钥
- \`<SingleSignOnService>\` Redirect + POST binding
- \`<SingleLogoutService>\`
- \`<NameIDFormat>\` 列表（emailAddress / persistent / transient）

**两种交付方式**：
1. **Metadata URL**（推荐）：把 \`{{ISSUER}}/protocol/saml/jira/metadata\` 直接给 SP，SP 会定时拉取更新
2. **Metadata XML**：浏览器打开 URL 下载 → 上传到 SP 配置`,
      },
      {
        title: '3. SP 端配置必填项',
        body: `给到 SP 管理员的清单：

\`\`\`
IDP Entity ID:        {{ISSUER}}                        ← issuer 根，所有 SAML 应用相同
SSO URL (Redirect):   {{ISSUER}}/protocol/saml/<app_code>/sso
SSO URL (POST):       {{ISSUER}}/protocol/saml/<app_code>/sso
SLO URL:              {{ISSUER}}/protocol/saml/<app_code>/slo
X.509 Cert:           从 metadata <ds:X509Certificate> 复制
NameID Format:        urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress (推荐)
Signature Algorithm:  RSA-SHA256
\`\`\`

console 端 app.\`protocol_config\` 填：
\`\`\`json
{
  "acs_url": "https://<sp-domain>/saml/acs",
  "sp_entity_id": "https://<sp-domain>",
  "name_id_format": "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
  "attribute_mapping": {
    "email": "email",
    "display_name": "displayName"
  },
  "session_ttl": 28800
}
\`\`\`

\`session_ttl\`（秒，默认 28800 即 8 小时）会作为 SessionNotOnOrAfter 写进断言，且不晚于用户在 MXID 的登录到期时间；设为 0 则不写。取值：0，或 300–7776000。`,
      },
      {
        title: '4. Attribute 默认输出',
        body: `Attribute 的 \`Name\` 由 \`attribute_mapping\` 决定。**默认映射**：\`username→uid\`、\`email→mail\`、\`display_name→displayName\`、\`phone→telephoneNumber\`。另外 \`username\`（原值）与 \`tenant_code\` 始终注入。默认配置下 Assertion：

\`\`\`xml
<saml:AttributeStatement>
  <saml:Attribute Name="uid">
    <saml:AttributeValue>alice</saml:AttributeValue>
  </saml:Attribute>
  <saml:Attribute Name="mail">
    <saml:AttributeValue>alice@example.com</saml:AttributeValue>
  </saml:Attribute>
  <saml:Attribute Name="displayName">
    <saml:AttributeValue>Alice</saml:AttributeValue>
  </saml:Attribute>
  <saml:Attribute Name="username">
    <saml:AttributeValue>alice</saml:AttributeValue>
  </saml:Attribute>
  <saml:Attribute Name="tenant_code">
    <saml:AttributeValue>acme</saml:AttributeValue>
  </saml:Attribute>
</saml:AttributeStatement>
\`\`\`

想换名字就改 \`attribute_mapping\`，例如 SP 期望 \`email\` 而非 \`mail\`，配 \`{"email":"email"}\` 即可。`,
      },
      {
        title: '5. 角色权限（多值 role 属性）',
        body: `用户对该应用的有效角色 code 作为一个**多值 Attribute** 输出，属性名由 \`role_attribute\` 决定（默认 \`roles\`；可改成 SP 惯例名 \`memberOf\` / \`groups\` / \`Role\`）：

\`\`\`xml
<saml:Attribute Name="roles">
  <saml:AttributeValue>admin</saml:AttributeValue>
  <saml:AttributeValue>dev</saml:AttributeValue>
</saml:Attribute>
\`\`\`

- **JIT 临时提权的角色排在最前**（第一个 \`AttributeValue\`）。
- 到期后该角色自动消失。SP 端按属性做权限映射（如 Jenkins SAML plugin 的 Group Attribute）。
- 在应用的 SAML 协议配置里设 \`"role_attribute": "memberOf"\` 即可对齐目标 SP。
- 角色填了 **SAML 取值**（应用的角色页签里设置）时，发出的是这个值而不是 code，供需要结构化值的 SP 使用，例如 AWS IAM 的 \`<角色 ARN>,<提供商 ARN>\`。OIDC 和 CAS 仍发 code。

**固定属性。** \`static_attributes\` 给每次断言加上固定的「属性名 → 值」，用于 SP 要求的常量设置（如 AWS 的 \`SessionDuration\`）。最多 20 条，名称不能与应用已发送的属性重名。`,
      },
      {
        title: '6. SLO（Single Logout）',
        body: `两种触发方向：

**IDP-initiated**：用户在 MXID portal 登出 → MXID 向所有 SP 推送 LogoutRequest
**SP-initiated**：用户在 SP 登出 → SP 向 \`{{ISSUER}}/protocol/saml/<app_code>/slo\` 发 LogoutRequest → MXID 清 session → 回复 LogoutResponse

SLO 依赖 SP 端实现完整，很多商业 SaaS（如 Jira Cloud）不支持 SLO。`,
      },
      {
        title: '7. 验证 metadata',
        body: `部署完成后浏览器直接打开应该看到 XML：

\`\`\`
{{ISSUER}}/protocol/saml/<app_code>/metadata
\`\`\`

返回 \`404 application not found\` 说明 app_code 不存在 / 协议类型不是 SAML。`,
      },
    ],
    notes: [
      'Assertion 默认签名（不强制加密 —— 走 HTTPS 即可）',
      'SP 端 AuthnRequest 是否要求签名取决于 SP 配置；MXID 当前不强制校验入站签名',
      'NameID 形态由 subject_strategy 控制（email / persistent_id / username_suffixed）',
    ],
  },
  {
    slug: 'cas-protocol-reference',
    app: 'CAS 协议参考',
    protocol: 'cas',
    difficulty: 2,
    tags: ['协议', '参考', 'CAS 3.0'],
    summary: 'MXID 实现 CAS Protocol 3.0。Ticket 验证简洁，老 Java / Python 应用首选。',
    steps: [
      {
        title: '1. Endpoint 总览',
        body: `CAS endpoint **按 app_code 隔离**：

\`\`\`
Login                 {{ISSUER}}/protocol/cas/<app_code>/login            GET
Validate (CAS 1.0)    {{ISSUER}}/protocol/cas/<app_code>/validate         GET
Service Validate      {{ISSUER}}/protocol/cas/<app_code>/serviceValidate  GET   (CAS 2.0, XML)
P3 Service Validate   {{ISSUER}}/protocol/cas/<app_code>/p3/serviceValidate GET (CAS 3.0, XML + attributes)
Logout                {{ISSUER}}/protocol/cas/<app_code>/logout           GET
\`\`\`

**推荐 P3**：CAS 3.0 才能在 ServiceResponse 里带 attributes。`,
      },
      {
        title: '2. 典型流程',
        body: `1. 用户访问 SP 受保护资源 → SP 重定向到 MXID：
\`\`\`
{{ISSUER}}/protocol/cas/<app_code>/login?service=<SP_callback_url>
\`\`\`

2. MXID 登录 → 重定向回 SP，URL 带 ticket：
\`\`\`
<SP_callback_url>?ticket=ST-xxxxxxxx
\`\`\`

3. SP 后端拿 ticket 反向调 MXID 验证（带外验证，防伪）：
\`\`\`
GET {{ISSUER}}/protocol/cas/<app_code>/p3/serviceValidate?
    service=<SP_callback_url>
    &ticket=ST-xxxxxxxx
\`\`\`

4. MXID 返回 XML，含用户信息 + attributes。`,
      },
      {
        title: '3. P3 ServiceValidate 响应示例',
        body: `attribute 标签名由 \`attribute_mapping\` 决定，**默认** \`email→mail\`、\`display_name→displayName\`、\`username→uid\`、\`phone→telephoneNumber\`；\`tenant_code\` 自动注入。默认配置下：

\`\`\`xml
<cas:serviceResponse xmlns:cas="http://www.yale.edu/tp/cas">
  <cas:authenticationSuccess>
    <cas:user>alice</cas:user>
    <cas:attributes>
      <cas:uid>alice</cas:uid>
      <cas:mail>alice@example.com</cas:mail>
      <cas:displayName>Alice</cas:displayName>
      <cas:tenant_code>acme</cas:tenant_code>
      <cas:roles>admin</cas:roles>
      <cas:roles>dev</cas:roles>
    </cas:attributes>
  </cas:authenticationSuccess>
</cas:serviceResponse>
\`\`\`

除 username/email/display_name/phone（按 mapping 改名）+ tenant_code 外，用户对该应用的**有效角色 code** 也作为**多值属性**输出（每个角色一个 \`<cas:roles>\` 元素）。属性名由 \`role_attribute\` 决定（默认 \`roles\`，可改 \`memberOf\` / \`groups\`）。**JIT 临时提权的角色排在最前**，到期自动消失。

失败：

\`\`\`xml
<cas:serviceResponse xmlns:cas="http://www.yale.edu/tp/cas">
  <cas:authenticationFailure code="INVALID_TICKET">
    ticket not found or expired
  </cas:authenticationFailure>
</cas:serviceResponse>
\`\`\``,
      },
      {
        title: '4. Ticket 生命周期',
        body: `- **Service Ticket（ST）** \`ST-...\`：一次性，签发到验证默认 30s 内有效（可在 \`protocol_config.ticket_ttl\` 改）
- 验证一次后立即作废（防重放）
- 同一 service URL 重复登录会签发新 ticket，旧 ticket 不会自动失效（直到 TTL）

⚠️ **\`service_urls\` 是 fail-CLOSED**：留空 = **拒绝所有登录**（\`invalid service URL\`），不是"任意放行"。接入前必须先登记至少一个 service URL。匹配规则：scheme + host（含端口）大小写不敏感精确匹配 + path 前缀匹配，所以一条 \`https://app.example.com/cas\` 同时覆盖 \`/cas\`、\`/cas/\`、\`/cas/foo\`；带 userinfo 的 URL 直接拒绝。`,
      },
      {
        title: '5. SP 端配置必填',
        body: `\`\`\`
CAS Server URL:       {{ISSUER}}/protocol/cas/<app_code>
CAS Protocol:         3.0（启用 P3）
Validate URL:         {{ISSUER}}/protocol/cas/<app_code>/p3/serviceValidate
Logout URL:           {{ISSUER}}/protocol/cas/<app_code>/logout
\`\`\`

console 端 app.\`protocol_config\`：
\`\`\`json
{
  "service_urls": ["https://<sp>/cas/callback"],
  "ticket_ttl": 30,
  "attribute_mapping": {
    "email": "mail",
    "display_name": "cn"
  }
}
\`\`\``,
      },
      {
        title: '6. 单点登出（CAS Logout）',
        body: `\`\`\`
GET {{ISSUER}}/protocol/cas/<app_code>/logout?service=<return_url>
\`\`\`

MXID 清 session 后重定向到 \`service\`（也必须在白名单）。

MXID 还实现了 **CAS 后台通道单点登出**：会记录用户登录过的每个 service，portal / console 登出时向各 SP 的登出端点（\`logout_url\`，未配则用记录的 service URL）POST \`logoutRequest\` XML（\`<samlp:SessionIndex>\` 带原 service ticket）。尽力而为投递，走 SSRF 防护的 HTTP 客户端。

反方向不行：SP 侧登出不会通知 MXID —— CAS 协议没这个通道，SP 需自己过期本地会话。`,
      },
    ],
    notes: [
      'CAS 协议简单但不带签名 —— 安全完全依赖 HTTPS + service URL 白名单',
      'service_urls fail-closed：留空 = 所有登录被拒（invalid service URL），接入前必须登记 SP 回调地址',
      'p3/serviceValidate 与 serviceValidate 的差异仅在 attributes —— 永远用 p3',
      'service URL 匹配：scheme+host 精确 + path 前缀，https://app.com.evil.com 这类前缀绕过不成立',
      '角色走 role_attribute（默认 roles，每角色一个元素，JIT 提权排最前）；组要显式配 group_attribute 才发（v1.7.0+）',
      '代理票据（PGT/PT）默认关闭，需在应用上开 proxy_enabled',
    ],
  },

  /* ─────────────── OIDC ─────────────── */
  {
    slug: 'jumpserver-cas',
    app: 'JumpServer',
    protocol: 'cas',
    difficulty: 2,
    tags: ['堡垒机', 'DevOps', 'CAS', '社区版', '实战验收'],
    summary: 'JumpServer v4 社区版 + CAS 全流程实战验收。社区版 OIDC/SAML 仅 EE，CAS 是最稳路径。',
    steps: [
      {
        title: '0. 协议选择',
        body: `\`\`\`
社区版（GPL）        CAS  ✓    OAuth2  ✓    LDAP  ✓    OIDC  ✗    SAML  ✗
企业版（EE）         CAS  ✓    OAuth2  ✓    LDAP  ✓    OIDC  ✓    SAML  ✓
\`\`\`

社区版唯一可用的成熟 SSO = **CAS**。`,
      },
      {
        title: '1. MXID Console 创建应用',
        body: `应用管理 → 新建应用：

- 协议：**CAS**
- 编码：自动生成的 \`app-xxxx\` 或自填（路径里就是这个）
- 名称：JumpServer
- **subject_strategy**：**必须显式选 \`username\`**

⚠️ **subject_strategy 坑**：协议默认值是 \`persistent_id\` (设置 → 协议默认值)，会输出用户内部 ID 数字串 (\`1\` \`2\`…) 作 CAS principal，JumpServer 拿到的用户名就是数字。建议:
- 私有 app：\`username\`
- 共享 app（跨 tenant）：\`username_suffixed\` 或 \`email\`

访问策略：至少加一条 \`allow public\`（让所有已登录用户能访问）。

**协议配置**：
\`\`\`json
{
  "service_urls": ["http://<jumpserver>/core/auth/cas/login/"],
  "ticket_ttl": 30,
  "attribute_mapping": {
    "username": "uid",
    "email": "mail",
    "display_name": "displayName",
    "phone": "telephoneNumber"
  }
}
\`\`\`

⚠️ **\`service_urls\` 不能留空**：它是 fail-closed，留空 = 所有登录被拒（\`invalid service URL\`）。填 JumpServer 的 CAS 落地地址 \`http://<jumpserver>/core/auth/cas/login/\`；匹配是 scheme+host 精确 + path 前缀，这一条足以覆盖 JumpServer 追加的 query。`,
      },
      {
        title: '2. MXID 端点（按 app_code 隔离）',
        body: `\`<APP>\` = 你在第 1 步看到的 \`code\` (e.g. \`app-u4zllixr\` 或自填 \`jumpserver\`)

\`\`\`
Server Root:   {{ISSUER}}/protocol/cas/<APP>/
Login:         {{ISSUER}}/protocol/cas/<APP>/login
P3 Validate:   {{ISSUER}}/protocol/cas/<APP>/p3/serviceValidate
Logout:        {{ISSUER}}/protocol/cas/<APP>/logout
\`\`\`

⚠️ **Server Root 必须末尾带 \`/\`**。django-cas-ng \`urljoin(SERVER_URL, "login")\` 走 RFC 3986 相对解析，没 \`/\` 会把最后一段 \`<APP>\` 当文件名替换成 \`login\` → 路径变成 \`/protocol/cas/login\` (缺 APP) → 404 application not found。`,
      },
      {
        title: '3. JumpServer Web 后台配置',
        body: `系统设置 → 认证设置 → **CAS** tab:

\`\`\`
CAS              ✓
服务端地址        {{ISSUER}}/protocol/cas/<APP>/    ← 末尾必带 /
回调地址          http://<your-jumpserver-public>   ← 根 URL 无路径
版本             3
映射属性          {"cas:user": "username", "mail": "email", "displayName": "name"}
同步注销          ✓
\`\`\`

⚠️ **服务端地址**: django-cas-ng \`urljoin(SERVER_URL, "login")\` 不加 \`/\` 会把 \`<APP>\` 当文件名替换成 \`login\` → URL 变成 \`/protocol/cas/login\` → 404。

⚠️ **回调地址**: 这是 \`CAS_ROOT_PROXIED_AS\` (反代场景 JumpServer 用它替换 request host 组装 service URL)。**不要带 \`/core/auth/cas/callback/\` 或 \`/core/auth/cas/login/\` 路径**，否则会双拼接成 \`/core/auth/cas/login//core/auth/cas/login/\`。

⚠️ **映射属性**: 默认只 \`{"cas:user": "username"}\` 不会拉 email/name。MXID p3/serviceValidate 默认 attribute_mapping 输出 \`uid mail displayName telephoneNumber\`, 上方加 \`mail/displayName\` 才同步。

提交后无需 JumpServer 重启 (settings 走 DB)，**MXID 这边也无需任何同步**。`,
      },
      {
        title: '4. v4 部署 — DOMAINS / 静态 / 单容器精简版',
        body: `JumpServer v4 部署有几个坑必须知道:

**① DOMAINS 必须**：v4 强制白名单访问的 host:port。缺这条登录页报 *"Configuration file has problems"*：

\`\`\`yaml
environment:
  DOMAINS: "localhost:4003,host.docker.internal:4003,192.168.x.x:4003"
  SITE_URL: "http://192.168.x.x:4003"
\`\`\`

**② core 自身不 serve /static**：必须 \`jumpserver/web:v4.x-ce\` (nginx) 共享同 volume \`/opt/jumpserver/data\` 才能 \`/static/*\` 200。

**③ 单容器精简模式**：v4 默认 nginx 配置硬引用 \`chen/koko/lion\` 上游，缺这些容器 nginx 启动 emerg。stub 解法：

\`\`\`yaml
jms-web:
  volumes:
    - ./empty.conf:/etc/nginx/includes/chen.conf:ro
    - ./empty.conf:/etc/nginx/includes/koko.conf:ro
    - ./empty.conf:/etc/nginx/includes/lion.conf:ro
\`\`\`

(\`empty.conf\` 内容就是注释)。资产终端连接功能不可用，但 Web UI + SSO 完整可用。

**④ network alias**：web 容器 nginx 配置硬编码上游名 \`core\`，需要把 service 暴露成 \`core\`：

\`\`\`yaml
jumpserver:
  networks:
    default:
      aliases:
        - core
\`\`\``,
      },
      {
        title: '5. 验证流程',
        body: `1. 浏览器无痕窗口 → \`http://<your-jumpserver>/\` 跳 \`/core/auth/login/\`
2. 点 **CAS 登录** → 302 跳 \`{{ISSUER}}/protocol/cas/<APP>/login?service=...\`
3. MXID portal /login 看到 \`?protocol=cas&app_code=<APP>&service=...\` query
4. 输 MXID 账号登录 → portal 检测到 SSO 流程 → \`window.location.replace\` 回 \`/protocol/cas/<APP>/login?...\` (proto session cookie 已 set)
5. backend 验 cookie → 签 ticket → 302 回 JumpServer \`/core/auth/cas/login/?ticket=ST-xxx\`
6. JumpServer 后端调 \`/p3/serviceValidate\` → 拿 \`cas:user\` + attributes → 自动建用户 (source = CAS) → 登入

成功标志：用户详情 source 字段 = **CAS** (不是 Local)。`,
      },
      {
        title: '6. Role / 用户组同步说明',
        body: `**JumpServer system_roles (System Admin / User / Auditor) 不能通过 CAS 自动映射**。CAS 协议本身没 role spec，JumpServer 也没暴露 role 映射 UI。

可行方案：
1. **手动**：admin 在 JumpServer 后台手动设. 适合 < 100 用户的 demo / 小团队
2. **用户组**：MXID app 协议配置加 \`attribute_mapping: {groups: groups}\`, JumpServer 端写 \`apps/authentication/backends/cas/views.py\` signal hook 把 CAS attr \`groups\` 同步到 JumpServer 用户组。维护成本高。
3. **EE 走 OIDC**：JumpServer EE 的 OIDC 集成支持 \`role_attribute_path\`，能从 \`groups\` claim 映射 role。

**用户已存在时 SSO 不覆盖属性**: JumpServer 把 CAS 用户名匹配到本地已有用户（如 admin），只走"代理登录"，不更新 email/name。要测属性同步必须**新建一个本地不存在的用户**走 SSO 自动建账号。`,
      },
      {
        title: '7. 企业版 OIDC (备选)',
        body: `**仅 JumpServer EE License**。MXID 换 OIDC 应用，Redirect URI:

\`\`\`
http://<jumpserver>/core/auth/oidc/callback/
\`\`\`

JumpServer 系统设置 → 认证设置 → OIDC:

\`\`\`
Base site URL            http://<jumpserver>
Provider Endpoint        {{ISSUER}}/protocol/oidc
Client ID                <MXID app.client_id>
Client Secret            <MXID app.client_secret>
Scopes                   openid profile email
\`\`\`

JumpServer 自动拉 \`{{ISSUER}}/protocol/oidc/.well-known/openid-configuration\`。`,
      },
    ],
    notes: [
      '⚠️ subject_strategy 默认 persistent_id 是平台级 default — 新建 CAS app 务必手动改 username, 否则 cas:user 是用户 ID 数字串',
      '⚠️ MXID 服务端地址必须 trailing slash, urljoin 相对解析坑',
      '⚠️ JumpServer 回调地址只填根 URL (无 path), 是 CAS_ROOT_PROXIED_AS 不是 callback path',
      'v4 必须 DOMAINS env. 缺这条登录页 "Configuration file has problems"',
      '⚠️ service_urls 是 fail-closed: 留空 = 所有登录被拒 (invalid service URL). 必须登记 http://<jumpserver>/core/auth/cas/login/',
      'CAS 1.0/2.0/3.0: JumpServer 侧配版本 3 (p3/serviceValidate), 返回 XML + attributes',
      'CAS 没有 SP→IdP 登出通道: JumpServer 注销不会 propagate 到 MXID. 反向可以 —— MXID 登出会后台通道推 logoutRequest 给 JumpServer',
      'system_roles 无法 CAS 自动映射, 手动 / 升级 EE 走 OIDC / 写 signal hook 三选一',
    ],
  },
  {
    slug: 'harbor-oidc',
    app: 'Harbor',
    protocol: 'oidc',
    difficulty: 1,
    tags: ['容器', '镜像仓库', 'OIDC'],
    summary: 'Harbor v2.x 内置 OIDC 支持，自动按 group 建项目。',
    steps: [
      {
        title: '1. MXID 应用',
        body: `协议 OIDC / 编码 \`harbor\` / Redirect URI \`https://<harbor>/c/oidc/callback\`。

**关键**：编辑应用 → \`protocol_config\` 增加 claim mapper：

\`\`\`json
{
  "claim_mappers": [
    {"claim": "groups", "source": "user.groups"},
    {"claim": "email", "source": "user.email"},
    {"claim": "name", "source": "user.display_name"}
  ]
}
\`\`\``,
      },
      {
        title: '2. Harbor 端',
        body: `Harbor Administration → Configuration → Authentication mode 选 **OIDC**：

\`\`\`
OIDC Provider name        MXID
OIDC Endpoint             {{ISSUER}}/protocol/oidc
OIDC Client ID            <client_id>
OIDC Client Secret        <client_secret>
Group claim name          groups
OIDC Admin Group          mxid-admins
Scope                     openid profile email offline_access
Verify Certificate        关闭（dev）
\`\`\``,
      },
      {
        title: '3. 验证',
        body: `点登录页 LOGIN WITH OIDC → MXID 授权 → 回到 Harbor。

Harbor 自动按用户的 groups claim 创建对应项目（如 \`mxid-admins\` 组有 admin 权限）。`,
      },
    ],
    notes: [
      'Harbor 要 offline_access scope 才能拿 refresh_token',
      'subject_strategy 推荐 persistent_id —— Harbor 永久绑定 sub',
    ],
  },
  {
    slug: 'grafana-oidc',
    app: 'Grafana',
    protocol: 'oidc',
    difficulty: 1,
    tags: ['监控', '可观测', 'OIDC', '实战验收'],
    summary: 'Grafana generic_oauth provider, 5 分钟实战验收通过.',
    steps: [
      {
        title: '1. MXID 应用',
        body: `应用管理 → 新建应用：

- 协议：**OIDC**
- 编码：\`grafana\` 或自动生成 (不重要, grafana 不靠 code 路由)
- 名称：Grafana
- 客户端类型：**web_app** (confidential, 走 client_secret)
- subject_strategy：\`username\`
- Redirect URI: \`http://<grafana>/login/generic_oauth\` (容器场景: 用户浏览器看到的 URL, 例如 \`http://localhost:4000/login/generic_oauth\`)

访问策略：至少一条 \`allow public\` 或 \`allow group=grafana-users\`.

**协议配置 — 关键: 申请 \`groups\` scope**。\`groups\` 由 scope 发出, 不需要 claim_mapper。只有想换 claim 名时才加 mapper:

\`\`\`json
{
  "claim_mappers": [
    {"claim": "groups", "source": "user.groups"}
  ]
}
\`\`\`

没申请 \`groups\` scope, userinfo 和 id_token 都不会有 \`groups\` 数组, Grafana 的 \`role_attribute_path\` 拿不到 group 列表, role 永远 fallback Viewer.`,
      },
      {
        title: '2. Grafana 配置 (env 或 grafana.ini)',
        body: `**Docker compose env 形式** (推荐, 跟 grafana.ini 等价):

\`\`\`yaml
environment:
  GF_AUTH_GENERIC_OAUTH_ENABLED: "true"
  GF_AUTH_GENERIC_OAUTH_NAME: "MXID"
  GF_AUTH_GENERIC_OAUTH_CLIENT_ID: "<client_id>"
  GF_AUTH_GENERIC_OAUTH_CLIENT_SECRET: "<client_secret>"
  GF_AUTH_GENERIC_OAUTH_SCOPES: "openid profile email"
  GF_AUTH_GENERIC_OAUTH_USE_PKCE: "true"
  # 浏览器视角 = localhost
  GF_AUTH_GENERIC_OAUTH_AUTH_URL: "{{ISSUER}}/protocol/oidc/authorize"
  # server-to-server 视角 = host.docker.internal
  GF_AUTH_GENERIC_OAUTH_TOKEN_URL: "http://host.docker.internal:10050/protocol/oidc/token"
  GF_AUTH_GENERIC_OAUTH_API_URL: "http://host.docker.internal:10050/protocol/oidc/userinfo"
  GF_AUTH_GENERIC_OAUTH_ALLOW_SIGN_UP: "true"
  GF_AUTH_GENERIC_OAUTH_ROLE_ATTRIBUTE_PATH: "contains(groups[*], 'grafana-admins') && 'Admin' || 'Viewer'"
extra_hosts:
  - "host.docker.internal:host-gateway"
\`\`\`

⚠️ **auth_url 用 \`localhost\` (浏览器视角), token_url / api_url 用 \`host.docker.internal\` (容器视角)**。auth_url 是 302 给浏览器跟的, 必须浏览器可解析; token/api 是 grafana 后端发的 HTTP 请求, 容器内 \`localhost\` 是它自己, 必须走 \`host.docker.internal\`。`,
      },
      {
        title: '3. 验证',
        body: `1. 浏览器无痕访问 Grafana 登录页
2. 点 **Sign in with MXID** → 跳 MXID OIDC authorize → 输账号
3. consent (若开了 require_consent) → 跳回 grafana \`/login/generic_oauth\`
4. Grafana 后端调 \`/oidc/token\` + \`/oidc/userinfo\` → 拿 \`sub\` + \`groups\` → 自动建用户 + 按 \`role_attribute_path\` 算 role
5. 进 dashboard. Grafana \`Server Admin → Users\` 看新用户 role / login type = OAuth`,
      },
    ],
    notes: [
      '⚠️ MXID app 必须申请 groups scope, 否则 userinfo 无 groups, Grafana 永远 Viewer。claim_mapper 不是必须的 —— source 只认 user.groups 这类两段式路径, 三段式(如 user.groups.codes)会被静默忽略',
      '⚠️ docker 环境下 auth_url=localhost, token/api=host.docker.internal (Linux 加 extra_hosts: host-gateway)',
      'role_attribute_path 是 JMESPath, contains(groups[*], "x") 检查 group code 命中',
      'JIT 感知的角色映射: 把 role_attribute_path 指向 `app_roles` 而非 `groups`(如 `app_roles[0] == \'admin\' && \'Admin\' || \'Viewer\'`)。JIT 提权的应用角色排在 app_roles 最前, 授权期内 Grafana 升为 Admin, 到期自动回落 —— 无需 claim_mapper',
      '默认 ALLOW_SIGN_UP=true 才会 SSO 自动建 grafana 用户. false 则需先手建',
      'subject_strategy=username 即可, grafana 用 sub 做唯一标识',
    ],
  },
  {
    slug: 'gitea-oidc',
    app: 'Gitea',
    protocol: 'oidc',
    difficulty: 1,
    tags: ['Git', '代码托管', 'OIDC'],
    summary: 'Gitea OAuth2 Source，开源最常用的 SSO 接入。',
    steps: [
      {
        title: '1. MXID 应用',
        body: `协议 OIDC / 编码 \`gitea\` / Redirect URI \`https://<gitea>/user/oauth2/MXID/callback\``,
      },
      {
        title: '2. Gitea 后台',
        body: `Site Administration → Authentication Sources → Add：

\`\`\`
Type:              OAuth2
Auth Name:         MXID            ← 与回调 URL 中的名称必须一致
OAuth2 Provider:   OpenID Connect
Client ID:         <client_id>
Client Secret:     <client_secret>
OpenID Connect Auto Discovery URL:
   {{ISSUER}}/protocol/oidc/.well-known/openid-configuration
\`\`\``,
      },
    ],
  },

  /* ─────────────── SAML ─────────────── */
  {
    slug: 'jira-saml',
    app: 'Jira (Cloud / Data Center)',
    protocol: 'saml',
    difficulty: 2,
    tags: ['Atlassian', '协作', 'SAML'],
    summary: 'Atlassian 强制 SAML 2.0；NameID 必须用邮箱。',
    steps: [
      {
        title: '1. MXID 应用',
        body: `创建应用：

- 协议：**SAML**
- 编码：\`jira\`
- subject_strategy：**email**（Jira 用邮箱当 NameID）

编辑应用 → \`protocol_config\`：

\`\`\`json
{
  "acs_url": "https://<jira-domain>/plugins/servlet/samlconsumer",
  "sp_entity_id": "https://<jira-domain>",
  "name_id_format": "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
  "attribute_mapping": {
    "email": "email",
    "display_name": "displayName",
    "username": "username"
  },
  "session_ttl": 28800
}
\`\`\``,
      },
      {
        title: '2. 拿 IDP Metadata',
        body: `\`\`\`
{{ISSUER}}/protocol/saml/jira/metadata
\`\`\`

浏览器打开下载 XML，或直接给 Jira metadata URL。`,
      },
      {
        title: '3. Jira 配置',
        body: `**Jira Cloud**：Settings → User Management → SAML → 上传 metadata XML

**Jira DC**：System → Authentication → SAML Authentication

填入：
\`\`\`
Single sign-on issuer       {{ISSUER}}
Identity provider single sign-on URL:
   {{ISSUER}}/protocol/saml/jira/sso
X.509 Certificate           <从 metadata 复制>
Username mapping            email
\`\`\``,
      },
      {
        title: '4. 验证',
        body: '退出 Jira → 访问任意页面 → 自动跳 MXID → 登录回跳 Jira。',
      },
    ],
    notes: [
      'Jira 强烈推荐 subject_strategy=email',
      '多 tenant 时，shared app 加 tenant_code attribute 让 Jira 区分用户来源',
    ],
  },
  {
    slug: 'confluence-saml',
    app: 'Confluence',
    protocol: 'saml',
    difficulty: 2,
    tags: ['Atlassian', '协作', 'SAML'],
    summary: 'Confluence 与 Jira 配置完全相同，只换 ACS URL。',
    steps: [
      {
        title: '1. MXID 应用',
        body: `同 Jira，编码改 \`confluence\`，ACS URL 改：

\`\`\`
https://<confluence-domain>/plugins/servlet/samlconsumer
\`\`\``,
      },
      {
        title: '2. Confluence 端',
        body: '一般用 Atlassian Crowd 或 Atlassian Access 中转。直接 metadata import 即可。',
      },
    ],
  },
  {
    slug: 'aws-saml',
    app: 'AWS Console',
    protocol: 'saml',
    difficulty: 3,
    tags: ['AWS', 'Cloud', 'SAML'],
    summary: '通过 SAML 联邦进 AWS：走 IAM Identity Center，或直接进各账号的 IAM 角色。',
    steps: [
      {
        title: '1. 先选对 AWS 集成模式',
        body: `AWS 有两种 SAML 联邦模式，MXID 都支持，按 AWS 组织归谁管来选：

**① IAM Identity Center（原 AWS SSO）—— 组织归你管时推荐。** 把 MXID 注册成整个组织的外部身份源，账号/权限集的分配由 Identity Center 自己管，断言只需标识用户是谁。见第 2–4 步。

**② 直接 IAM 联邦 —— 用不了 Identity Center 时**，例如账号挂在别人管理的组织下、你没有管理账号。每个账号建自己的 IAM SAML 提供商信任 MXID，断言里写明用户可以扮演哪些 IAM 角色：\`https://aws.amazon.com/SAML/Attributes/Role\` 属性，每个角色一个 \`<角色 ARN>,<提供商 ARN>\` 值。MXID 从应用角色发出这些值：每个角色把这对 ARN 填在 **SAML 取值** 里。见第 5–7 步。`,
      },
      {
        title: '2. 在 AWS 侧注册身份提供商',
        body: `**IAM Identity Center** → Settings → Identity source → 改成 **External identity provider**。

- 下载 AWS 的 *service provider metadata*（里面有 ACS URL 和 SP Entity ID，形如 \`https://<region>.signin.aws.amazon.com/platform/saml/acs/<id>\`）。
- 上传 MXID 的 IdP metadata \`{{ISSUER}}/protocol/saml/aws/metadata\`，或直接填 metadata URL。

（直接 IAM 联邦请看第 5 步。）`,
      },
      {
        title: '3. MXID 应用配置',
        body: `协议 SAML / 编码 \`aws\`，\`protocol_config\` 取自上一步下载的 AWS SP metadata：

\`\`\`json
{
  "acs_url": "https://<region>.signin.aws.amazon.com/platform/saml/acs/<id>",
  "sp_entity_id": "https://<region>.signin.aws.amazon.com/platform/saml/<id>",
  "name_id_format": "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
  "attribute_mapping": {
    "email": "email",
    "display_name": "displayName"
  },
  "session_ttl": 28800
}
\`\`\`

subject_strategy 设 \`email\` 或 \`persistent_id\` —— 跟 Identity Center 里配的用户匹配规则对齐。Identity Center 按 NameID 匹配用户，所以必须稳定，绝不要指向可变的用户名。

SAML 只解决"认证"，不负责授权。MXID 不会向 Identity Center 同步用户和组（EE 的 SCIM 只做离职停用）：需要在 Identity Center 手工创建用户（用户名与 MXID 发出的 NameID 一致）和组，再分配账号和权限集。按 AWS 的说明，手工维护时组也要手工管理；如果改用别的工具开启 SCIM 自动同步，就不能再在 Identity Center 控制台里手工增改用户。`,
      },
      {
        title: '4. 可选：从门户直达指定账号和角色',
        body: `默认情况下，MXID 门户里的 AWS 图标会落在 AWS 访问门户，列出分配给该用户的所有账号和权限集。要直接打开某个账号的某个权限集，在应用的 SAML 设置里把 \`default_relay_state\` 填成 Identity Center 的快捷链接：

\`\`\`
https://<子域>.awsapps.com/start/#/console?account_id=<账号 ID>&role_name=<权限集名>
\`\`\`

参数值都要 URL 编码。只有从门户点开时 MXID 才会把它作为 RelayState 发出；从 AWS 发起的登录仍回传 AWS 自己带来的 RelayState。快捷链接只能打开已分配给该用户的权限集，一个应用只能配一个链接。

AWS 没有说明外部 IdP 以 RelayState 送来的快捷链接是否会被 Identity Center 采纳。如果点开后仍停在访问门户，清空这个字段即可。`,
      },
      {
        title: '5. 直接 IAM：在每个账号注册 MXID',
        body: `在**每个** AWS 账号里：IAM → Identity providers → Add provider → **SAML**，起个名字（如 \`mxid\`），上传 MXID 的 metadata \`{{ISSUER}}/protocol/saml/aws-iam/metadata\`。提供商 ARN 是 \`arn:aws:iam::<账号 ID>:saml-provider/mxid\`。一个 MXID 应用可以服务所有账号：每个账号上传同一份 metadata。

再建用户可以扮演的 IAM 角色（IAM → Roles → Create role → **SAML 2.0 federation**，选上面的提供商，选 *Allow programmatic and AWS Management Console access*）。生成的信任策略是：

\`\`\`json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "Federated": "arn:aws:iam::<账号 ID>:saml-provider/mxid" },
    "Action": "sts:AssumeRoleWithSAML",
    "Condition": { "StringEquals": { "SAML:aud": "https://signin.aws.amazon.com/saml" } }
  }]
}
\`\`\`

metadata 里的签名证书有效期一年。在 MXID 里轮换后，要把新 metadata 重新上传到每个账号的提供商。`,
      },
      {
        title: '6. 直接 IAM：MXID 应用配置',
        body: `单独建一个 SAML 应用（如编码 \`aws-iam\`），\`protocol_config\` 如下：

\`\`\`json
{
  "acs_url": "https://signin.aws.amazon.com/saml",
  "sp_entity_id": "urn:amazon:webservices",
  "role_attribute": "https://aws.amazon.com/SAML/Attributes/Role",
  "attribute_mapping": {
    "email": "https://aws.amazon.com/SAML/Attributes/RoleSessionName"
  },
  "static_attributes": {
    "https://aws.amazon.com/SAML/Attributes/SessionDuration": "28800"
  }
}
\`\`\`

- \`role_attribute\` 把角色属性改成 IAM 读取的名字。
- RoleSessionName 用用户邮箱，会作为会话名出现在 CloudTrail 里，所以每个用户都要有邮箱。
- SessionDuration 是控制台会话时长（秒），900–43200，且不能超过角色的「最长会话时长」（默认 1 小时，要先在角色上调大）。不填则 AWS 按 1 小时。
- AWS 取 SessionDuration 和断言里 SessionNotOnOrAfter 中较早的那个结束控制台会话。后者由 MXID 按 \`session_ttl\`（默认 8 小时）设置，且不晚于用户在 MXID 的登录到期。\`session_ttl\` 不要短于 SessionDuration。

登录从 MXID 发起：在门户点开应用。`,
      },
      {
        title: '7. 直接 IAM：角色和授权',
        body: `在应用的 **角色** 页签里，每个账号的每个可扮演 IAM 角色建一个应用角色。编码起短而可读的（如 \`prod-admin\`），把 ARN 对填进 **SAML 取值**：

\`\`\`
arn:aws:iam::<账号 ID>:role/<角色名>,arn:aws:iam::<账号 ID>:saml-provider/mxid
\`\`\`

把角色绑定给用户、用户组或组织。用户绑了多个角色（同一账号或跨账号）时，登录后会看到 AWS 的角色选择页；只有一个角色就直接进。

这个应用的每个角色都要填 SAML 取值：没填的角色会以编码发出，AWS 无法把它当作角色使用。OIDC 和 CAS 应用照旧发编码，SAML 取值只有 SAML 会读。`,
      },
    ],
    notes: [
      '组织归你管用 Identity Center，不归你管用直接 IAM 联邦（第 5–7 步）。两种不要混在一个 MXID 应用里：它们的 ACS 地址和 entity ID 不同',
      'Identity Center 要求 NameID 稳定：subject_strategy 用 email 或 persistent_id，别用可变用户名',
      'acs_url / sp_entity_id 从 AWS 给的 SP metadata 里抄，别手敲 —— 它们跟 region 和实例绑定',
      'Identity Center 的会话时长由 AWS 决定：进入账号控制台后的会话按权限集的「会话时长」（默认 1 小时，可设 1–12 小时）；AWS 访问门户的会话在 Identity Center 的 Settings → Authentication 设置（默认 8 小时）。MXID 会把 session_ttl 作为 SessionNotOnOrAfter 写进断言，Identity Center 取它和门户设置中较短的一个；账号控制台的会话不受影响。设为 0 则门户会话只看 AWS 的设置',
    ],
  },

  /* ─────────────── CAS ─────────────── */
  {
    slug: 'jenkins-cas',
    app: 'Jenkins',
    protocol: 'cas',
    difficulty: 2,
    tags: ['CI/CD', 'CAS'],
    summary: 'Jenkins CAS Plugin，老牌但稳定。',
    steps: [
      {
        title: '1. MXID 应用',
        body: `协议 **CAS** / 编码 \`jenkins\`

\`protocol_config\`：
\`\`\`json
{
  "service_urls": ["https://<jenkins>/securityRealm/finishLogin"],
  "ticket_ttl": 60,
  "attribute_mapping": {
    "email": "mail",
    "display_name": "cn",
    "username": "uid"
  }
}
\`\`\``,
      },
      {
        title: '2. Jenkins 装 CAS plugin',
        body: 'Manage Jenkins → Plugin Manager → 装「CAS Plugin」→ 重启',
      },
      {
        title: '3. 配置',
        body: `Manage Jenkins → Security → Security Realm 选 **CAS**：

\`\`\`
CAS Server URL:     {{ISSUER}}/protocol/cas/jenkins
CAS Protocol:       CAS 3.0
\`\`\``,
      },
    ],
  },

  /* ─────────────── Lark/Teams external login ─────────────── */
  {
    slug: 'lark-login',
    app: 'Lark / 飞书 登录 MXID 自己',
    protocol: 'oidc',
    difficulty: 1,
    tags: ['Lark', '飞书', '第三方登录'],
    summary: '在 MXID Portal 加「使用 Lark 登录」按钮，员工免密码进。',
    steps: [
      {
        title: '1. Lark/飞书 开放平台建应用',
        body: `https://open.larksuite.com/app（国际版）或 https://open.feishu.cn/app（中国版）

- 创建「企业自建应用」
- 「凭证与基础信息」复制 **App ID** 和 **App Secret**
- 「安全设置」→ 重定向 URL 添加 MXID 身份源表单（第 2 步）上显示的回调地址：在表单里填好编码（例如 \`lark\`）后，会显示门户和控制台的回调地址。请从表单复制——它是权威来源，显示的就是 MXID 实际发给 Lark 的地址——不要用 issuer 手工拼。希望管理员也用 Lark 登录控制台时，控制台的回调地址也要登记。
- 「权限管理」开通：获取用户基本信息 / 邮箱 / 手机号
- 「版本管理与发布」→ 发布应用，或把自己加为测试人员——应用未发布时，其他人授权会报错`,
      },
      {
        title: '2. MXID Console 添加身份源',
        body: `侧栏「身份源」→「新增身份源」：

\`\`\`
类型     Lark (国际版) 或 飞书 (中国)
名称     Lark
编码     lark               ← 回调地址中的这一段
App ID   <Lark 后台拷贝>
App Secret <Lark 后台拷贝>
启用     ✓
自动建用户 ✓
\`\`\`

对话框会按你填的编码显示门户和控制台的准确回调地址——从那里复制，不要手工拼。如果提示地址加载失败，先刷新页面，再去登记。

**注意**：飞书（Lark）接入需要**企业版**授权，没有授权时类型标「企业版」且不可选。身份源框架和通用 OpenID Connect 接入每个版本都有。`,
      },
      {
        title: '3. 用户登录测试',
        body: `Portal 登录页：

\`\`\`
{{PORTAL}}/
\`\`\`

底部出现「Lark」按钮 → 点击 → 跳 Lark 授权 → 同意 → 回到 MXID，首次登录自动建用户 → 进入 portal 应用首页。

如果 MFA 策略要求二次验证，联邦登录的用户在 Lark 授权之后仍要过 MFA——Lark 只证明身份，不算第二因素。`,
      },
    ],
    notes: [
      '首次登录时，如果恰好有一个本地账号的用户名与 Lark 返回的用户名相同（不区分大小写，去掉 @ 之后的域名部分），MXID 不会自动合并，而是提示关联：必须输入该账号的 TOTP 验证码才会绑定。该账号没有 MFA 时无法在登录时关联，需找管理员处理。',
      '没有匹配的账号时：开了「自动建用户」就新建一个用户，没开则拒绝登录。',
      '已登录的用户也可以在 portal「安全设置」→「身份绑定」里主动绑定 Lark 账号，绑定前需要先完成一次 MFA 验证。',
      '外部身份源建出来的用户之后可以设置本地密码（portal 自助或控制台），两种登录方式都能用。',
      'MXID 的 MFA 策略对联邦登录同样生效——Lark 登录不能绕过要求的第二因素。',
      '飞书（Lark）和 Teams 接入需要企业版授权（特性键 `external_idp`），通用 OpenID Connect 不需要。',
    ],
  },

  /* ─────────────── 通用 OpenID Connect 上游登录 MXID ─────────────── */
  {
    slug: 'oidc-upstream-login',
    app: 'OpenID Connect 提供方 登录 MXID 自己',
    protocol: 'oidc',
    difficulty: 2,
    tags: ['第三方登录', 'OIDC', 'Keycloak', 'Entra ID', 'Google'],
    summary: '让用户用任何提供发现文档的 OpenID Connect 提供方登录 MXID——Keycloak、Microsoft Entra ID、Google 等。社区版可用，不需要授权。',
    steps: [
      {
        title: '1. 在上游登记客户端',
        body: `在上游提供方建一个使用授权码流程的**机密型 Web 客户端**——Keycloak 里是 realm 下的一个 client，Microsoft Entra ID 里是一个应用注册，Google 是类型为「Web 应用」的 OAuth 客户端。各家界面和版本不同，要设的东西是一样的：

- **重定向 URI（redirect URI）**——登记 MXID 身份源表单（第 3 步）填好身份源编码后显示的门户和控制台重定向 URI。请从表单复制——它是权威来源，显示的就是 MXID 实际发出的地址——不要用 issuer 手工拼：上游按字符串精确比对重定向 URI。只有希望管理员也用它登录控制台时才需要控制台那个。
- **Client ID 和 Client Secret**——都记下；secret 填进 MXID 后无法再读出。
- **Scopes**——客户端必须允许 \`openid\`；\`profile\`、\`email\` 让 MXID 拿到显示名和邮箱。
- **ID 令牌签名**——**RS256** 或 **ES256**。其他算法（包括 HS256）MXID 一律拒绝。`,
      },
      {
        title: '2. 拿到准确的 issuer',
        body: `打开上游的发现文档 \`<issuer>/.well-known/openid-configuration\`，把其中 \`issuer\` 的值**一字不差**地复制下来。MXID 会把它与发现文档、以及每个 ID 令牌的 \`iss\` 逐字节比对：文档里有末尾斜杠就必须有，没有就不能加。

常见形态（以文档本身为准）：

\`\`\`
Keycloak            https://<host>/realms/<realm>
Microsoft Entra ID  https://login.microsoftonline.com/<tenant-id>/v2.0
Google              https://accounts.google.com
\`\`\`

Entra ID 请用带租户 ID 的 issuer：多租户端点发布的是 issuer 模板，不会与任何令牌匹配。

issuer 必须是 **https**，发现文档里的授权、令牌、密钥集和 userinfo 端点也必须是 https。MXID 经出站 SSRF 防护访问它们，内网地址（私有、回环、链路本地）一律拒绝，所以上游必须能通过公网地址访问。`,
      },
      {
        title: '3. MXID Console 添加身份源',
        body: `侧栏「身份源」→「新增身份源」：

\`\`\`
类型          OpenID Connect（通用）
名称          公司 SSO           ← 登录按钮上的文字
编码          corp-sso           ← 重定向 URI 里的 <code>
Issuer        <与发现文档完全一致>
Client ID     <第 1 步拿到的>
Client Secret <第 1 步拿到的>
Scopes        （留空 = openid profile email）
用户名 claim   （留空 = preferred_username）
\`\`\`

对话框会按你填的编码显示门户和控制台的重定向 URI——复制到上游客户端里。如果提示地址加载失败，先刷新页面，再去登记。

令牌里没有指定的用户名 claim 时，MXID 依次退回 \`preferred_username\`、\`sub\`。比如 Google 不签发 \`preferred_username\`，一般填 \`email\`。

「使用未验证的邮箱」没有理由就保持**关闭**：上游没有标记为已验证的邮箱可能是别人的；打开后这类邮箱会写进新建的账号，并用于提示关联同邮箱的已有账号。`,
      },
      {
        title: '4. 登录测试',
        body: `打开 Portal 登录页：

\`\`\`
{{PORTAL}}/
\`\`\`

出现新的登录按钮 → 在上游登录 → 回到 MXID。开了自动建号的话，首次登录会自动建账号。

失败时原因在服务端日志里。常见的是：issuer 与发现文档差一个斜杠、上游没登记这个重定向 URI、ID 令牌不是 RS256 / ES256 签名。`,
      },
    ],
    notes: [
      '通用 OIDC 属于社区版，不需要授权。飞书（Lark）和 Teams 接入需要企业版授权。',
      '登录走授权码流程 + PKCE + nonce；ID 令牌用 issuer 发布的密钥集验签。',
      '关联关系同时绑定 issuer 和上游用户 ID：把身份源改指另一个 issuer，不会让新 issuer 的用户登进旧 issuer 关联的账号。',
      '默认不使用未验证的邮箱。只有上游不标记验证状态、但你信任它管控邮箱时才打开。',
      'MXID 的 MFA 策略对联邦登录照样生效——上游只负责认证身份，不能顶替要求的第二因素。',
    ],
  },
]
