# MCP 网关接入 MXID（OIDC 资源指示符）

MCP 客户端以用户身份登录 MXID，拿一张**只对某个网关有效**的短时 JWT 访问令牌，
网关本地验签后按用户的组授权工具调用。MXID 侧用的是 RFC 8707 资源指示符（`resource` 参数）。

MXID 在这里只当**授权服务器**：登录、签令牌、发元数据。MCP 服务器本身跑在网关后面，MXID 不托管它们。

```
MCP 客户端 ──(OAuth 2.1 + PKCE + resource)──▶ MXID
     │
     └──(Bearer JWT)──▶ MCP 网关 ──(网关自己的凭据)──▶ 上游 MCP 服务器
```

客户端必须先在 MXID 里登记成应用（见第 2 步）。两种方式：

- **客户端 ID 元数据文档（CIMD）**：客户端发布一份元数据文档，用它的 URL 当 client_id。管理员把这个 URL 登记成应用，
  客户端不用配置任何东西。MXID 在元数据里声明 `client_id_metadata_document_supported`。
- **预先登记**：建一个普通应用，把生成的 client_id（机密客户端还有 client_secret）配给客户端。

MXID **不支持动态客户端注册（DCR）**，只会走 DCR 的客户端接不上。

下面 `<HOST>` 是 MXID 的外部地址，`<GATEWAY>` 是网关的资源标识（如 `https://mcp.example.com/mcp`）。
示例里 `<HOST>` 写作 `https://id.example.com`。

## 1. 登记资源服务器

Console → **资源服务器** → 登记：

- **资源标识**：`<GATEWAY>`。绝对 https 地址，不带 `#` 片段和用户信息；按 MCP 规范不以 `/` 结尾。scheme 和主机不区分大小写（登记时存成小写，客户端发大写也认），路径区分大小写，须与客户端发来的 `resource` 一致。**登记后不可修改**——令牌的 `aud` 就是登记的这个值，不是客户端的写法。
  不能与任何应用的 client_id 相同。
- 记下列表里显示的 **ID**（下一步要填）。
- **Scope**（可选）：这个资源细分的权限，如 `grafana:read`、`grafana:write`，每个配一句说明，用户在同意页上看到的就是它。
  名字在所有资源服务器之间唯一，不能用 `openid`、`profile`、`email`、`phone`、`address`、`offline_access`、`groups`。
  不声明 scope 的资源，令牌和以前完全一样。

**每个上游 MCP 服务器单独登记一个资源服务器**，资源标识就用网关上对应路由的地址
（如 `https://mcp.example.com/grafana/mcp`）。一条路由一个 `aud`，发给甲路由的令牌在乙路由上会被拒。

停用即刻生效：之后不再为它签发令牌（已签发的在过期前仍有效，最长 10 分钟）。
仍被应用引用时不能删除。

## 2. 配置客户端应用

为 MCP 客户端建（或选）一个 OIDC 应用，**必须是租户内应用，共享应用不能绑定资源**。
协议配置里设：

| 字段 | 值 |
|---|---|
| 可访问的资源服务器（`resource_server_ids`） | 第 1 步的 ID，多个用逗号分隔 |
| JWT 访问令牌（`jwt_access_token`） | `true`（配了允许列表就必须开，否则保存被拒） |
| 资源访问令牌有效期（`resource_access_token_lifetime`） | 默认 300 秒，可设 60–600 |
| Scopes | 至少 `openid groups`；要刷新令牌再加 `offline_access` |

配了允许列表的应用，授权请求**一律强制 PKCE（S256）**，机密客户端也一样，不看「强制 PKCE」开关。
公共客户端（本地 CLI）用 `token_endpoint_auth_method: none`，回调用 loopback 地址。

### 用元数据文档登记（CIMD）

客户端类型选「原生应用」，填**客户端元数据文档 URL**（即客户端的 client_id，最长 128 字符）。创建时 MXID 会实际取一次文档，
不合格就拒绝创建。之后回调地址、认证方式（`none`，或带内联 `jwks` 的 `private_key_jwt`）都以文档为准，应用里不配回调地址；
资源服务器、访问策略等仍按上表在应用里配置。

- URL 必须是 https、有路径、不带查询和片段；不能等于 MXID 的 issuer 或任何资源标识。
- 文档里的 `client_id` 必须与 URL 逐字一致；不能含 `client_secret` 或任何共享密钥认证方式；`jwks_uri` 不支持。
- 回调地址只接受 https，或 loopback 上的 http（端口任意）。
- 文档按 `Cache-Control` 缓存（5 分钟到 24 小时，未声明时 1 小时）。客户端那边暂时取不到时沿用上次的有效文档；
  文档变得不合格（比如 `client_id` 对不上）则立即失效，刷新也会被拒。
- MXID 只取**已登记**的 URL：带着未登记 URL 的授权请求直接报错，不会触发任何外部请求，也不会跳回客户端。
- 取文档经过出站请求防护：不跟随重定向，不访问内网和保留地址，最多读 5KB。
- 用户的同意页会显示客户端所在的域名。

开启后该应用签发的**所有**访问令牌都是 JWT、都受同一有效期上限约束（不带 `resource` 的请求拿到的令牌 `aud` 是 client_id，网关校验 `aud` 会拒掉），id_token 有效期也压到同一上限以内。

## 3. 客户端如何请求

MCP 客户端从网关的受保护资源元数据（RFC 9728）拿到 issuer `<HOST>/protocol/oidc`，再按 RFC 8414
到 `<HOST>/.well-known/oauth-authorization-server/protocol/oidc` 取授权服务器元数据，不需要手工配置元数据地址。
MXID 前面若是自己的反向代理，要把这条路径转给后端（见 DEPLOYMENT）。

授权、换码、刷新三步都带同一个 `resource=<GATEWAY>`。每个请求只能带一个 `resource`。

授权响应（成功和错误都算）带 `iss`（RFC 9207），值就是元数据里的 issuer，元数据也声明了
`authorization_response_iss_parameter_supported: true`。客户端应在换码前核对它，防止混淆攻击。

- 授权时请求的资源不在应用的允许列表里、资源已停用、或用户无权访问该应用 → `invalid_target`。
- 换码和刷新时会重新检查上面所有条件：期间被移出允许列表、资源被停用、用户被禁用，都会拒绝。
- 刷新时**不能**换成别的资源，也不能给原本没绑定资源的授权追加资源。
- 允许列表为空的应用，`resource` 参数被忽略，行为与以前完全一样。

资源声明了 scope 时，客户端在授权请求的 `scope` 里申请即可。只有**本次 `resource`** 声明的 scope 会被授予：
别的资源的 scope、没带 `resource` 时申请的资源 scope、资源没声明的名字，一律静默丢弃（RFC 6749 允许授权服务器少给）。
**以令牌响应里的 `scope` 为准**，不要假设申请的都拿到了。之后要更多权限，就带上新的 scope 重新授权。
客户端发起的每次授权，用户都会看到确认页，上面逐项列出这次申请的 scope 和说明，同意后才签发。换码和每次刷新都会按资源**当前**声明的 scope 重新计算，
管理员删掉某个 scope，下一次刷新起就不再签发；重新声明同名 scope 后又会恢复，和停用、启用资源一样。

所有拒绝对外只返回同一句描述，具体原因写入审计（事件 `oidc.resource_denied`，带 `reason`）。
授权端点不需要客户端认证，那里的拒绝每个应用每分钟只记一条，避免被刷；换码和刷新阶段的拒绝逐条记录。

## 4. 网关必须做的校验

令牌示例（RS256，`typ: JWT`）：

```json
{
  "iss": "<HOST>/protocol/oidc",
  "aud": ["<GATEWAY>"],
  "sub": "1234567890123456789",
  "client_id": "…",
  "exp": 1700000300, "iat": 1700000000, "nbf": 1700000000,
  "jti": "…",
  "token_use": "access",
  "groups": ["sre"],
  "app_roles": ["viewer"],
  "preferred_username": "alice"
}
```

两点要知道：

- `sub` 是 MXID 内部用户 ID（稳定、不复用），**不**跟随应用的 subject 策略，可能与该应用 id_token 里的 `sub` 不同。
  网关拿它做标识没问题；要给人看用 `preferred_username`。
- 资源声明了 scope、且本次授予了其中至少一个时，令牌带 `scope` 声明（RFC 9068）：空格分隔的字符串，
  只含这个资源声明的 scope，如 `"scope": "grafana:read grafana:write"`。`openid`、`groups` 这类不会出现在里面。
  没有授予任何资源 scope 时没有这个声明。

**写死在网关配置里，不从令牌读：**

- `iss` 精确等于 `<HOST>/protocol/oidc`；JWKS 取 `<HOST>/protocol/oidc/jwks`。
- `aud` 包含 `<GATEWAY>`。
- 算法白名单只有 `RS256`，拒绝 `none` 和任何 HS*。
- 校验 `exp` / `nbf`，时钟偏差不超过 60 秒。

**区分访问令牌和 id_token。** 同一次登录签出的 id_token 用同一把钥匙签名，`aud` 是 `[<GATEWAY>, client_id]`——
**也包含网关**，只校验 iss/aud/exp/签名的网关会把它当访问令牌收下。以 CEL 为例，三条都要：

```
default(jwt.token_use, '') == 'access'
has(jwt.jti)
!has(jwt.azp)
```

id_token 总带 `azp`，从不带 `token_use` / `jti`；管理员配置的 claim mapper 也写不进这几个键。

**授权：**

- 工具授权**只看 `groups`**。`app_roles` 来自应用角色绑定，语义是「在这个客户端应用里的角色」，
  不是对网关的授权，不要用来放行工具。
- 没有 `groups` 声明时按无权限处理（客户端没请求 `groups` scope 时不会下发）。
- `scope` 表示「客户端获准代表用户做什么」，不代表用户本人有这个权限。要按 scope 细分工具时，
  `groups` 的检查照样要有，两者都满足才放行。按 scope 判断时要拆成单个 scope 精确比较，
  不能用子串匹配：`grafana:read` 是 `grafana:readwrite` 的子串。
- 按 MCP 规范，令牌缺 scope 时资源服务器应返回 `403`，并带
  `WWW-Authenticate: Bearer error="insufficient_scope", scope="…"`，客户端据此带上新 scope 重新授权（升级授权）。
  这一步是网关的职责，MXID 这边已经支持增量授权。

**不要把 `Authorization` 头透传给上游 MCP 服务器。** 令牌是给网关的。上游要按用户身份访问，
用令牌交换换一张发给上游的令牌（见 6.1）。

## 5. 撤销与有效期

令牌是自包含 JWT，MXID 无法在过期前让它失效；有效期上限 600 秒就是为此设的。
要立即切断：停用资源服务器或禁用用户——下一次换码 / 刷新即被拒，已发出的令牌最多再活一个有效期。
从组里移除用户同理：令牌里的 `groups` 是签发时的快照，下一次刷新才会反映，最长滞后一个有效期。

## 6. 网关示例：agentgateway

以下配置在 agentgateway 1.8（standalone 配置文件）上实测通过，换成你的地址即可。
每个上游一条路由：一条路由挂多个 target 时，任一 target 不可用整条路由的 `initialize` 都会失败，
工具白名单也是按路由写的。

```yaml
binds:
- port: 3000
  listeners:
  - routes:
    - matches:
      - path:
          exact: /grafana/mcp
      # 受保护资源元数据（RFC 9728），由 mcpAuthentication 自动提供
      - path:
          exact: /.well-known/oauth-protected-resource/grafana/mcp
      policies:
        mcpAuthentication:
          mode: strict
          issuer: https://id.example.com/protocol/oidc
          audiences:
          - https://mcp.example.com/grafana/mcp      # 第 1 步登记的资源标识
          jwks:
            url: https://id.example.com/protocol/oidc/jwks
          resourceMetadata:
            resource: https://mcp.example.com/grafana/mcp
            scopesSupported:                          # 只列资源需要的 scope，不列 offline_access
            - openid
            - groups
            - grafana:read                            # 第 1 步给资源声明的 scope（可选）
            bearerMethodsSupported:
            - header
        authorization:
          rules:
          # 每条都必须成立；缺声明时 has() 为假 → 拒绝
          - require: 'has(jwt.token_use) && jwt.token_use == "access"'
          - require: 'has(jwt.jti)'
          - require: '!has(jwt.azp)'
          - require: 'has(jwt.groups) && "<允许使用的组>" in jwt.groups'
        mcpAuthorization:
          rules:                                      # 工具白名单，没列出的工具对客户端不可见、调用被拒
          # 这个工具还要求令牌带 grafana:read：split 后按整项比较，不要用 contains
          - 'mcp.tool.name == "search_dashboards" && has(jwt.scope) && "grafana:read" in jwt.scope.split(" ")'
          - 'mcp.tool.name == "get_dashboard_summary"'
      backends:
      - mcp:
          targets:
          - name: grafana
            mcp:
              host: http://mcp-grafana:8000/mcp
            policies:
              # 网关自己访问上游的凭据；客户端的 MXID 令牌不会转发给上游
              backendAuth:
                key:
                  file: /run/secrets/grafana-mcp-token
```

要点：

- `mcpAuthentication` 做的 JWT 校验和 `jwtAuth` 相同，另外会提供 RFC 9728 元数据，并在 401 里带
  `WWW-Authenticate: Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/grafana/mcp"`，
  客户端据此找到 MXID。只用 `jwtAuth` 时 401 里只有 `Bearer`，客户端得手工配置授权服务器。
- 元数据里的 `authorization_servers` 由网关按 `issuer` 自动填，不用写。
- `scopesSupported` 只列访问这个资源需要的 scope：`openid groups`。**不要列 `offline_access`**——MCP 规范要求
  资源服务器不在 `scopes_supported` 和 `WWW-Authenticate` 里声明它（刷新令牌不是资源的要求）。
  客户端要刷新令牌时自己加：MXID 的授权服务器元数据里有 `offline_access`，规范允许客户端据此申请。
- `authorization` 的前三条就是第 4 步要求的「区分访问令牌和 id_token」，`groups` 那条是工具授权。
- 按 scope 细分工具写在 `mcpAuthorization` 里，和 `authorization` 里的 `groups` 检查同时生效。
  令牌没有需要的 scope 时，这个工具不出现在 `tools/list` 里，直接调用返回 JSON-RPC 错误 `-32602`。
- agentgateway 1.8 的 401 只带 `resource_metadata`、不带 `scope`，工具被拒时也不返回 `403 insufficient_scope`，
  所以客户端不会自动升级授权。要让客户端拿到某个 scope，就把它列进 `scopesSupported`，客户端登录时会一并申请。
  改了 `scopesSupported` 之后，已登录的客户端要重新登录才会拿到新 scope。

### 6.1 上游按用户身份访问：令牌交换（RFC 8693）

上面的配置里，上游只看到网关的服务账号。要让上游知道是哪个用户、按用户自己的权限办事，
网关在转发前拿用户的令牌向 MXID 换一张**发给上游**的令牌：

1. 在第 1 步登记上游自己的资源服务器，标识填上游校验 `aud` 用的值（例如上游的 URL），
   需要的话给它声明 scope（如 `dashboards:read`）。scope 名在整个 MXID 里唯一，不能和网关资源的 scope 同名。
2. 给网关建一个机密应用（不是客户端用的那个），在 OIDC 设置里：
   - `token_endpoint_auth_method`：`client_secret_basic`（交换只认 HTTP Basic；配成别的方式交换会被拒）；
   - 可访问的资源服务器：上游资源；JWT 访问令牌：开；
   - 令牌交换：开；可交换的资源服务器：网关路由的资源（第 1 步那个）；
   - 交换 scope 映射（可选）：网关资源的 scope → 上游资源的 scope，如
     `{"grafana:read": ["dashboards:read"]}`。保存时两边都会对照资源服务器的声明检查；
   - 访问策略：放行会用到网关的用户——交换时会检查用户是否有权访问**这个应用**，也会再查原客户端应用。
3. 网关路由改成下面这样。两处和第 4 步不同，都是为了让用户令牌留到交换那一步：
   - MCP 路径用 `jwtAuth` 加 `preserveToken: true`。`mcpAuthentication` 校验后总会删掉令牌
     （agentgateway 1.8 不可配置），交换就拿不到用户令牌，请求以 400 失败；
   - 受保护资源元数据单独一条路由，仍由 `mcpAuthentication` 提供。

```yaml
    # 受保护资源元数据（RFC 9728）
    - matches:
      - path:
          exact: /.well-known/oauth-protected-resource/grafana/mcp
      policies:
        mcpAuthentication:
          mode: strict
          issuer: https://id.example.com/protocol/oidc
          audiences:
          - https://mcp.example.com/grafana/mcp
          jwks:
            url: https://id.example.com/protocol/oidc/jwks
          resourceMetadata:
            resource: https://mcp.example.com/grafana/mcp
            scopesSupported: [openid, groups, grafana:read]
            bearerMethodsSupported: [header]
      backends: &grafana-backend
      - mcp:
          targets:
          - name: grafana
            mcp:
              host: http://mcp-grafana:8000/mcp
            policies:
              backendAuth:
                oauthTokenExchange:
                  host: id.example.com:443                # MXID
                  policies:
                    backendTLS: {}                        # https；不写会以明文连 443
                  path: /protocol/oidc/token
                  clientAuth:
                    clientId: <网关应用的 client_id>
                    clientSecret:
                      file: /run/secrets/mxid-exchange-secret
                    method: clientSecretBasic
                  audiences:
                  - https://grafana.example.com           # 上游资源的标识，写法须与登记的完全一致；目标只认 audience
                  # scopes: [dashboards:read]             # 可选；不写就给映射得到的全部
    - matches:
      - path:
          exact: /grafana/mcp
      policies:
        jwtAuth:
          mode: strict
          preserveToken: true                             # 留给 backendAuth；它换完会删掉原令牌再写入新令牌
          issuer: https://id.example.com/protocol/oidc
          audiences:
          - https://mcp.example.com/grafana/mcp
          jwks:
            url: https://id.example.com/protocol/oidc/jwks
        authorization: <同第 4 步>
        mcpAuthorization: <同第 4 步>
      backends: *grafana-backend
```

换出的令牌（用户令牌带 `grafana:read`，映射为上面的例子时）：

```json
{
  "iss": "<HOST>/protocol/oidc",
  "aud": ["https://grafana.example.com"],
  "sub": "1234567890123456789",
  "client_id": "<网关应用的 client_id>",
  "act": { "sub": "<网关应用的 client_id>" },
  "scope": "dashboards:read",
  "token_use": "access",
  "jti": "…",
  "preferred_username": "alice"
}
```

- 换出的令牌放在转发给上游的 `Authorization: Bearer` 里，替换掉用户的网关令牌，用户令牌不会到达上游。
  上游 MCP server 要把这个头转给上游服务（mcp-grafana：`GRAFANA_FORWARD_HEADERS=Authorization`，
  再加 `--require-user-credentials` 拒绝不带用户凭据的调用）。
- 只带用户身份：`sub`、`preferred_username`、`groups`（原令牌带 `groups` scope 时）。网关应用的 `app_roles` 和
  claim mapper 输出不会带到上游——那是用户在网关应用里的东西，不是在上游的权限。`act` 标明是谁代办的。
- `scope` 只来自映射：原令牌持有、且网关资源**当前仍声明**的 scope，换成映射到的上游 scope，
  上游资源当前不再声明的会被去掉。没有映射就不带 `scope`。请求映射以外的 scope 会被拒（`invalid_scope`）。
- 有效期取网关应用的资源令牌有效期，并且不超过原令牌的剩余寿命；不发刷新令牌，也不发 id_token。
- 只接受 MXID 签发、仍有效、绑定在「可交换的资源服务器」上的 JWT 访问令牌。刷新令牌、id_token、不透明令牌、
  换出来的令牌都不能再换；原令牌被撤销、用户被禁用、原客户端被停用或不再允许那个资源，交换都会被拒，
  网关回给客户端 400。
- 每次交换和拒绝都进审计：`oidc.token.exchanged` / `oidc.token.exchange_denied`（带原因）；目标资源不允许时是
  `oidc.resource_denied`。原令牌已过期时，请求在解析阶段就被拒，记为 `oidc.grant_rejected`。
- 上游校验这张令牌的方式和第 4 步一样：`iss`、`aud` 精确等于上游资源标识、RS256、`exp`，再加
  `token_use == "access"`。只校验签名不校验 `aud` 的上游，会把发给别处的 MXID 令牌也收下。
  Grafana 的 `auth.jwt`：`expect_claims` 写 `iss`、`aud`、`token_use`；`jwk_set_url` 必须是 https，
  否则用 `jwk_set_file`。
- 上游按 `preferred_username` 认用户时，MXID 的用户名会和上游本地账号对上：MXID 里的 `admin` 会成为上游本地的
  `admin`。接入前把上游的本地管理员改名，或改用 `sub` 认用户。
- 换出的令牌同样是 JWT，过期前无法撤销；网关会缓存它（不超过它的 `exp`），所以撤销最多滞后一个有效期。
- 这条路由的 401 只带 `Bearer`，不带 `resource_metadata`；元数据仍在 well-known 地址上，
  按 MCP 授权规范探测 well-known 的客户端照样能发现 MXID，只认 `WWW-Authenticate` 的客户端要手工配置授权服务器。

## 7. 客户端要求

MCP 客户端要满足下面几点才能接入：

- **按标准发现授权服务器。** 能读网关 401 里的 `resource_metadata`（RFC 9728），再按第 3 步的 RFC 8414 地址取 MXID 的元数据。
  不支持自动发现的客户端，要手工配置授权服务器元数据地址 `<HOST>/protocol/oidc/.well-known/openid-configuration`。
- **带 `resource` 参数。** 授权和换码都要带，值是网关路由的资源标识。不带的话拿到的令牌 `aud` 是 client_id，网关会拒。
- **校验授权响应里的 `iss`。** 与元数据的 issuer 逐字比较，不一致就丢弃授权码（RFC 9207）。
- **支持 CIMD，或者能手工配置 client_id（机密客户端再加 client_secret）。** MXID 不支持动态客户端注册。
  支持 CIMD 的客户端，管理员登记它发布的元数据 URL 即可；预先登记的客户端要把本机回调地址
  （如 `http://localhost:<端口>/callback`）登记到第 2 步的应用里。客户端若同时配了 client_id，一般优先用配置的那个。
- **首次登录要在交互环境完成。** 授权码流程需要浏览器；非交互运行的客户端一般做不了，先交互登录一次，之后靠刷新令牌续期。

- **按网关声明申请 scope。** 客户端用网关 `WWW-Authenticate` 里的 `scope`，没有就用受保护资源元数据里的
  `scopes_supported`。资源 scope 要列在网关的 `scopesSupported` 里，客户端才会申请。

- **要刷新令牌就自己申请 `offline_access`。** 网关不声明它，客户端看到 MXID 元数据里有，就在授权请求里加上。
  不加的话 MXID 不发刷新令牌，访问令牌过期（最长 10 分钟）后要重新登录。

实测中，支持上述标准的客户端无需额外配置：申请的 scope 是网关 `scopesSupported` 的 `openid groups` 再加上它自己补的
`offline_access`，授权和换码都带了 `resource`，访问令牌过期后自动刷新，不用重新登录。
公共客户端（`token_endpoint_auth_method: none`）这种组合没有实测。

## 8. 实测中碰到的问题

- **上游只看得到网关的身份。** 上游 MCP 服务器收到的是网关注入的凭据（如 Grafana 服务账号），
  它自己的审计里看不到真实用户。按人的授权只能在网关按 `groups` 做，用户是谁要查 MXID 和网关的日志。
- **上游也要收紧。** 网关的工具白名单之外，上游自己也开只读（如 mcp-grafana 的 `--disable-write`、
  mcp-for-argocd 的 `MCP_READ_ONLY=true`），给上游的凭据只给只读权限。
- **agentgateway 发给上游的 Host 不带端口。** 上游若校验 Host（如 mcp-grafana 的 `--allowed-hosts`），白名单里写不带端口的主机名。
- **mcp-grafana 默认上报使用统计。** 加 `--usage-stats=disabled`。
- **无状态的 MCP 服务器对 GET 返回 405。** 例如 mcp-for-argocd 的 `--stateless` 模式。常见客户端能处理，不影响使用。
