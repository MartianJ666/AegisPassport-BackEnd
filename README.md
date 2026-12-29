# AegisPassport-BackEnd

[![Java](https://img.shields.io/badge/Java-21-ED8B00?logo=openjdk&logoColor=white)](https://openjdk.org/)
[![Spring Boot](https://img.shields.io/badge/Spring%20Boot-4.2.1-6DB33F?logo=springboot&logoColor=white)](https://spring.io/projects/spring-boot)
[![Spring Security](https://img.shields.io/badge/Spring%20Security-7.2.1-6DB33F?logo=springsecurity&logoColor=white)](https://spring.io/projects/spring-security)
[![Flyway](https://img.shields.io/badge/Flyway-DB%20Migration-CC0200?logo=flyway&logoColor=white)](https://flywaydb.org/)
[![License: GPL-3.0-only](https://img.shields.io/badge/License-GPL--3.0--only-blue.svg)](./LICENSE)

**AegisPassport** 提供统一登录、OAuth 2.0 / OpenID Connect、账号治理和应用授权。配套前端见 [AegisPassport-FrontEnd](https://github.com/MartianJ666/AegisPassport-FrontEnd)。

**1.2.1 · 2026 年 12 月 29 日**　[更新日志与升级步骤](CHANGELOG.md) · [环境变量模板](.env.example) · [撤权回执接入](src/main/java/io/aegis/passport/integration/README.md)

> 从 1.0.0 升级时，请先备份数据库和上传目录，配置独立的 `PASSPORT_OAUTH_GRANTS_KEY`，并核对前端是否支持近期验证和账号确认。使用持久数据库时，缺少授权密钥或密钥与数据库不匹配都会阻止启动。

## 核心功能

- **单点登录**支持授权码、PKCE S256、OIDC Discovery、JWKS、账号选择和授权同意。授权记录与一次性流程票据加密保存在数据库中，可跨实例接续。刷新令牌轮换后，旧令牌失效。
- **身份验证**支持管理员登记通行密钥、生成一次性恢复码和敏感操作前的近期验证。用户自行修改密码后保留当前设备，撤销其他设备及原有 OAuth 授权。管理员重置密码会注销该账号的全部设备。
- **访问治理**支持组织范围内的角色、调动前的权限预览、临时授权审批、离职撤权和应用回执。API 密钥支持使用范围、有效期、轮换和服务账号负责人交接。
- **权限查询**实时读取角色关系和有效的个人授权。可选 Redis 缓存只保存带签名的权限 ID 与代码对照表。详情见[缓存配置](CHANGELOG.md#redis)。
- **通用业务**支持邮件验证码、自助注册、上游 OIDC 登录、登录背景、定向公告、设备管理和关键操作审计。所有认证和管理请求都应通过 HTTPS 传输。

---

## 认证与授权核心流程

```text
第三方业务应用 (Client)                 AegisPassport (FrontEnd + BackEnd)
         │                                              │
         ├── 1. 重定向至 /oauth2/authorize ────────────▶│ (携带 client_id, state, code_challenge)
         │                                              ├── 2. 校验会话与应用访问策略 (Policy)
         │                                              ├── 3. 登录、选择账号并按需进入同意页
         │                                              ├── 4. 用户完成登录 / 授权同意确认
         │◀── 5. 回调 redirect_uri?code=...&state=... ──┤
         │                                              │
         ├── 6. 后端调用 /oauth2/token ────────────────▶│ (携带 code + code_verifier)
         │◀── 7. 返回 access_token / id_token ──────────┤ (RS256 签名，可通过 /oauth2/jwks 验签)
```

---

## 本地快速启动

### 1. 环境准备
- 安装 **JDK 21**。仓库已内置 Gradle Wrapper（`./gradlew`），无需本地额外安装 Gradle。

### 2. 启动开发实例

```bash
git clone https://github.com/MartianJ666/AegisPassport-BackEnd.git
cd AegisPassport-BackEnd

# Linux / macOS
./gradlew bootRun

# Windows PowerShell
.\gradlew.bat bootRun
```

- 默认激活 `local` 配置，后端监听 `8421`，前端来源为 `http://localhost:8420`。访问 `http://localhost:8421/.well-known/openid-configuration` 可核对服务发现信息。
- 开发模式使用 **H2 内存数据库** 和内存缓存。Gradle 从迁移文件生成本地 JDBC 表结构。进程停止后，开发数据和临时授权密钥会一并丢失。

### 3. 初始管理员账号配置

首次启动且数据库无管理员账号时，系统会自动创建初始管理员：
- **默认用户名**：`admin`
- **默认密码**：随机生成的 20 位高强度密码，仅在首次初始化时的控制台日志中打印一次（查找 `username:` 与 `password:` 行）。

如需在启动前指定固定的初始管理员账号和密码：

```bash
# Linux / macOS
BOOTSTRAP_ADMIN_USERNAME=admin \
BOOTSTRAP_ADMIN_PASSWORD='replace-with-your-own-password' \
./gradlew bootRun
```

```powershell
# Windows PowerShell
$env:BOOTSTRAP_ADMIN_USERNAME = 'admin'
$env:BOOTSTRAP_ADMIN_PASSWORD = 'replace-with-your-own-password'
.\gradlew.bat bootRun
```

> **注意**：若未配置 `JWT_SECRET`，开发实例每次重启都会生成临时签名密钥，导致重启前签发的登录 Token 失效。

---

## 业务配置与权限规则

### 1. 自助注册与第三方 OIDC 登录
- **自助注册**：默认开启（`REGISTRATION_SELF_SERVICE_ENABLED=true`）。管理员需先在控制台 **「邮件配置」** 中保存并启用 SMTP，用户才能收到注册邮箱验证码。设为 `false` 后将关闭自助注册及首次第三方登录的自动建号功能（管理员后台建号不受影响）。
- **上游 OIDC 接入**：采用标准 OIDC Discovery 协议，不硬编码特定服务商。配置环境变量 `THIRD_PARTY_CONFIG_ENVELOPE_KEY` 后，在后台填写上游 `Issuer`、`Client ID` 与 `Client Secret`，系统会自动生成并展示需在上游登记的回调地址（Redirect URI）。

### 2. 应用访问控制判定优先级

系统在用户登录或发起 OAuth 授权时，通过 `ClientAccessPolicy` 按以下优先级（自上而下）执行准入校验：

1. **全局状态拦截**：若用户账号被禁用/锁定/封禁，或目标 OAuth 应用处于禁用状态，**直接拒绝**。
2. **个人显式黑名单**：若管理员为该用户配置了针对该应用的「禁止访问」个人规则，**直接拒绝**。
3. **个人特例白名单**：若管理员为该用户配置了有效的「允许访问」个人规则（未过期），**直接放行**（可覆盖组织与角色限制；规则过期后自动回退至常规校验）。
4. **组织与角色双重满足**：其余情况下，用户必须**同时满足**所属组织的准入规则与所拥有角色的访问权限。

> **权限分离原则**：组织成员关系仅用于数据归属与组织级应用访问策略，将用户加入组织**不会**自动赋予其后台管理权限。

---

## 生产环境配置

使用 `docker` 配置连接 **MySQL 8.4** 与 **Redis**。先创建使用 `utf8mb4` 的数据库。新库由 Flyway 从 `B8` 初始化并迁移到 `V23`。已有 `V13` 的通用版按顺序执行 `V16–V23`，无需创建 `V14` 或 `V15`。

复制 [.env.example](.env.example) 后填写本环境的值。Spring Boot 不会自动读取 `.env`，直接运行 JAR 时请通过进程管理器注入环境变量。容器可使用 `--env-file .env`。

### 环境变量清单

| 变量名 | 必填 | 说明 |
| :--- | :---: | :--- |
| `SPRING_PROFILES_ACTIVE` | 是 | 生产环境固定设为 `docker` |
| `SPRING_DATASOURCE_URL` | 是 | MySQL JDBC 连接串（如 `jdbc:mysql://mysql:3306/aegis_passport?useUnicode=true&characterEncoding=utf8`） |
| `SPRING_DATASOURCE_USERNAME` | 是 | MySQL 用户名 |
| `SPRING_DATASOURCE_PASSWORD` | 是 | MySQL 密码 |
| `SPRING_REDIS_HOST` | 是 | Redis 主机地址 |
| `SPRING_REDIS_PORT` | 否 | Redis 端口，默认 `6379` |
| `SPRING_DATA_REDIS_PASSWORD` | 否 | Redis 认证密码（若启用） |
| `SPRING_DATA_REDIS_DATABASE` | 否 | Redis 数据库索引，默认 `0` |
| `PASSPORT_OAUTH_GRANTS_KEY` | 是 | 独立的 32 字节随机密钥，以标准 Base64 编码。所有实例共用，与备份配套保存 |
| `PASSPORT_ROLE_CACHE_ENABLED` | 否 | 默认 `false`，启用时要求 `CACHE_PROVIDER=redis` |
| `PASSPORT_ROLE_CACHE_SIGNING_KEY` | 条件 | 启用权限字典时必填，32 字节随机值编码为 64 个小写十六进制字符 |
| `PASSPORT_PASSKEYS_ORIGIN` | 否 | 进行 WebAuthn 验证的前端来源，默认沿用 `FRONTEND_URL`。需为 HTTPS 或本地开发的 HTTP localhost，不带路径和尾斜杠 |
| `PASSPORT_DELIVERY_APPS` | 否 | 默认空，按需填写以逗号分隔的回执适配器，见[接入说明](src/main/java/io/aegis/passport/integration/README.md) |
| `JWT_SECRET` | 是 | 固定的内部会话 JWT 签名密钥（至少 32 个字符） |
| `THIRD_PARTY_CONFIG_ENVELOPE_KEY` | 是 | 独立的 32 字节 Base64 密钥，用于信封加密存储上游 OIDC 客户端密钥 |
| `OAUTH2_ISSUER` | 是 | Passport 认证服务的对外公开 HTTPS Origin（如 `https://passport.example.com`） |
| `FRONTEND_URL` | 是 | 前端登录与管理界面的对外公开 Origin |
| `CORS_ALLOWED_ORIGINS` | 是 | 允许携带凭据跨域访问的前端 Origin，多个值以英文逗号分隔 |
| `CONSENT_BASE_URL` | 否 | 独立授权同意页面的 Origin，留空则默认与 `FRONTEND_URL` 一致 |
| `BOOTSTRAP_ADMIN_USERNAME` | 否 | 空库首次初始化时的管理员用户名，默认 `admin` |
| `BOOTSTRAP_ADMIN_PASSWORD` | 否 | 空库首次初始化时的管理员密码，留空则随机生成并打印至日志 |
| `REGISTRATION_SELF_SERVICE_ENABLED` | 否 | 是否允许自助注册，默认 `true` |
| `UPLOAD_DIR` | 否 | 用户头像、应用图标及登录背景图的持久化存储目录 |
| `SERVER_PORT` | 否 | 服务监听端口，默认 `8421` |

### 生成生产随机密钥

首次配置时分别生成，保存在受控的密钥存储中。升级或重启时沿用原值。不要把密钥提交到版本库。

```bash
# 生成 JWT_SECRET
openssl rand -base64 48

# 分别生成 PASSPORT_OAUTH_GRANTS_KEY 和 THIRD_PARTY_CONFIG_ENVELOPE_KEY
openssl rand -base64 32
openssl rand -base64 32

# 只在启用权限字典时生成 PASSPORT_ROLE_CACHE_SIGNING_KEY
openssl rand -hex 32
```

---

## 构建与容器化部署

### 1. 编译打包与运行回归测试

```bash
# 执行全量单元与集成回归测试，并构建可执行 Fat JAR
./gradlew clean check bootJar

# 直接运行 JAR
java -jar build/libs/AegisPassport-BackEnd-1.2.1.jar
```

`check` 同时执行 Spring 依赖版本校验、模块边界检查和回归测试。测试使用隔离的 H2 数据库实例，覆盖注册权限控制、角色与组织准入策略、多设备会话管理、授权续接、账号切换、PKCE 校验及令牌撤销等核心链路。

### 2. Docker 镜像构建与运行

仓库 `Dockerfile` 基于非 root 用户运行已打包的 JAR 文件：

```bash
# 1. 构建镜像（确保 build/libs 中只有本次构建的可执行 JAR）
docker build -t aegis-passport-backend:local .

# 2. 创建前后端通信桥接网络
docker network create passport

# 3. 启动后端容器
docker run -d --name server \
  --network passport \
  --env-file .env \
  -v passport-uploads:/app/uploads \
  aegis-passport-backend:local
```

> **网络与持久化提示**：
> - 容器内的 `localhost` 指向容器自身，`.env` 中的 MySQL 与 Redis 地址请填写同网络容器名或宿主机内网 IP。
> - 前端 Nginx 容器默认通过 `http://server:8421` 代理请求至本容器。
> - 版本升级前请务必备份 MySQL 数据库与 `/app/uploads` 挂载卷，并核对 Flyway 迁移脚本版本。

---

## 核心端点概览

| 路径 | 协议 / 用途说明 |
| :--- | :--- |
| `/.well-known/openid-configuration` | OIDC 服务发现元数据端点（Discovery） |
| `/oauth2/authorize` | OAuth 2.0 / OIDC 授权请求端点 |
| `/oauth2/token` | 授权码交换与刷新令牌端点（支持 PKCE `code_verifier`） |
| `/oauth2/jwks` | OIDC 公钥集端点（供业务应用验证 `id_token` 签名） |
| `/oauth2/revoke` | 令牌撤销端点 |
| `/userinfo` | OIDC 标准用户身份声明（Claims）端点 |
| `/api/auth/*` | 账号登录、注册、验证码、RSA 公钥及第三方登录流程接口 |
| `/api/verification` | 当前设备的近期验证、通行密钥与恢复码状态 |
| `/api/admin/access/*` | 组织调动预览和特批申请 |
| `/api/admin/lifecycle` | 账号变更与撤权进度 |
| `/api/admin/*` | 受 RBAC 权限保护的系统与租户管理接口 |
| `/swagger-ui.html` | OpenAPI / Swagger 在线接口文档 |

**多实例部署**需要共享 MySQL、签名密钥和授权密钥。OAuth 授权与流程票据支持跨实例处理。WebAuthn 挑战和部分浏览器状态仍保存在发起请求的实例中，部署时应保留会话亲和性并验证完整登录流程。对外服务切换前，先验证授权码交换、刷新、退出与撤销。

---

## 开源许可证

本仓库源码基于 **GNU General Public License v3.0 only**（SPDX：`GPL-3.0-only`）协议开源，完整条款请参阅 [LICENSE](./LICENSE)。第三方开源依赖及 Gradle Wrapper 保留其各自原始许可证，详情见 [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md)。