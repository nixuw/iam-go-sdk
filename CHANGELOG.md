# 变更记录

版本号遵循语义化版本。每个版本写明所实现的《Token 验证规范》版本。

## 1.1.0（未发布）

多租户（账号类型、三种身份、租户）。仍实现《Token 验证规范》**1.1**。

不兼容的行为变化（升级前必读）：

- **身份声明必须齐全且自洽**。ID Token、UserInfo、刷新得到的 ID Token、用户主体的 Access Token 都要带 `account_type`、`identity`，租户账号还要带大于 1 的 `tenant_id`；缺字段或组合矛盾一律拒绝，错误同时满足 `iam.ErrInvalidIdentity` 和 `iam.ErrInvalidToken`。IAM 升级前签发的旧 Token 因此全部失效，不会被当成平台管理员。系统 Token 不带这些声明，照常通过，身份字段恒为空。
- **旧会话作废**。内置会话里没有合法身份的记录（旧版本存下的）当作没有会话，用户需要重新登录。
- **`iamtest` 的默认身份**。`iamtest.User` 和用户主体的 `iamtest.Token` 不指定身份时，签出的是默认租户（`iamtest.DefaultTenantID`，1001）的**普通员工**（`TENANT` / `TENANT_USER`），不是管理员。原来默认把测试用户当管理员的测试要改用 `iamtest.PlatformAdmin`、`iamtest.TenantAdmin`；要签旧格式或矛盾的 Token 用 `iamtest.LegacyUser`、`iamtest.WithoutIdentity()` 或 `Claims` 覆盖。

新增：

- **根包**：账号类型 / 身份 / 请求头 / 运行模式常量；`User`、`Identity` 的 `AccountType`、`Identity`、`TenantID`、`TenantName`、`TenantDomain` 和 `IsPlatformAdmin` / `IsTenantAdmin` / `IsTenantUser`；`ValidateIdentity`、`ParseTenantID`、`FormatTenantID`；业务租户解析 `ResolveBusinessTenant`、`TenantScope`；代用户执行的操作者上下文 `Operator`、`OperatorFromHeaders`。
- **`iamdir`**：IAM 目录接口客户端、目录同步器（增量 + 每日全量对账）、部门树算法。
- **`iamtest`**：三种身份的构造函数、`UserTokenFor`、`UpdateUser`。

## 1.0.0（未发布）

实现《Token 验证规范》**1.1**。

首个版本：

- **基础**：配置校验；Discovery；JWKS 缓存；可替换的 HTTP 客户端；可用 `errors.Is` / `errors.As` 区分的错误；`slog` 日志，不输出任何 Token 和凭证。
- **用户登录**（`iam.NewLogin`）：授权码 + PKCE（S256）、`state`、`nonce`；回调校验 `state` 和 `iss`；ID Token 校验；内置本地会话（可替换会话存储）；保护中间件；刷新（并发合并、跨实例租约）；登出；只用协议部分的 `AuthCodeURL` / `Exchange`。
- **调用方**（`iam.NewCaller`）：`client_secret_basic` 和 `private_key_jwt`；按目标和权限集合缓存、到期前续取、并发合并；失败退避；绑定目标的 HTTP 客户端和 gRPC 调用凭证；凭证热更新；撤销。
- **被调用方**（`iam.NewVerifier`）：八项校验；按接口声明访问规则，默认拒绝；RFC 6750 错误响应；手动校验入口；校验后的业务判断；可选的内省。
- **适配**：`iamfiber`（Fiber v2）、`iamhttp`（net/http）、`iamgrpc`（gRPC）。
- **测试辅助与示例**：`iamtest` 本地假 Issuer；六个示例工程。

依赖基线：Go 1.26.11、go-jose v4.1.6、Fiber v2.52.6、grpc v1.83.1。

v1 不包含：用户委托 Token 的获取；SPA、原生应用和命令行程序的登录；Gin、Echo 等框架的专用适配。
