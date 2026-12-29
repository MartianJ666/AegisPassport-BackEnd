# 撤权回执接入与复核

## 当前处理方式

账号停用、策略收紧和账号恢复均有独立变更号与账号权限版本。撤权任务先与本地权限变更一起提交。投递线程在单独事务中获取 60 秒的任务租约，网络请求期间不占用账号锁。下一轮可接管过期租约。重复投递使用同一任务号。

默认只处理 Passport 本地撤权和离线访问令牌到期。停用账号后，须等令牌安全期限结束并处理完已有待办，才可删除账号。恢复账号不会重新启用旧凭据。

## 选择下游应用

按需设置 `passport.delivery.apps`，也可以使用环境变量 `PASSPORT_DELIVERY_APPS`。支持 `gitea`、`pan` 和 `dzzoffice`，多项用英文逗号分隔。留空表示不创建新的下游任务。以下示例只启用 Git 和网盘的核对。

```dotenv
PASSPORT_DELIVERY_APPS=gitea,pan
```

仅配置地址和凭证不会启用应用。启动时会校验应用名称并去重，未知名称或列表中的空项会导致启动失败。每个实例应使用相同配置。启用应用后，停用账号会生成该应用的撤权任务。策略收紧时仅为实际失去准入的已启用应用生成新任务。

未提供回执地址或凭证时，已启用应用的任务会转为人工核对。移除应用后，已有待办仍须处理。队列再次领取旧任务时会转为人工核对，不再向已移除的应用发起请求。修改配置前应先等待正在执行的请求结束。若账号的权限版本发生变化，未完成的核对随新版本保留。当前已经获准访问的应用需要人工核对旧凭据，以免误撤新授权。

## 接入应用回执

在受管配置中为每个应用单独提供 `passport.delivery.<应用>.url` 和 `passport.delivery.<应用>.key`。远端使用 HTTPS，本机仅允许 `http://127.0.0.1`。地址不接受用户信息、查询串、片段和重定向。为每个应用配置独立且仅能执行该操作的凭证。接管已有操作前，先将旧执行方切换为只读对账。

Passport 发送 POST 请求，使用 Bearer 凭证，并把任务号写入 `Idempotency-Key`。合成请求示例如下。

```json
{
  "taskId": "d5ec68fb-48c8-424d-ae10-601f2b099001",
  "changeId": "7b4936ea-cb65-46db-84d0-cb1f6a5dc002",
  "subject": 41,
  "version": 7,
  "application": "gitea",
  "action": "revoke",
  "requiredChecks": ["sessions", "personalTokens", "sshKeys"]
}
```

适配器按稳定的数字主体编号绑定本地账号，按主体和应用保存最新版本。执行前核对当前有效版本与目标状态，拒绝旧的或与当前准入冲突的操作。同一任务再次投递时返回已知的检查结果，避免重复执行或误伤后来获得的新授权。处理耗时较长时，先返回 HTTP 202，后续由原任务重试获取实际结果。

完成后返回 HTTP 200 和不超过 4 KiB 的 JSON。任务号、变更号、主体编号、权限版本及应用必须与请求一致。主体和版本均使用整型值。只有 `state` 为 `revoked` 且全部必查项为布尔值 `true` 才能自动确认。合成成功响应示例如下。

```json
{
  "taskId": "d5ec68fb-48c8-424d-ae10-601f2b099001",
  "changeId": "7b4936ea-cb65-46db-84d0-cb1f6a5dc002",
  "subject": 41,
  "version": 7,
  "application": "gitea",
  "state": "revoked",
  "checks": {"sessions": true, "personalTokens": true, "sshKeys": true}
}
```

| 应用 | 必查项目 |
|---|---|
| `gitea` | `sessions` 登录会话、`personalTokens` 个人令牌、`sshKeys` SSH 凭据 |
| `pan` | `sessions` 登录会话、`shareLinks` 分享链接、`writeAccess` 写入权限 |
| `dzzoffice` | `sessions` 登录会话、`collaboration` 协作权限、`editing` 编辑权限 |

HTTP 408、429、5xx、网络异常和回执不匹配会退避重试。已受理且未确认的任务继续核对。连续 8 次未确认转人工。`passport.delivery.enabled=false` 暂停整个投递队列，包括离线令牌的到期确认。暂停期间仍会记录任务，未完成的回执会阻止删除账号。恢复投递前核对待办与旧执行方的处理状态。

## 离线令牌

自验签的旧访问令牌需要等待实际或保守估计的有效期结束。V20 保存每名成员的最晚签发到期时间，不保存令牌内容。启动时同时记录历史有效期下限，默认 900 秒，并取现有客户端配置的最大值。若升级前曾减少客户端有效期或移除客户端，应把历史最大值写入 `passport.delivery.legacy-token-ttl-seconds`。每次撤权还会从当前时刻起保留至少 900 秒或客户端最大有效期，取更长者，并额外等待 60 秒以容纳时钟偏差。队列会在到期后自动确认。恢复账号会保留未完成的期限，管理端不能提前确认该项。

## 人工核对

通过管理接口按成员或待办筛选。逐项核对应用实际状态、任务号和版本。核查记录保存在工单系统，`evidence` 只填 4 到 100 位工单编号，使用英文字母、数字、下划线、连字符或点。避免填写任何用户名、密钥或原始响应。确认或重试须具备管理员角色、`user:write`、`audit:read`、`lifecycle:review` 和近期验证。不得处理自己的撤权待办。

向 `POST /api/admin/lifecycle/receipts/{id}` 提交 `{"retry":false,"evidence":"CASE-123"}` 确认核查，或提交 `{"retry":true}` 请求重试。重试会重置尝试次数并保留历史记录。应用仍未启用时，重试会再次转入人工核对。

投递历史由 `GET /api/admin/lifecycle/receipts/{id}/attempts?offset=0` 返回，按新到旧每次 50 条。历史包含状态、时间、摘要和人工操作人编号。待办可通过 `GET /api/admin/lifecycle?pendingOnly=true&offset=0` 分页查询，每次 60 个变更。
