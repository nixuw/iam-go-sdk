# 目录同步（`iamdir`）

IAM 是企业（租户）、部门、账号的唯一来源。需要这些数据的系统用 `iamdir` 在自己的库里保留一份**只读镜像**，授权、人员选择、统计都读镜像，不在请求路径上实时查 IAM。

本文说明怎样接入、同步器的行为、`Store` 怎样实现，以及部门树的统一算法。

## 1. 接入

```go
caller, err := iam.NewCaller(ctx, iam.CallerConfig{Issuer: issuer, ClientID: svcID, Credential: iam.ClientSecret(secret)})

client, err := iamdir.NewClient(iamdir.ClientConfig{
	Caller:   caller,
	BaseURL:  issuer,                  // IAM 的地址，不带路径；客户端自己加 /api/directory/v1
	Resource: "urn:iam:app:directory", // 目录服务的资源标识，以 IAM 控制台显示的为准
})

syncer := iamdir.NewSyncer(client, store, iamdir.SyncOptions{
	Interval: time.Minute, // 1 至 5 分钟，超出范围会被收进这个范围
	Logger:   logger,
})
go syncer.Run(ctx) // 常驻：先全量，之后每个 Interval 增量，每天一次全量对账
```

在 IAM 里要登记的：本系统的服务凭证对目录服务的应用间授权，权限码按需要选。

| 权限码 | 用途 |
| --- | --- |
| `directory.tenants.read` | 读企业清单。必需 |
| `directory.users.read` | 读账号。必需 |
| `directory.departments.read` | 读部门。只同步管理员（`AdminsOnly`）的系统不需要 |
| `directory.users.contact` | 账号的邮箱、手机号。只有设了 `WithContact` 的系统需要 |

## 2. 同步器做什么

| 轮次 | 做法 |
| --- | --- |
| 增量（每个 `Interval`） | 按水位（`updated_since`）拉企业、部门、账号的变化，包含墓碑；墓碑对应的行调 `Delete…`。水位每次回退 5 秒重读，已经写过的行不会重复写 |
| 全量对账（首次，之后每 `FullEvery`，默认也是上限 24 小时） | 把整个目录读完，校验，写入，**最后**才把"镜像里有、目录里没有"的行标记为已删除 |
| 单查（`EnsureUser`） | 登录或受托调用遇到镜像里没有的账号时，单查一次并补进镜像（连同它的企业） |

几条保证：

- **不完整就不删除。** 全量对账先把三类数据全部读完才开始写；读的过程中任何一步失败，本轮放弃，镜像原样不动，水位不推进，下一轮重来。只有整轮成功才会做删除标记。
- **目录骤减时放弃本轮。** 出现下面任一情况，认为是上游同步出了问题，本轮不写任何东西，返回 `iamdir.ErrUnsafeSync`：镜像里有企业而目录返回 0 个；镜像里的部门超过 5 个而目录返回 0 个；镜像里的账号超过 5 个而目录返回 0 个；镜像里的有效员工超过 20 个而目录里的有效员工不到一半。确认是真实变化后，由人调用 `syncer.ForceFull(ctx)` 跳过这项检查。
- **删除前再确认。** 全量列表里缺少的账号（不超过 200 个时）逐个单查，确实已删除或不存在才标记删除，仍然存在的照常写入。
- **畸形数据不落库。** 部门的 `path` 不是以自身 ID 结尾、与 `parent_id` 对不上，账号或部门没有租户，租户 ID 不大于 1：本轮失败，不写入。
- 失败的轮次只记日志，`Run` 不退出，下一个 `Interval` 再试。全量对账失败后，本轮仍会做一次增量，全量在 15 分钟后重试。
- 多副本：`Store` 另外实现 `iamdir.Locker`（MySQL 里用 `GET_LOCK`）时，同一时刻只有一个副本同步，拿不到锁的那一轮直接跳过（`SyncResult.Skipped`）。

### 只同步管理员（`AdminsOnly`）

只需要知道"谁是哪家企业的管理员"的系统（例如 Agent Runtime）把 `SyncOptions.AdminsOnly` 设为 `true`：

- 只拉企业和各企业的管理员（`admins_only=true`），不拉部门，不需要 `directory.departments.read`。
- 每一轮都读完整的管理员名单并对账：不再是管理员的人在一个 `Interval` 内从镜像里移除（调 `DeleteUsers`）。
- 管理员名单为空而镜像里有管理员时，同样按"骤减"放弃本轮。
- `Store` 嵌入 `iamdir.NoDepartments` 就不用写三个部门方法。
- `EnsureUser` 查到的不是管理员时照常返回，但不写入镜像。

### 用镜像判断，不只看登录时的声明

登录结果里的 `identity` 是签发那一刻的值。IAM 里撤销管理员、停用账号之后，已经登录的会话要到刷新时才知道。所以：

- 租户账号当前是否有效、是不是租户管理员，以镜像为准：`user.Effective()`（未删除，状态为 `active` 或 `locked`）、`user.IsTenantAdmin`，并且所属企业的状态是 `active`。
- 平台账号不在企业目录里，`EnsureUser` 对它返回 `iamdir.ErrNotFound`。平台管理员的权限只看本次登录会话里 IAM 给的身份。

## 3. 实现 `Store`

`Store` 是镜像在本系统库里的读写接口，共 12 个方法，每个对应一两条语句。同步器决定写什么、删什么，`Store` 只负责执行。

| 方法 | 要做的事 |
| --- | --- |
| `LoadState` / `SaveState` | 读写一行同步状态（三个水位、上次全量时间、上次成功时间）。没有时返回零值 |
| `SaveTenants` / `SaveDepartments` / `SaveUsers` | 按 ID 插入或更新。不会收到墓碑。被标记删除的行再次写入时恢复为存在。`SaveUsers` 用账号的 `DepartmentIDs` 整体替换它的部门关系 |
| `TenantIDs` / `DepartmentIDs` / `UserIDs` | 返回没有被标记删除的全部 ID |
| `DeleteTenants` / `DeleteDepartments` / `DeleteUsers` | 标记删除（或物理删除，由系统自己定）。ID 不存在或已删除不算错误 |
| `CountEffectiveUsers` | 未删除且状态为 `active` 或 `locked` 的账号数 |

实现时注意：

- 每个方法都可能在失败后用同样的参数再调一次，结果必须一样。
- 时间按 UTC、微秒精度保存。
- `EnsureUser` 会在同步进行中写入，`Store` 要能并发使用。
- 镜像表只通过 `Store` 写，业务代码不改它。
- 一次调用最多 500 行。

MySQL 的写法示意（表名、列名各系统自己定）：

```sql
-- SaveUsers：每个账号一条，部门关系先删后插
INSERT INTO dir_user (id, tenant_id, username, display_name, status, is_tenant_admin, updated_at, deleted_at)
VALUES (?, ?, ?, ?, ?, ?, ?, NULL)
ON DUPLICATE KEY UPDATE tenant_id = VALUES(tenant_id), username = VALUES(username), display_name = VALUES(display_name),
  status = VALUES(status), is_tenant_admin = VALUES(is_tenant_admin), updated_at = VALUES(updated_at), deleted_at = NULL;

-- DeleteUsers
UPDATE dir_user SET deleted_at = UTC_TIMESTAMP(6) WHERE id IN (?, ?, …) AND deleted_at IS NULL;

-- UserIDs
SELECT id FROM dir_user WHERE deleted_at IS NULL;

-- CountEffectiveUsers
SELECT COUNT(*) FROM dir_user WHERE deleted_at IS NULL AND status IN ('active', 'locked');
```

测试时不必连 IAM：`iamtest` 提供假的目录接口和一个内存 `Store`，见 README 的"测试"一节。

## 4. 部门树：全平台只用这一套算法

部门的 `path` 是从根到本部门的 ID 链，首尾都有 `/`，例如 `/1/3/12/`。

| 函数 | 作用 |
| --- | --- |
| `DeptPath(parentPath, id)` | 由上级的 path 得到本部门的 path：`"" + 1 → "/1/"`，`"/1/" + 3 → "/1/3/"` |
| `PathIDs(path)` | `"/1/3/12/" → [1 3 12]`，即本部门和它的全部上级 |
| `InSubtree(ancestorPath, path)` | `path` 是否在 `ancestorPath` 这棵子树里（含自身） |
| `SubtreeLike(path)` | SQL `LIKE` 用的前缀模式，已转义；`path` 不合法时返回一个什么都匹配不到的模式 |
| `AncestorsOf(deptPaths)` | 一个人所在各部门及其全部上级的 ID，去重 |

**"某人命中部门 D（含下级）" 等价于 "D 的 ID 在 `AncestorsOf(此人各部门的 path)` 里"。** 授权、角色成员、任务指派、设备归属都按这个算，不要各写各的前缀比较（`/1/` 是 `/12/` 的文本前缀吗？不是，但手写很容易写错）。

```go
// 这个人能不能用授给部门 3（含下级）的东西
paths := deptPathsOf(user.DepartmentIDs) // 从镜像里取
allowed := slices.Contains(iamdir.AncestorsOf(paths), 3)
```

格式不合法的 path（缺首尾斜杠、有空段、前导零、重复的 ID）在这些函数里一律按"什么都不匹配"处理。
