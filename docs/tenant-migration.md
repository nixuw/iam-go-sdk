# 存量数据迁入租户（`tenantmig`）

多租户上线时，每个库里已有的数据要归到 IAM 分配的租户 ID 名下。`tenantmig` 是各工程共用的实现，保证规则一致。它只改数据；表结构的变化由各工程自己的迁移机制做。

## 1. 规则

1. **没有缺省值。** 租户 ID 是必填参数。没有传、或者传的是 0、1、负数，在连接数据库之前就失败（`tenantmig.ErrTenantIDRequired`），不执行任何语句，不写任何记录。
2. **只改写明确指定的旧值。** 旧值与 `-map` 里写出的值逐字节相等的行才改写。`"1 "`、`" 1"`、`"01"`、大小写不同的值都不算相等，`10` 不会被当成 `1`。
3. **对不上的行不自动归属。** 旧值是 0、空、NULL 或其他值的行原样不动，列在记录里，由人用 `-assign` 逐条指定。`-map` 不接受旧值 `""` 和 `"0"`。
4. **三步，每步留记录。** 盘点、改写、核对，每一步在 `-report-dir` 里写一份 JSON 和一份文本记录，文件名带时间，不覆盖以前的。
5. **核对不通过不进入下一步。** 核对失败时命令返回错误（`tenantmig.ErrVerifyFailed`）。
6. **可以重复执行。** 改写做到一半失败后重跑，结果和一次做完一样；全部做完后再跑一次，不再有任何变化。

## 2. 在工程里包一个命令

```go
// main.go：<服务> tenant-migrate ...
case "tenant-migrate":
	cmd := tenantmig.Command{
		Name: "example-service tenant-migrate",
		Columns: []tenantmig.Column{
			{Table: "orders", Old: "company_id", New: "tenant_id"},                // 旧的公司列 → 新的租户列
			{Table: "sessions", Old: "tenant_id", New: "tenant_id", String: true}, // 字符串列，原地改写
			{Table: "devices", New: "tenant_id"},                                  // 没有旧列：新增归属
		},
		Open: func(ctx context.Context) (*sql.DB, error) { return sql.Open("mysql", cfg.DSN) },
	}
	if err := cmd.Run(ctx, os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
```

`Column` 的三种情况：

| `Old` | `New` | 含义 | 改写时 |
| --- | --- | --- | --- |
| 旧列 | 另一列 | 旧的公司列换成新的租户列 | 旧值在 `-map` 里、且租户列还没有值的行，写入对应的租户 ID |
| 与 `New` 相同 | 同一列 | 原地改写（例如字符串的 `tenant_id` 从 `"1"` 改成 `"1001"`） | 值与 `-map` 的旧值逐字节相等的行，改成对应的租户 ID |
| 空 | 租户列 | 表原来没有归属 | 租户列还没有值的行，全部写入 `-tenant-id` |

`String: true` 表示租户列是字符串，租户 ID 按十进制文本读写。租户列名相同的表很多时，可以用 `ColumnsFunc` 配合 `tenantmig.TablesWithColumn(ctx, db, "tenant_id")` 列出来，也可以用它核对清单有没有漏表。

包只依赖 `database/sql`，MySQL 驱动由工程自己引入。

## 3. 执行

在停机窗口内，备份之后：

```bash
# 1. 表结构第一段（工程自己的迁移）：新增的租户列先允许为空、不设缺省值

# 2. 盘点：每张表旧列有哪些取值、各多少行、总行数；不改任何数据
example-service tenant-migrate -step inventory -tenant-id 1001 -map 1=1001 -report-dir ./tenant-migration

# 3. 改写：只改 -map 和 -assign 指明的行
example-service tenant-migrate -step rewrite -tenant-id 1001 -map 1=1001 -assign rows.json -report-dir ./tenant-migration

# 4. 核对：不通过时退出码非 0
example-service tenant-migrate -step verify -tenant-id 1001 -map 1=1001 -assign rows.json -report-dir ./tenant-migration

# 5. 表结构第二段：核对通过后，租户列改为 NOT NULL，加"不得为 0"的约束
# 6. 下一个版本：删除旧列、旧表
```

| 参数 | 说明 |
| --- | --- |
| `-step` | `inventory`、`rewrite` 或 `verify` |
| `-tenant-id` | IAM 分配的租户 ID，必填，大于 1 |
| `-map 旧值=租户ID` | 可以写多次。旧值里可以有 `=`，以最后一个 `=` 为界 |
| `-assign 文件` | 人工逐条指定的行，JSON，格式见下 |
| `-report-dir 目录` | 记录目录，必填。一个库用一个目录，三步用同一个 |

三步要用同样的 `-tenant-id`、`-map`、`-assign`：核对时"认识的租户"就是这三处出现的租户 ID。

人工指定的文件：

```json
[
  {"table": "orders", "key": {"id": "8"}, "tenant_id": 1002},
  {"table": "codes", "column": "tenant_id", "key": {"app": "a", "code": "y"}, "tenant_id": 1001}
]
```

`key` 一般是主键（盘点和改写的记录里列出了主键），必须恰好选中一行；选中 0 行或多行时改写在动第一行数据之前就失败。表里有多个租户列时要写 `column`。人工指定优先于 `-map`。

## 4. 三步各自检查什么

**盘点**（可以在租户列加上之前跑，记录里会标出"租户列还不存在"）：

- 每张表的总行数；旧列的每种取值和行数，以及它在不在 `-map` 里。
- 未归属的行数，其中旧值不在 `-map` 里的行数，以及这些行的主键（最多列 200 行）。
- 第一次盘点的总行数成为基线（`inventory.baseline.json`），以后再盘点不会覆盖它。

**改写**：

- 要求记录目录里已有盘点。
- 先核对每一条人工指定都恰好选中一行，再开始改。
- 顺序：人工指定 → `-map` → 没有旧列的表写入 `-tenant-id`。
- 记录每一类改了多少行、还剩多少行未归属。

**核对**，每一项都满足才算通过：

- 未归属的行数为 0。未归属指租户列是 NULL、0、1、空串，或者（字符串列）不是不带符号、空格、前导零的十进制正整数。
- 没有"不认识的租户"：每一行的租户值都是 `-tenant-id`、`-map` 的新值或 `-assign` 里的租户。这一项用来查出原地改写的列里没有被指定的旧值（例如遗留的 `"2"`），它们看起来像合法的租户 ID。
- 每张表的总行数与盘点时一致。

## 5. 测试

`tenantmig` 自己的测试分两部分：参数校验在根模块里用一个只记录、不执行的假驱动测（`make unit`）；行为在真实的 MySQL 上测，放在单独的模块 `tenantmig/mysqltest` 里，这样 MySQL 驱动不会成为 SDK 的依赖。

```bash
make mysql   # 没有设 TENANTMIG_MYSQL_DSN 时，脚本自己起一个只监听本机的私有 mysqld，跑完关掉
```
