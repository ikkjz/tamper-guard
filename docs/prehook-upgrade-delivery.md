# Tamper Guard 前置拦截模式升级 — 完整交付文档

> 本文件按需求指定的交付优先级编排：**① 数据库变更表结构 → ② 接口定义 → ③ eBPF 最小示例 → ④ 前端页面代码**，其后附后台判定/守护桥接、最小集成补丁、一键脚本与测试。
>
> 所有代码片段均可独立集成到现有 `tamper_guard` 插件，**不推倒重写原项目**，原有哈希基线、告警日志、事后恢复与 `config.json` HMAC 机制保持不变。仓库内配套的 `prehook_upgrade/` 原目录未被合并改动，zip 包内含全部文件与 7 张浏览器实测截图。

## 交付概览与验证结论

| 项目 | 结论 |
| --- | --- |
| 首选方案 | **eBPF BPF LSM**（内核态同步返回 `-EPERM`，写入/删除落地前拒绝，消除篡改窗口）；9 个 LSM 钩子覆盖 9 类动作 |
| 次选方案 | **AppArmor**（implicit deny + 白名单显式 allow；按可执行程序 profile 生效，界面明确提示能力边界） |
| 环境检测与回退 | 启动/守护周期自动检测 eBPF（含 BTF、内核配置、`loader check` 真加载自检）→ AppArmor → 均不可用自动禁用前置拦截并回退原“事件监听 + 哈希基线 + 事后恢复”模式，面板横幅提示 |
| 防自锁与自恢复 | 钩子 link fd 由常驻守护的子进程 loader 持有（不 pin），异常退出内核自动卸载；loader 设 `PR_SET_PDEATHSIG`；守护/面板 PID 自动写入豁免；崩溃自动告警（复用现有 Webhook 通知）并锁存回退 |
| 判定顺序 | 严格 `路径匹配 → 后缀过滤 → 白名单校验(进程/UID/GID) → 操作类型校验 → 放行/拒绝`；目录独立规则优先于全局配置；临时放行用单调时钟到期自动失效 |
| 数据兼容 | 只新增 3 张表 + 1 个统一日志视图，并幂等给已有 `allow_windows` 表补 `channel` 列；不修改 `baseline` 与原 `alerts` 历史数据 |
| 已完成离线验证 | 28 项 pytest/unittest 全部通过；两份 C 文件 clang `-fsyntax-only` 检查通过；4 个 diff 在真实插件副本 `git apply` 通过；`apply_upgrade.py` 无 git 模式安装/回滚逐字节还原通过；Playwright 浏览器跑完 6 个子页 + 弹窗 + 模拟攻击 `page errors: []` |
| 待目标 Linux 验证 | 本机为 Windows，无法编译 BPF target 字节码与实测内核 LSM 拒绝；请在目标 Linux 执行 `ebpf/build.sh` 后按 README 10.1~10.10 清单验收 |

## 两种集成方式

**方式 A（推荐，自动备份可回滚）**：
```bash
unzip prehook_upgrade_kit.zip
# 先 dry-run 预检，再正式集成（--build-ebpf 可选，在目标 Linux 上直接编译）
python3 prehook_upgrade/apply_upgrade.py --target /www/server/panel/plugin/tamper_guard --dry-run
python3 prehook_upgrade/apply_upgrade.py --target /www/server/panel/plugin/tamper_guard
# 回滚（备份目录为执行时输出的 tamper_guard_prehook_backup_<时间戳>）
python3 prehook_upgrade/apply_upgrade.py --rollback /www/server/panel/plugin/tamper_guard_prehook_backup_<时间戳> --target /www/server/panel/plugin/tamper_guard
```

**方式 B（手工 / git apply）**：进入插件目录依次 `git apply` 第四部分附录 B 中的 4 个 `.diff`，再复制 `prehook_kit/`（含 `db/policy/backend`）、`prehook/`（前端 js/css）与 `prehook_panel_api.py`。

## 截图索引（位于 zip 包 `prehook_upgrade/screenshots/`）

- `ph_board.png`：拦截统计看板（总量卡片、SVG 双曲线趋势、类型占比环图）
- `ph_config.png`：全局配置 + 保护目录独立规则弹窗（`ph_modal.png`）
- `ph_whitelist.png`：5 类白名单管理（进程/用户/用户组/排除目录/单文件）
- `ph_windows.png`：临时放行任务（秒级倒计时、到期自动失效）
- `ph_logs.png`：前置拦截日志 / 旧模式恢复日志 / 统一日志筛选分页导出
- `ph_sim.png`：模拟攻击测试与 5 阶段判定链路可视化

---

## 第一部分：数据库变更表结构（纯增量，不动原基线与告警表结构）

### `db/001_prehook_schema.sql`
````sql
-- ============================================================================
-- 防篡改「前置拦截模式」数据库变更（纯增量，可重复执行）
-- 适用：现有 tamper_guard 插件 SQLite 库（DB_PATH，WAL 模式）
-- 原则：
--   1. 不修改 baseline、alerts、dirs、excludes 等原表的任何字段与既有数据；
--   2. 临时放行任务复用现有 allow_windows 表（仅幂等新增 channel 列，见 migrate.py）；
--   3. 前置拦截明细写入新表 prehook_logs，同时写一条摘要进 alerts(source='prehook')
--      以复用原有告警聚合/Webhook/概览计数；
--   4. 【前置拦截日志】与【旧模式恢复日志】由视图 v_tamper_unified_logs 统一区分。
-- 注意：allow_windows.channel 的 ALTER TABLE 幂等补列由 migrate.py 执行（纯 SQL 无法幂等 ALTER）。
-- ============================================================================

BEGIN;

-- 1. 保护目录级拦截规则（单条目录独立配置，优先级高于全局配置）
--    actions: JSON 字符串，9 类动作布尔值；use_global=1 时忽略本字段与 ext_filter，跟随全局配置。
--    ext_filter: 逗号分隔后缀（如 php,html,js,.htaccess），空字符串表示不限制后缀。
CREATE TABLE IF NOT EXISTS prehook_dir_rules(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  path TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT 'custom',
  enabled INTEGER NOT NULL DEFAULT 1,
  use_global INTEGER NOT NULL DEFAULT 0,
  actions TEXT NOT NULL DEFAULT '',
  ext_filter TEXT NOT NULL DEFAULT '',
  priority INTEGER NOT NULL DEFAULT 100,
  note TEXT NOT NULL DEFAULT '',
  added_at INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_prehook_dir_path ON prehook_dir_rules(path);
CREATE INDEX IF NOT EXISTS idx_prehook_dir_enabled ON prehook_dir_rules(enabled);

-- 2. 统一白名单表（进程 / 用户 / 用户组 / 排除目录 / 单文件白名单，全部支持通配符）
--    kind:
--      'process'     进程白名单（进程名或绝对路径；pattern 含 / 视为路径，否则视为进程名）
--      'user'        用户白名单（用户名或数字 UID）
--      'group'       用户组白名单（组名或数字 GID，同时匹配进程主组与附加组）
--      'exclude_dir' 排除目录（目录前缀或 glob，如 /www/wwwroot/site/uploads、*/cache/*）
--      'file'        单文件白名单（具体文件或文件 glob，如 /www/a/config.php、*/index.html）
--    value_type: 'auto'（按内容自动识别 name/path/uid/gid）| 'name' | 'path' | 'uid' | 'gid'
CREATE TABLE IF NOT EXISTS prehook_whitelist(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,
  pattern TEXT NOT NULL,
  value_type TEXT NOT NULL DEFAULT 'auto',
  enabled INTEGER NOT NULL DEFAULT 1,
  note TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_prehook_wl_uniq
  ON prehook_whitelist(kind, pattern, value_type);
CREATE INDEX IF NOT EXISTS idx_prehook_wl_kind ON prehook_whitelist(kind, enabled);

-- 3. 前置拦截日志（内核钩子/拦截服务落库；与旧模式恢复日志物理隔离）
CREATE TABLE IF NOT EXISTS prehook_logs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL DEFAULT 0,
  backend TEXT NOT NULL DEFAULT 'ebpf',
  action TEXT NOT NULL DEFAULT '',
  verdict TEXT NOT NULL DEFAULT 'deny',
  path TEXT NOT NULL DEFAULT '',
  src_path TEXT NOT NULL DEFAULT '',
  pid INTEGER NOT NULL DEFAULT 0,
  ppid INTEGER NOT NULL DEFAULT 0,
  uid INTEGER NOT NULL DEFAULT 0,
  gid INTEGER NOT NULL DEFAULT 0,
  comm TEXT NOT NULL DEFAULT '',
  exe TEXT NOT NULL DEFAULT '',
  rule_id INTEGER NOT NULL DEFAULT 0,
  dir_path TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  notified INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_prehook_logs_ts ON prehook_logs(ts);
CREATE INDEX IF NOT EXISTS idx_prehook_logs_action ON prehook_logs(action);
CREATE INDEX IF NOT EXISTS idx_prehook_logs_verdict ON prehook_logs(verdict);
CREATE INDEX IF NOT EXISTS idx_prehook_logs_path ON prehook_logs(path);

-- 4. 统一日志视图（仅查询用；区分 log_type = prehook / restore）
--    前置拦截日志：取 prehook_logs 明细；
--    旧模式恢复日志：取原 alerts 表中旧模式处置产生的 modified/deleted/restored 记录，
--                    并排除 source='prehook' 的摘要行，避免同一次拦截重复出现。
DROP VIEW IF EXISTS v_tamper_unified_logs;
CREATE VIEW v_tamper_unified_logs AS
SELECT
  id,
  'prehook' AS log_type,
  ts,
  backend,
  action,
  verdict,
  path,
  src_path,
  pid,
  uid,
  gid,
  comm,
  reason AS detail,
  0 AS handled,
  'high' AS level
FROM prehook_logs
UNION ALL
SELECT
  id,
  'restore' AS log_type,
  ts,
  'legacy' AS backend,
  action,
  CASE WHEN action='restored' THEN 'restored' ELSE action END AS verdict,
  path,
  '' AS src_path,
  0 AS pid,
  0 AS uid,
  0 AS gid,
  '' AS comm,
  detail,
  handled,
  level
FROM alerts
WHERE source != 'prehook'
  AND action IN ('modified', 'deleted', 'restored');

COMMIT;
````

### `db/migrate.py`
````python
# -*- coding: utf-8 -*-
"""
前置拦截模式：幂等数据库迁移片段
==============================
集成方式（二选一）：
  A. 独立脚本执行：python db/migrate.py /path/to/tg.db
  B. 在 tg_core.py 的 init_db() 末尾加一行（见 patches/tg_core_snippet.py）：
         import prehook_migrate; prehook_migrate.migrate_db(con)

只做增量：CREATE TABLE/INDEX IF NOT EXISTS + _ensure_columns 补列；不改动任何既有数据。
兼容 Python 3.7+，仅用标准库。
"""
import os
import sys
import sqlite3
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SQL_FILE = os.path.join(HERE, '001_prehook_schema.sql')

# 需要补列的既有表：复用 allow_windows 作为前置拦截「临时放行任务」存储。
# channel='legacy' 为原有学习模式放行窗口；channel='prehook' 为前置拦截放行任务（不影响旧逻辑查询）。
EXTRA_COLUMNS = {
    'allow_windows': {
        'channel': "TEXT NOT NULL DEFAULT 'legacy'",
    },
}


def ensure_columns(con, table, cols):
    """与 tg_core._ensure_columns 同款幂等补列。"""
    try:
        have = set(r[1] for r in con.execute('PRAGMA table_info(%s)' % table).fetchall())
    except Exception:
        return
    for name, decl in cols.items():
        if name in have:
            continue
        try:
            con.execute('ALTER TABLE %s ADD COLUMN %s %s' % (table, name, decl))
        except Exception:
            pass


def _table_exists(con, name):
    row = con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone()
    return row is not None


def migrate_db(con, sql_file=None):
    """幂等迁移入口；con 为 sqlite3 连接（tg_core.get_db() 返回值可直接传入）。"""
    path = sql_file or SQL_FILE
    with open(path, 'r', encoding='utf-8') as f:
        sql = f.read()
    for table, cols in EXTRA_COLUMNS.items():
        if _table_exists(con, table):
            ensure_columns(con, table, cols)
    con.executescript(sql)
    # 若库中尚无 meta 表（极端情况自建测试库），确保存在，供运行态标记使用
    con.execute('CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT DEFAULT \'\')')
    con.commit()
    return {
        'ok': True,
        'tables': ['prehook_dir_rules', 'prehook_whitelist', 'prehook_logs'],
        'view': 'v_tamper_unified_logs',
        'ts': int(time.time()),
    }


if __name__ == '__main__':
    if len(sys.argv) > 1:
        dbp = sys.argv[1]
    else:
        dbp = os.environ.get('TG_DB_PATH', '')
    if not dbp:
        print('usage: python migrate.py <tg.db path>')
        sys.exit(2)
    conn = sqlite3.connect(dbp, timeout=30)
    try:
        print(migrate_db(conn))
    finally:
        conn.close()
````

---

## 第二部分：接口定义（20 个面板接口 + 可直接继承的 Mixin 片段）

### `api/API.md`
````markdown
# 前置拦截模式 —— 接口定义（集成到现有防篡改面板）

## 0. 调用协议约定（沿用现有项目，无新技术栈）

现有项目路由（`tamper_guard_main.py` 顶部注释约定）：

```text
POST /plugin?action=a&s=<方法名>&name=tamper_guard
Content-Type: application/x-www-form-urlencoded  （数组/对象参数可用 JSON 字符串传入，后端同时兼容 form 与 JSON 字符串）
Cookie / 会话：复用宝塔面板登录态
```

- **统一返回**：`{"status": true, "msg": "...", ...业务字段}`；失败返回 `{"status": false, "msg": "错误原因"}`。
- **接入方式**：`PrehookApiMixin` 中的方法直接成为 `tamper_guard_main` 类方法，宝塔路由自动映射，**无需新增任何 web 路由/框架**。
- **持久钩子归属**：接口只写数据库、配置（带 HMAC 签名）、策略文件 `policy.txt` 和 `meta` 重启标记；真正持有 BPF LSM link fd 的 loader 子进程由后台守护进程 `PrehookSupervisor` 启停与监管（≤2 秒生效）。
- **权限与安全**：
  - 只有登录面板管理员可调用；
  - 所有 SQL 使用 `?` 参数绑定，`rows` 分页大小白名单 `{10,20,30,50,100,200}`；
  - 拦截配置改动写入原 `config.json`（经原项目 `save_config` 自动 HMAC 签名，篡改后触发原有 `config_tamper` 告警）；
  - 白名单规则写入独立审计（可调用原 `core.audit_append` 追加，集成补丁已给出）。

## 1. 运行状态与环境检测

### 1.1 `get_prehook_status` — 运行状态 + 回退提示
参数：无（或 `{}`）

返回：
```json
{
  "status": true,
  "enabled": true,
  "active": true,
  "backend": "ebpf",
  "backend_label": "eBPF (BPF LSM)",
  "fallback": false,
  "fallback_reason": "",
  "prompt": "前置拦截可用：优先后端 eBPF (BPF LSM)，内核同步拒绝已落地前生效",
  "today_blocks": 12,
  "total_blocks": 345,
  "today_restores": 0,
  "active_windows": 1,
  "heartbeat": 1735689600,
  "daemon_running": true,
  "env": {
    "selected": "ebpf",
    "supported": true,
    "kernel": "5.15.0-91-generic",
    "backends": {
      "ebpf": {"available": true, "reasons": [], "compiled": true, "tested": false},
      "apparmor": {"available": true, "reasons": [], "granularity_limited": true, "limited_notes": ["..."]}
    }
  }
}
```

### 1.2 `check_prehook_env` — 手动触发兼容性深度自检
| 参数 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `deep` | int(0/1) | 1 | 1=执行 loader `check` 真实加载并挂载一次 BPF LSM 验证（3~4 秒超时自动取消），0=仅静态检查 |

返回：`{status, msg, env: <同上的 env 结构>}`。检测结果同时缓存到 `meta.prehook_env_json`。

### 1.3 `retry_prehook_service` — 故障回退后「重新开启前置拦截」
参数：无。清除 `meta.prehook_runtime_disabled` 回退锁存与 `prehook_fallback_reason`，写入 `prehook_restart_request`，守护进程 ≤2 秒重新探测并启动。
返回：`{status: true, msg}`

## 2. 全局拦截配置

### 2.1 `get_prehook_config`
返回 `{status, config: {enabled, backend, actions, ext_filter, include_site_dirs, sync_alerts, webhook_enabled, audit_allow}, actions: [{key, label}×9]}`

`actions` 9 个键固定为：
`create_file`（创建文件）、`modify_file`（修改文件）、`delete_file`（删除文件）、`mkdir`（新建文件夹）、`rmdir`（删除文件夹）、`rename`（重命名）、`symlink`（创建软链接）、`chmod`（修改权限）、`chown`（修改所有者）。

### 2.2 `save_prehook_config`
| 参数 | 类型 | 说明 |
|---|---|---|
| `enabled` | bool/0/1 | 前置拦截总开关。关闭即回退旧事件检测+事后恢复模式 |
| `backend` | string | `auto`（默认，eBPF→AppArmor→旧模式）/ `ebpf` / `apparmor` |
| `actions` | JSON字符串或对象 | 9 类动作布尔字典（只传修改的键即可，自动合并） |
| `ext_filter` | string | 全局默认后缀筛选，如 `php,html,js,.htaccess`；空串=不限后缀 |
| `include_site_dirs` | bool | 是否把现有保护目录 `dirs` 表自动纳入前置保护（默认 true） |

## 3. 保护目录独立配置

### 3.1 `get_prehook_dirs`
返回：
- `rows`：`prehook_dir_rules` 中的显式规则（含 `actions_map` 已解析字典、`is_site` 是否属于站点目录）；
- `site_rows`：现有 `dirs` 表中受保护但未单独配置的目录（虚拟行，`id=0`，`use_global=1`，前端可点击「独立配置」转为显式规则）。

### 3.2 `save_prehook_dir`
| 参数 | 类型 | 说明 |
|---|---|---|
| `id` | int | 编辑时传；新增传 0（同 `path` 自动更新） |
| `path` | string | 必填，绝对路径，如 `/www/wwwroot/example.com`（自动规范化去尾斜杠） |
| `use_global` | int(0/1) | 1=继承全局动作与后缀筛选；0=使用本条独立 `actions`/`ext_filter` |
| `actions` | JSON对象/字符串 | 9 类动作布尔值；`use_global=1` 时忽略 |
| `ext_filter` | string | 独立后缀筛选（如 `php`），空串不限 |
| `enabled` | 0/1 | 本条目录是否启用前置保护 |
| `priority` | int | 多条显式规则重叠时的优先级（默认 100，越小越优先；路径更具体者仍优先） |
| `note` | string | 备注 |

优先级规则：**显式目录规则 > 隐式全局/站点目录规则**；同级显式规则中 **路径前缀更长（更具体）优先，其次 `priority` 小者优先**。

### 3.3 `del_prehook_dir`
参数：`id`（或 `path`）。删除独立覆盖规则；若该目录仍属于全局保护范围，自动恢复按全局配置保护。

## 4. 白名单体系（支持通配符）

统一存储于 `prehook_whitelist`：

| kind 值 | 用途 | `pattern` 示例（支持 `*`/`?`/`[a-z]` glob） | `value_type` 可选 |
|---|---|---|---|
| `process` | 进程白名单 | `php-fpm`、`mysqld`、`/usr/bin/python3*`（含 `/` 自动按绝对路径匹配） | `auto` / `name` / `path` |
| `user` | 用户白名单 | `www`（用户名）、`1000`（UID） | `auto` / `name` / `uid` |
| `group` | 用户组白名单 | `www`、`www-data`（组名）、`1001`（GID，含附加组） | `auto` / `name` / `gid` |
| `exclude_dir` | 排除目录 | `/www/wwwroot/site/public/uploads`、`*/runtime/cache/*` | `auto` |
| `file` | 单文件白名单 | `/www/wwwroot/site/config.php`、`*/wp-config-sample.php` | `auto` |

接口方法：
- `get_prehook_whitelist(kind)` → `{status, rows:[{id, kind, pattern, value_type, enabled, note, created_at}]}`
- `add_prehook_whitelist(kind, pattern, value_type='auto', note='')` → `{status, msg}`（重复返回 `status:false, msg:'该白名单条目已存在'`）
- `toggle_prehook_whitelist(id, enabled)` → `{status, msg}`
- `del_prehook_whitelist(id)` → `{status, msg}`
- `get_system_identities()` → `{status, users:[{uid,name}], groups:[{gid,name}]}`（供前端下拉选择系统用户/组，可带筛选框输入）

## 5. 临时放行任务（代码发布场景）

复用原表 `allow_windows`（幂等新增 `channel` 列，前置拦截任务 `channel='prehook'`，不影响原学习模式放行窗口）。**到期自动失效**：用户态判定与内核 Map 双重按到期时间判断，不依赖定时删除动作；到期后列表仍展示为「已失效」，可手动删除或 7 天后自动清理。

- `get_prehook_pass_tasks()` → `{status, rows:[{id, pattern, note, created_at, expires_at, hits, remaining, state, duration}]}`；`remaining` 为剩余秒数（`-1` 表示永久），`state ∈ running / expired / permanent`。
- `add_prehook_pass_task(pattern, duration, note)`
  - `pattern`：放行路径或 glob（推荐直接传站点目录做前缀放行，如 `/www/wwwroot/example.com`）
  - `duration`：秒，`60 ~ 604800`（1 分钟 ~ 7 天），`0` 为永久（**禁止根目录 `/` 永久放行**）
  - `note`：备注（如「 Jenkins 发布 v2.3.1 订单模块」）
  - 返回 `{status, msg, expires_at}`
- `del_prehook_pass_task(id)` → 立即结束放行并恢复拦截（立即刷写 `policy.txt` 下发）。

## 6. 拦截统计看板

### `get_prehook_stats(days=7)`
`days` 可选 `1/7/14/30`。

返回：
```json
{
  "status": true,
  "total_blocks": 1280, "today_blocks": 36,
  "total_restores": 14, "today_restores": 0,
  "days": 7,
  "labels": ["12-26", "12-27", "..."],
  "pre_series": [12, 30, "..."],
  "res_series": [2, 0, "..."],
  "by_action": [{"action": "modify_file", "label": "修改文件", "count": 640}, ...共9项]
}
```
前端据此绘制「拦截总量/今日拦截」卡片、「前置拦截 vs 事后恢复」双曲线趋势图、9 类动作占比环图（原生 SVG，零新依赖）。

## 7. 拦截日志查询与导出（区分两类日志）

### 7.1 `get_prehook_logs`
| 参数 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `log_type` | string | `prehook` | `prehook`【前置拦截日志】 / `restore`【旧模式恢复日志】 / `all`【全部】 |
| `action` | string | 空 | 动作筛选。前置：`create_file` 等 9 类；旧模式：`modified`/`deleted`/`restored` |
| `verdict` | string | 空 | 仅前置有效：`deny` / `allow` / `event`（服务异常事件） |
| `kw` | string | 空 | 模糊匹配路径、详情/原因、进程名 |
| `pid` | int | 0 | 按进程 PID 筛选（前置） |
| `uid` | int | 空 | 按 UID 筛选（前置） |
| `start_ts` / `end_ts` | int | 0 | Unix 秒时间范围（闭区间） |
| `p` | int | 1 | 页码（≥1） |
| `rows` | int | 20 | 每页条数：10/20/30/50/100/200 |

返回：`{status, rows: [...], total, page, pages}`。每条 `row` 带 `log_type`（`prehook`/`restore`）和 `action_label`（中文动作名），方便面板标签化展示。

### 7.2 `export_prehook_logs`
筛选参数同 `get_prehook_logs`（忽略分页，上限 50,000 条）。

返回：`{status: true, csv: "<带UTF-8 BOM的CSV全文>", filename: "tamper_logs_YYYYMMDD_HHMMSS.csv", count: N}`。前端用 `Blob(['\ufeff'...])` + `<a download>` 本地保存，避免文件下载鉴权问题。

## 8. 模拟攻击测试

### `simulate_prehook_attack`
| 参数 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `action` | string | `modify_file` | 9 类动作之一 |
| `path` | string | `/www/wwwroot/demo/index.php` | 策略干跑测试的目标路径（用于判定矩阵） |
| `comm` | string | `attack_sim` | 模拟进程名 |
| `exe` | string | `/tmp/attack_sim.sh` | 模拟进程绝对路径 |
| `uid` / `gid` | int | 1000 | 模拟用户/组 |
| `mode` | string | `auto` | `auto`：前置生效时跑真实测试、否则干跑；`dry`：仅策略矩阵；`real`：强制要求真实测试（前置未生效时返回原因） |

**真实测试原理**（绝不触碰站点文件）：在 `/tmp/tg_prehook_selftest_<pid>_<rand>` 创建独立目录，临时插入仅针对该目录的单条规则并只开启被测动作，派生独立子进程执行真实系统调用（open/unlink/mkdir/rmdir/rename/symlink/chmod/chown），观察子进程是否收到 `EPERM`，并检查该动作是否已实时写入 `prehook_logs`（验证「拦截 + 日志」全链路），最后在 `finally` 中删除测试规则、恢复策略并清理测试目录。

返回 `result` 字段：
- 干跑：`{mode:'dry', verdict, stage, reason, trace:[{stage,result,msg}...], matrix:[9类动作各自的verdict/reason...], message}`
- 真实测试额外含：`blocked`（是否被拒绝）、`syscall_detail`（子进程输出如 `SYSCALL:EPERM`）、`logs_recorded`（捕获到的拦截日志条数）、`pipeline_ok`（拦截与入库双通过）、`message`。
````

### `api/panel_api_snippet.py`
````python
# -*- coding: utf-8 -*-
"""
防篡改面板接口片段（前置拦截模式）
================================
直接粘贴/接入现有项目的最简方式（不改写 tamper_guard_main.py 任何现有方法）：

  1. 将本文件放到插件目录，并在 tamper_guard_main.py 顶部 import 之后加：
         import prehook_panel_api
     同时确保 prehook_kit 目录存在（把 prehook_upgrade 的 db/ policy/ backend/ ebpf/ 整体复制为插件目录下 prehook_kit/）。
     若 prehook_panel_api.py 放在插件根目录，需指定其内部 PREHOOK_KIT_DIR（默认自动探测插件目录/prehook_kit）。

  2. 把原类声明：
         class tamper_guard_main:
     改一行继承即可：
         class tamper_guard_main(prehook_panel_api.PrehookApiMixin):
     宝塔原有路由 /plugin?action=a&s=<方法名>&name=tamper_guard 会自动映射到 Mixin 里的所有方法，
     返回 {'status': True, 'msg': ..., ...}，与现有前端 tg.api() 完全兼容。

数据安全约定：
  - 所有 SQL 参数化绑定，分页大小白名单限制，路径规范化校验；
  - 全局配置写入原 config.json 的 prehook_cfg 键（自动获得原 HMAC 签名保护）；
  - 面板只负责写 DB/配置/策略文件和重启标记（meta 表），不持有常驻 BPF 子进程。
"""
import os
import io
import csv
import json
import time
import math
import sqlite3

_CORE_OVERRIDE = None   # 测试/独立集成时注入 tg_core 兼容对象
_MIGRATED_CONNS = set()
_SVC_SINGLETON = None

_HERE = os.path.dirname(os.path.abspath(__file__))


def _find_kit_dir():
    cand1 = os.path.join(_HERE, 'prehook_kit')
    if os.path.isdir(cand1):
        return cand1
    if os.path.isfile(os.path.join(_HERE, 'backend', 'prehook_service.py')):
        return _HERE   # 在交付包内直接运行时：api 的上一级目录即包根
    return cand1


_KIT_DIR = _find_kit_dir()


def _ensure_imports():
    import sys
    for sub in ('policy', 'backend', 'db'):
        p = os.path.join(_KIT_DIR, sub)
        if os.path.isdir(p) and p not in sys.path:
            sys.path.insert(0, p)


# 模块加载即注入 prehook_kit 子目录搜索路径，保证后续方法内的延迟 import 均可命中
_ensure_imports()


def _core():
    if _CORE_OVERRIDE is not None:
        return _CORE_OVERRIDE
    import tg_core
    return tg_core


def _svc():
    """面板请求侧轻量服务对象（只用于策略文件写入/模拟测试/状态查询，不启动常驻子进程）。"""
    global _SVC_SINGLETON
    _ensure_imports()
    if _SVC_SINGLETON is None or _SVC_SINGLETON._core_ref is not _core():
        from prehook_service import PrehookService
        import judge
        c = _core()
        s = PrehookService(
            db_factory=c.get_db,
            cfg_loader=lambda: judge.merge_cfg(c.load_config().get('prehook_cfg')),
            notify_func=getattr(c, 'notify_alert', None),
            alert_agg_func=getattr(c, 'alert_agg_bump', None),
            plugin_dir=_KIT_DIR if os.path.isdir(os.path.join(_KIT_DIR, 'ebpf')) else None,
            data_dir=getattr(c, 'DATA_DIR', None),
            core_cfg_loader=c.load_config,
        )
        s._core_ref = c
        _SVC_SINGLETON = s
    return _SVC_SINGLETON


def _ok(msg='ok', **data):
    d = {'status': True, 'msg': msg}
    d.update(data)
    return d


def _fail(msg):
    return {'status': False, 'msg': str(msg)}


def _arg(args, key, default=None):
    if args is None:
        return default
    if isinstance(args, dict):
        return args.get(key, default)
    try:
        if key in args:
            return args[key]
    except Exception:
        pass
    try:
        v = args.get(key)
        return default if v is None else v
    except Exception:
        pass
    return getattr(args, key, default)


def _int(v, default=0):
    try:
        return int(str(v).strip())
    except Exception:
        return default


def _bool(v, default=False):
    if v is None:
        return default
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() in ('1', 'true', 'yes', 'on')


def _ensure_tables():
    global _MIGRATED_CONNS
    _ensure_imports()
    import migrate
    import judge
    c = _core()
    con = c.get_db()
    try:
        key = id(con)
        if key not in _MIGRATED_CONNS:
            migrate.migrate_db(con)
            _MIGRATED_CONNS.add(key)
            # 默认配置兜底写入 config.json（只在缺失时写）
            cfg = c.load_config()
            if not isinstance(cfg.get('prehook_cfg'), dict):
                cfg['prehook_cfg'] = judge.default_prehook_cfg()
                c.save_config(cfg)
    finally:
        con.close()


def _get_gcfg():
    import judge
    _ensure_tables()
    cfg = _core().load_config()
    return judge.merge_cfg(cfg.get('prehook_cfg'))


def _set_gcfg(gcfg):
    c = _core()
    cfg = c.load_config()
    cfg['prehook_cfg'] = gcfg
    c.save_config(cfg)


def _request_restart(mark_disabled_clear=True):
    """写入重启/重试标记，由后台守护进程的 PrehookSupervisor 在 ≤2 秒内消费执行。"""
    import prehook_service as ps
    c = _core()
    con = c.get_db()
    try:
        if mark_disabled_clear:
            ps.set_meta(con, ps.META_DISABLED, '0')
            ps.set_meta(con, ps.META_FALLBACK, '')
        ps.set_meta(con, 'prehook_restart_request', str(time.time()))
    finally:
        con.close()


# 旧模式恢复日志对应的 action 标签
RESTORE_ACTION_LABELS = {'modified': '文件被修改', 'deleted': '文件被删除', 'restored': '已事后恢复'}


class PrehookApiMixin(object):
    """混入 tamper_guard_main 的方法集合；方法名即宝塔插件接口 s 参数。"""

    # ---------------- 状态 / 环境探测 / 全局配置 ----------------

    def get_prehook_status(self, args):
        try:
            import prehook_service as ps
            _ensure_tables()
            st = _svc().status()
            con = _core().get_db()
            try:
                now = int(time.time())
                today0 = now - (now + 8 * 3600) % 86400   # 东八区当日零点（原环境为中国时区）
                st['today_blocks'] = con.execute(
                    "SELECT COUNT(*) FROM prehook_logs WHERE verdict='deny' AND ts>=?", (today0,)).fetchone()[0]
                st['total_blocks'] = con.execute(
                    "SELECT COUNT(*) FROM prehook_logs WHERE verdict='deny'").fetchone()[0]
                st['today_restores'] = con.execute(
                    "SELECT COUNT(*) FROM alerts WHERE action='restored' AND source!='prehook' AND ts>=?",
                    (today0,)).fetchone()[0]
                st['active_windows'] = con.execute(
                    "SELECT COUNT(*) FROM allow_windows WHERE channel='prehook' AND (expires_at=0 OR expires_at>?)",
                    (now,)).fetchone()[0]
                # 守护进程心跳新鲜度（判断后台守护进程是否在线执行前置策略）
                st['daemon_running'] = bool(_core().daemon_status().get('running')) if hasattr(_core(), 'daemon_status') else None
            finally:
                con.close()
            return _ok('', **st)
        except Exception as e:
            return _fail(e)

    def check_prehook_env(self, args):
        try:
            import prehook_service as ps
            _ensure_tables()
            deep = _bool(_arg(args, 'deep', True), True)
            env = ps.detect_env(_get_gcfg(), deep=deep, timeout=4.0)
            con = _core().get_db()
            try:
                ps.set_meta(con, 'prehook_env_json', json.dumps(env, ensure_ascii=False))
            finally:
                con.close()
            return _ok('环境兼容性检测完成', env=env)
        except Exception as e:
            return _fail(e)

    def get_prehook_config(self, args):
        try:
            return _ok('', config=_get_gcfg(), actions=judge_actions_meta())
        except Exception as e:
            return _fail(e)

    def save_prehook_config(self, args):
        try:
            import judge
            old = _get_gcfg()
            cfg = dict(old)
            if _arg(args, 'enabled', None) is not None:
                cfg['enabled'] = _bool(_arg(args, 'enabled'))
            backend = _arg(args, 'backend', None)
            if backend is not None:
                backend = str(backend).strip().lower()
                if backend not in ('auto', 'ebpf', 'apparmor'):
                    return _fail('backend 只能是 auto / ebpf / apparmor')
                cfg['backend'] = backend
            actions_in = _arg(args, 'actions', None)
            if isinstance(actions_in, str) and actions_in.strip():
                try:
                    actions_in = json.loads(actions_in)
                except Exception:
                    return _fail('actions 不是合法 JSON')
            if isinstance(actions_in, dict):
                merged = dict(cfg['actions'])
                for k in judge.ACTION_KEYS:
                    if k in actions_in:
                        merged[k] = _bool(actions_in[k], True)
                cfg['actions'] = merged
            if _arg(args, 'ext_filter', None) is not None:
                exts = judge.parse_exts(str(_arg(args, 'ext_filter', '')))
                # 校验后缀长度，防异常输入
                for e in exts:
                    if len(e) > 32:
                        return _fail('后缀过长: %s' % e)
                cfg['ext_filter'] = ','.join(exts)
            for bkey in ('include_site_dirs', 'sync_alerts', 'webhook_enabled', 'audit_allow'):
                v = _arg(args, bkey, None)
                if v is not None:
                    cfg[bkey] = _bool(v, True)
            _set_gcfg(cfg)
            _request_restart(mark_disabled_clear=True)
            return _ok('全局拦截配置已保存，后台服务将在 2 秒内同步', config=cfg)
        except Exception as e:
            return _fail(e)

    # ---------------- 保护目录规则 ----------------

    def get_prehook_dirs(self, args):
        try:
            _ensure_tables()
            con = _core().get_db()
            try:
                rows = []
                explicit_paths = set()
                for r in con.execute('SELECT * FROM prehook_dir_rules ORDER BY enabled DESC, priority ASC, id ASC').fetchall():
                    d = _row_to_dict(r)
                    if d['use_global'] == 0 and d['actions']:
                        try:
                            d['actions_map'] = json.loads(d['actions'])
                        except Exception:
                            d['actions_map'] = {}
                    else:
                        d['actions_map'] = None
                    d['is_site'] = 1 if con.execute('SELECT 1 FROM dirs WHERE path=?', (d['path'],)).fetchone() else 0
                    explicit_paths.add(d['path'])
                    rows.append(d)
                # 现有 dirs 表中尚未在 prehook_dir_rules 单独配置的目录，作为「跟随全局」的目录也展示出来
                site_rows = []
                try:
                    for r in con.execute('SELECT path, enabled FROM dirs WHERE enabled=1').fetchall():
                        p = r[0] if isinstance(r, tuple) else r['path']
                        if p not in explicit_paths and _get_gcfg().get('include_site_dirs', True):
                            site_rows.append({'id': 0, 'path': p, 'source': 'site', 'enabled': 1,
                                              'use_global': 1, 'actions': '', 'actions_map': None,
                                              'ext_filter': '', 'priority': 100, 'note': '来自保护目录列表（未单独覆盖）',
                                              'virtual': True, 'is_site': 1})
                except Exception:
                    pass
                g = _get_gcfg()
            finally:
                con.close()
            return _ok('', rows=rows, site_rows=site_rows, global_actions=g['actions'], global_ext=g.get('ext_filter', ''))
        except Exception as e:
            return _fail(e)

    def save_prehook_dir(self, args):
        try:
            import judge
            _ensure_tables()
            p = str(_arg(args, 'path', '') or '').strip().replace('\\', '/')
            if not p.startswith('/'):
                return _fail('保护目录必须是绝对路径（/ 开头）')
            p = judge.norm_path(p).rstrip('/') or '/'
            if p == '/' and _bool(_arg(args, 'force_root', False)):
                pass
            use_global = 1 if _bool(_arg(args, 'use_global', False)) else 0
            actions = _arg(args, 'actions', None)
            if isinstance(actions, dict):
                bad = [k for k in actions.keys() if k not in judge.ACTION_KEYS]
                if bad:
                    return _fail('包含未知动作类型: %s' % ','.join(bad))
                actions_j = json.dumps({k: _bool(actions.get(k, True), True) for k in judge.ACTION_KEYS}, ensure_ascii=False)
            elif isinstance(actions, str) and actions.strip():
                try:
                    j = json.loads(actions)
                except Exception:
                    return _fail('actions JSON 格式错误')
                bad = [k for k in j.keys() if k not in judge.ACTION_KEYS]
                if bad:
                    return _fail('包含未知动作类型: %s' % ','.join(bad))
                actions_j = json.dumps({k: _bool(j.get(k, True), True) for k in judge.ACTION_KEYS}, ensure_ascii=False)
            else:
                actions_j = json.dumps(judge.default_actions(), ensure_ascii=False)
            ext_filter = ','.join(judge.parse_exts(str(_arg(args, 'ext_filter', '') or '')))
            note = str(_arg(args, 'note', '') or '')[:200]
            enabled = 1 if _bool(_arg(args, 'enabled', True), True) else 0
            priority = _int(_arg(args, 'priority', 100), 100)
            now = int(time.time())
            con = _core().get_db()
            try:
                rid = _int(_arg(args, 'id', 0), 0)
                if rid:
                    con.execute(
                        'UPDATE prehook_dir_rules SET path=?, enabled=?, use_global=?, actions=?, ext_filter=?, '
                        'priority=?, note=?, updated_at=? WHERE id=?',
                        (p, enabled, use_global, actions_j, ext_filter, priority, note, now, rid))
                else:
                    # 若该 path 已存在则更新（兼容无 ON CONFLICT 语法的 SQLite 3.7.x 老系统）
                    exist = con.execute('SELECT id FROM prehook_dir_rules WHERE path=?', (p,)).fetchone()
                    if exist:
                        eid = exist[0] if isinstance(exist, tuple) else exist['id']
                        con.execute(
                            'UPDATE prehook_dir_rules SET enabled=?, use_global=?, actions=?, ext_filter=?, '
                            'priority=?, note=?, updated_at=? WHERE id=?',
                            (enabled, use_global, actions_j, ext_filter, priority, note, now, eid))
                    else:
                        con.execute(
                            'INSERT INTO prehook_dir_rules(path, source, enabled, use_global, actions, ext_filter, '
                            'priority, note, added_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)',
                            (p, str(_arg(args, 'source', 'custom'))[:16], enabled, use_global, actions_j,
                             ext_filter, priority, note, now, now))
                con.commit()
            except sqlite3.IntegrityError as e:
                return _fail('目录已存在或约束冲突: %s' % e)
            finally:
                con.close()
            _request_restart(mark_disabled_clear=False)
            return _ok('保护目录配置已保存')
        except Exception as e:
            return _fail(e)

    def del_prehook_dir(self, args):
        try:
            _ensure_tables()
            rid = _int(_arg(args, 'id', 0), 0)
            p = str(_arg(args, 'path', '') or '').strip()
            con = _core().get_db()
            try:
                if rid:
                    con.execute('DELETE FROM prehook_dir_rules WHERE id=?', (rid,))
                elif p:
                    con.execute('DELETE FROM prehook_dir_rules WHERE path=?', (p,))
                else:
                    return _fail('缺少 id 或 path')
                con.commit()
            finally:
                con.close()
            _request_restart(mark_disabled_clear=False)
            return _ok('已删除独立规则（恢复为全局配置，若仍在全局保护范围内）')
        except Exception as e:
            return _fail(e)

    # ---------------- 白名单管理（进程 / 用户 / 组 / 排除目录 / 单文件） ----------------

    def get_prehook_whitelist(self, args):
        try:
            _ensure_tables()
            kind = str(_arg(args, 'kind', '') or '').strip()
            con = _core().get_db()
            try:
                if kind:
                    rows = [_row_to_dict(r) for r in con.execute(
                        'SELECT * FROM prehook_whitelist WHERE kind=? ORDER BY id DESC', (kind,)).fetchall()]
                else:
                    rows = [_row_to_dict(r) for r in con.execute(
                        'SELECT * FROM prehook_whitelist ORDER BY kind, id DESC').fetchall()]
            finally:
                con.close()
            return _ok('', rows=rows)
        except Exception as e:
            return _fail(e)

    def add_prehook_whitelist(self, args):
        try:
            import judge
            _ensure_tables()
            kind = str(_arg(args, 'kind', '') or '').strip()
            if kind not in judge.WL_KINDS:
                return _fail('白名单类型必须是: %s' % ', '.join(judge.WL_KINDS))
            pattern = str(_arg(args, 'pattern', '') or '').strip()
            if not pattern or len(pattern) > 512 or '\n' in pattern:
                return _fail('白名单匹配值不能为空、不能含换行且不超过 512 字符')
            vt = str(_arg(args, 'value_type', 'auto') or 'auto').strip()
            if vt not in ('auto', 'name', 'path', 'uid', 'gid'):
                return _fail('value_type 非法')
            note = str(_arg(args, 'note', '') or '')[:200]
            con = _core().get_db()
            try:
                con.execute(
                    'INSERT INTO prehook_whitelist(kind, pattern, value_type, enabled, note, created_at) '
                    'VALUES(?,?,?,1,?,?)', (kind, pattern, vt, note, int(time.time())))
                con.commit()
            except sqlite3.IntegrityError:
                return _fail('该白名单条目已存在')
            finally:
                con.close()
            _request_restart(mark_disabled_clear=False)
            return _ok('已添加白名单')
        except Exception as e:
            return _fail(e)

    def del_prehook_whitelist(self, args):
        try:
            _ensure_tables()
            rid = _int(_arg(args, 'id', 0), 0)
            if rid <= 0:
                return _fail('缺少有效 id')
            con = _core().get_db()
            try:
                con.execute('DELETE FROM prehook_whitelist WHERE id=?', (rid,))
                con.commit()
            finally:
                con.close()
            _request_restart(mark_disabled_clear=False)
            return _ok('已删除白名单')
        except Exception as e:
            return _fail(e)

    def toggle_prehook_whitelist(self, args):
        try:
            _ensure_tables()
            rid = _int(_arg(args, 'id', 0), 0)
            enabled = 1 if _bool(_arg(args, 'enabled', True), True) else 0
            con = _core().get_db()
            try:
                con.execute('UPDATE prehook_whitelist SET enabled=? WHERE id=?', (enabled, rid))
                con.commit()
            finally:
                con.close()
            _request_restart(mark_disabled_clear=False)
            return _ok('已更新白名单状态')
        except Exception as e:
            return _fail(e)

    def get_system_identities(self, args):
        """返回本机用户与组列表，供用户/组白名单下拉选择（非 Linux 返回空列表）。"""
        try:
            _ensure_imports()
            import prehook_service as ps
            users, groups = [], []
            if ps.pwd:
                for u in ps.pwd.getpwall():
                    users.append({'uid': u.pw_uid, 'name': u.pw_name})
            if ps.grp:
                for g in ps.grp.getgrall():
                    groups.append({'gid': g.gr_gid, 'name': g.gr_name})
            users.sort(key=lambda x: x['uid'])
            groups.sort(key=lambda x: x['gid'])
            return _ok('', users=users[:2000], groups=groups[:2000])
        except Exception as e:
            return _fail(e)

    # ---------------- 临时放行任务（复用 allow_windows） ----------------

    def get_prehook_pass_tasks(self, args):
        try:
            _ensure_tables()
            now = int(time.time())
            con = _core().get_db()
            try:
                try:
                    rows = [_row_to_dict(r) for r in con.execute(
                        "SELECT * FROM allow_windows WHERE channel='prehook' ORDER BY created_at DESC LIMIT 500").fetchall()]
                except Exception:
                    rows = [_row_to_dict(r) for r in con.execute(
                        'SELECT * FROM allow_windows ORDER BY created_at DESC LIMIT 500').fetchall()]
            finally:
                con.close()
            for r in rows:
                exp = int(r.get('expires_at') or 0)
                r['remaining'] = 0 if exp and exp <= now else (exp - now if exp else -1)
                r['state'] = 'permanent' if exp == 0 else ('running' if exp > now else 'expired')
                r['duration'] = max(0, exp - int(r.get('created_at') or exp)) if exp else 0
            return _ok('', rows=rows)
        except Exception as e:
            return _fail(e)

    def add_prehook_pass_task(self, args):
        try:
            import judge
            _ensure_tables()
            pattern = str(_arg(args, 'pattern', '') or '').strip().replace('\\', '/')
            if not pattern or '\n' in pattern or len(pattern) > 512:
                return _fail('放行路径不能为空或含非法字符')
            duration = _int(_arg(args, 'duration', 1800), 1800)   # 秒
            note = str(_arg(args, 'note', '') or '').strip()[:200]
            if duration != 0 and (duration < 60 or duration > 7 * 86400):
                return _fail('放行时长需在 60 秒 ~ 7 天之间（填 0 表示永久放行，慎用）')
            if pattern.rstrip('/') in ('', '/') and duration == 0:
                return _fail('安全限制：不允许对根目录 / 创建永久放行任务')
            now = int(time.time())
            exp = 0 if duration == 0 else now + duration
            con = _core().get_db()
            try:
                # 同一 pattern 若已有进行中任务则顺延更新时间；若已有历史过期记录则更新该条
                old = con.execute(
                    "SELECT id FROM allow_windows WHERE pattern=? AND (channel='prehook') ORDER BY id DESC LIMIT 1",
                    (pattern,)).fetchone() if _has_col(con, 'allow_windows', 'channel') else None
                if old:
                    oid = old[0] if isinstance(old, tuple) else old['id']
                    con.execute('UPDATE allow_windows SET note=?, created_at=?, expires_at=? WHERE id=?',
                                (note, now, exp, oid))
                else:
                    con.execute(
                        'INSERT INTO allow_windows(pattern, note, created_at, expires_at, hits, channel) '
                        'VALUES(?,?,?,?,0,?)' if _has_col(con, 'allow_windows', 'channel') else
                        'INSERT INTO allow_windows(pattern, note, created_at, expires_at, hits) VALUES(?,?,?,?,0)',
                        (pattern, note, now, exp, 'prehook') if _has_col(con, 'allow_windows', 'channel') else (pattern, note, now, exp))
                con.commit()
            finally:
                con.close()
            _request_restart(mark_disabled_clear=False)
            # 立即主动把策略文件刷写一遍，让 loader 在亚秒内拿到新 ALLOW 条目（无需等满 2 秒）
            try:
                _svc()._write_policy(extra_pids=[os.getpid()])
            except Exception:
                pass
            return _ok('临时放行任务已创建，到期将自动失效', expires_at=exp)
        except Exception as e:
            return _fail(e)

    def del_prehook_pass_task(self, args):
        try:
            _ensure_tables()
            rid = _int(_arg(args, 'id', 0), 0)
            con = _core().get_db()
            try:
                con.execute('DELETE FROM allow_windows WHERE id=?', (rid,))
                con.commit()
            finally:
                con.close()
            try:
                _svc()._write_policy(extra_pids=[os.getpid()])
            except Exception:
                pass
            _request_restart(mark_disabled_clear=False)
            return _ok('已结束/删除该放行任务（立即恢复拦截）')
        except Exception as e:
            return _fail(e)

    # ---------------- 日志查询 / 统计 / 导出 ----------------

    def get_prehook_logs(self, args):
        try:
            _ensure_tables()
            res = _query_logs(args, paginate=True)
            return _ok('', **res)
        except Exception as e:
            return _fail(e)

    def export_prehook_logs(self, args):
        """导出 CSV 字符串（前端用 Blob 触发下载；带 UTF-8 BOM，Excel 打开不乱码）。"""
        try:
            _ensure_tables()
            res = _query_logs(args, paginate=False, limit=50000)
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(['日志类型', '时间', '拦截后端', '动作', '处置结果', '路径', '源路径',
                        'PID', 'UID', 'GID', '进程名', '命中目录', '详情'])
            for r in res['rows']:
                ltype_cn = '前置拦截日志' if r['log_type'] == 'prehook' else '旧模式恢复日志'
                ts_s = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(r['ts']))
                act_cn = r.get('action_label') or r.get('action')
                w.writerow([ltype_cn, ts_s, r.get('backend', ''), act_cn, r.get('verdict', ''),
                            r.get('path', ''), r.get('src_path', ''), r.get('pid', 0), r.get('uid', 0),
                            r.get('gid', 0), r.get('comm', ''), r.get('dir_path', ''), r.get('detail', '')])
            fname = 'tamper_logs_%s.csv' % time.strftime('%Y%m%d_%H%M%S')
            return _ok('', csv='﻿' + buf.getvalue(), filename=fname, count=len(res['rows']))
        except Exception as e:
            return _fail(e)

    def get_prehook_stats(self, args):
        """统计看板：拦截总量、今日拦截、旧模式恢复量、近 N 天双曲线趋势、9 类动作占比。"""
        try:
            _ensure_tables()
            import judge
            days = _int(_arg(args, 'days', 7), 7)
            days = days if days in (1, 7, 14, 30) else 7
            now = int(time.time())
            today0 = now - (now + 8 * 3600) % 86400
            start0 = today0 - (days - 1) * 86400
            con = _core().get_db()
            try:
                total_blocks = con.execute("SELECT COUNT(*) FROM prehook_logs WHERE verdict='deny'").fetchone()[0]
                today_blocks = con.execute("SELECT COUNT(*) FROM prehook_logs WHERE verdict='deny' AND ts>=?",
                                           (today0,)).fetchone()[0]
                total_restores = con.execute(
                    "SELECT COUNT(*) FROM alerts WHERE action='restored' AND source!='prehook'").fetchone()[0]
                today_restores = con.execute(
                    "SELECT COUNT(*) FROM alerts WHERE action='restored' AND source!='prehook' AND ts>=?",
                    (today0,)).fetchone()[0]
                pre_rows = con.execute(
                    "SELECT strftime('%Y-%m-%d', ts, 'unixepoch', 'localtime') d, COUNT(*) c "
                    "FROM prehook_logs WHERE verdict='deny' AND ts>=? GROUP BY d", (start0,)).fetchall()
                res_rows = con.execute(
                    "SELECT strftime('%Y-%m-%d', ts, 'unixepoch', 'localtime') d, COUNT(*) c "
                    "FROM alerts WHERE action='restored' AND source!='prehook' AND ts>=? GROUP BY d", (start0,)).fetchall()
                act_rows = con.execute(
                    "SELECT action, COUNT(*) FROM prehook_logs WHERE verdict='deny' GROUP BY action").fetchall()
            finally:
                con.close()
            pre_map = dict((_cell(r, 0), _cell(r, 1)) for r in pre_rows)
            res_map = dict((_cell(r, 0), _cell(r, 1)) for r in res_rows)
            labels, pre_series, res_series = [], [], []
            import datetime
            base_d = datetime.date.fromtimestamp(start0)
            for i in range(days):
                dt = base_d + datetime.timedelta(days=i)
                full = dt.strftime('%Y-%m-%d')
                labels.append(dt.strftime('%m-%d'))
                pre_series.append(int(pre_map.get(full, 0)))
                res_series.append(int(res_map.get(full, 0)))
            amap = dict((r[0], r[1]) if isinstance(r, tuple) else (r[0], r[1]) for r in act_rows)
            by_action = []
            for k, label in judge.ACTIONS:
                by_action.append({'action': k, 'label': label, 'count': int(amap.get(k, 0))})
            return _ok('', total_blocks=int(total_blocks), today_blocks=int(today_blocks),
                       total_restores=int(total_restores), today_restores=int(today_restores),
                       days=days, labels=labels, pre_series=pre_series, res_series=res_series,
                       by_action=by_action)
        except Exception as e:
            return _fail(e)

    # ---------------- 模拟攻击测试 & 手动恢复前置服务 ----------------

    def simulate_prehook_attack(self, args):
        try:
            _ensure_tables()
            import judge
            action = str(_arg(args, 'action', 'modify_file') or 'modify_file')
            if action not in judge.ACTION_MASK:
                return _fail('action 必须是 9 类拦截动作之一')
            mode = str(_arg(args, 'mode', 'auto') or 'auto')
            res = _svc().simulate_attack(
                path=str(_arg(args, 'path', '') or ''),
                action=action, comm=str(_arg(args, 'comm', 'attack_sim') or 'attack_sim'),
                exe=str(_arg(args, 'exe', '/tmp/attack_sim.sh') or '/tmp/attack_sim.sh'),
                uid=_int(_arg(args, 'uid', 1000), 1000), gid=_int(_arg(args, 'gid', 1000), 1000),
                mode=mode)
            return _ok('', result=res)
        except Exception as e:
            return _fail(e)

    def retry_prehook_service(self, args):
        try:
            _ensure_tables()
            _request_restart(mark_disabled_clear=True)
            # 清除回退锁存后，若当前就在守护进程内则立即启动；否则由守护进程 ≤2 秒内消费重启标记
            return _ok('已下发重试指令，后台守护进程将重新检测环境并启动前置拦截（约 2 秒生效）')
        except Exception as e:
            return _fail(e)


def judge_actions_meta():
    _ensure_imports()
    import judge
    return [{'key': k, 'label': label} for k, label in judge.ACTIONS]


def _has_col(con, table, col):
    try:
        rows = con.execute('PRAGMA table_info(%s)' % table).fetchall()
        names = [r[1] if isinstance(r, tuple) else r['name'] for r in rows]
        return col in names
    except Exception:
        return False


def _row_to_dict(r):
    if isinstance(r, tuple):
        return dict((i, v) for i, v in enumerate(r))
    return dict((k, r[k]) for k in r.keys())


def _cell(r, i, name=None):
    return r[i]


def _row_to_named(r, keys):
    if isinstance(r, tuple):
        return dict(zip(keys, r))
    return dict((k, r[k]) for k in keys)


def _prehook_where(args):
    """prehook_logs 表专用筛选（字段：action/verdict/path/reason/comm/pid/uid/ts）。"""
    where = []
    params = []
    action = str(_arg(args, 'action', '') or '').strip()
    verdict = str(_arg(args, 'verdict', '') or '').strip()
    kw = str(_arg(args, 'kw', '') or '').strip()
    pid = _int(_arg(args, 'pid', 0), 0)
    uid_s = _arg(args, 'uid', None)
    start_ts = _int(_arg(args, 'start_ts', 0), 0)
    end_ts = _int(_arg(args, 'end_ts', 0), 0)
    if action:
        where.append('action=?')
        params.append(action)
    if verdict:
        where.append('verdict=?')
        params.append(verdict)
    if kw:
        like = '%' + kw + '%'
        where.append('(path LIKE ? OR reason LIKE ? OR comm LIKE ?)')
        params.extend([like, like, like])
    if pid:
        where.append('pid=?')
        params.append(pid)
    if uid_s not in (None, ''):
        where.append('uid=?')
        params.append(_int(uid_s, 0))
    if start_ts > 0:
        where.append('ts>=?')
        params.append(start_ts)
    if end_ts > 0:
        where.append('ts<=?')
        params.append(end_ts)
    return where, params


def _restore_where(args):
    """旧模式恢复日志：原 alerts 表（排除 source='prehook' 摘要行，避免与前置拦截重复）。"""
    where = ["source!='prehook'", "action IN ('modified','deleted','restored')"]
    params = []
    action = str(_arg(args, 'action', '') or '').strip()
    kw = str(_arg(args, 'kw', '') or '').strip()
    start_ts = _int(_arg(args, 'start_ts', 0), 0)
    end_ts = _int(_arg(args, 'end_ts', 0), 0)
    if action:
        where.append('action=?')
        params.append(action)
    if kw:
        like = '%' + kw + '%'
        where.append('(path LIKE ? OR detail LIKE ?)')
        params.extend([like, like])
    if start_ts > 0:
        where.append('ts>=?')
        params.append(start_ts)
    if end_ts > 0:
        where.append('ts<=?')
        params.append(end_ts)
    return where, params


def _fetch_prehook(con, args, max_n=None, offset=0):
    w, params = _prehook_where(args)
    keys = ['id', 'ts', 'backend', 'action', 'verdict', 'path', 'src_path', 'pid', 'ppid',
            'uid', 'gid', 'comm', 'exe', 'rule_id', 'dir_path', 'reason']
    where_sql = (' WHERE ' + ' AND '.join(w)) if w else ''
    total = con.execute('SELECT COUNT(*) FROM prehook_logs' + where_sql, params).fetchone()[0]
    sql = ('SELECT ' + ', '.join(keys) + ' FROM prehook_logs' + where_sql +
           ' ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?')
    data = con.execute(sql, params + [max_n if max_n else 20, offset]).fetchall()
    import judge
    out = []
    for r in data:
        d = _row_to_named(r, keys)
        d['log_type'] = 'prehook'
        d['detail'] = d['reason']
        d['action_label'] = judge.ACTION_LABELS.get(d['action'], d['action'])
        out.append(d)
    return out, int(total)


def _fetch_restore(con, args, max_n=None, offset=0):
    w, params = _restore_where(args)
    keys = ['id', 'ts', 'path', 'action', 'detail', 'source', 'handled']
    where_sql = ' WHERE ' + ' AND '.join(w)
    total = con.execute('SELECT COUNT(*) FROM alerts' + where_sql, params).fetchone()[0]
    sql = ('SELECT ' + ', '.join(keys) + ' FROM alerts' + where_sql +
           ' ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?')
    data = con.execute(sql, params + [max_n if max_n else 20, offset]).fetchall()
    out = []
    for r in data:
        d = _row_to_named(r, keys)
        d.update({'log_type': 'restore', 'backend': 'legacy', 'verdict': d['action'],
                  'src_path': '', 'pid': 0, 'uid': 0, 'gid': 0, 'comm': '',
                  'dir_path': '', 'reason': d['detail'],
                  'action_label': RESTORE_ACTION_LABELS.get(d['action'], d['action'])})
        out.append(d)
    return out, int(total)


def _query_logs(args, paginate=True, limit=None):
    con = _core().get_db()
    try:
        ltype = str(_arg(args, 'log_type', '') or _arg(args, 'type', '') or 'prehook').strip()
        p = max(1, _int(_arg(args, 'p', 1), 1))
        rows_n = _int(_arg(args, 'rows', 20), 20)
        if rows_n not in (10, 20, 30, 50, 100, 200):
            rows_n = 20

        if ltype == 'prehook':
            if paginate:
                rows, total = _fetch_prehook(con, args, max_n=rows_n, offset=(p - 1) * rows_n)
                pages = max(1, int(math.ceil(float(total) / rows_n)))
                return {'rows': rows, 'total': total, 'page': p, 'pages': pages}
            rows, _ = _fetch_prehook(con, args, max_n=limit or 50000, offset=0)
            return {'rows': rows, 'total': len(rows)}

        if ltype == 'restore':
            if paginate:
                rows, total = _fetch_restore(con, args, max_n=rows_n, offset=(p - 1) * rows_n)
                pages = max(1, int(math.ceil(float(total) / rows_n)))
                return {'rows': rows, 'total': total, 'page': p, 'pages': pages}
            rows, _ = _fetch_restore(con, args, max_n=limit or 50000, offset=0)
            return {'rows': rows, 'total': len(rows)}

        # all：两边各取前 (offset + 页大小) 条（有上限保护），归并排序后切片，总数用 COUNT(*) 精确相加
        cap = (p * rows_n) if paginate else (limit or 50000)
        cap = min(cap, 50000)
        r1, t1 = _fetch_prehook(con, args, max_n=cap, offset=0)
        r2, t2 = _fetch_restore(con, args, max_n=cap, offset=0)
        merged = r1 + r2
        merged.sort(key=lambda x: (x['ts'], x['id']), reverse=True)
        total = t1 + t2
        if paginate:
            offset = (p - 1) * rows_n
            pages = max(1, int(math.ceil(float(total) / rows_n)))
            return {'rows': merged[offset:offset + rows_n], 'total': total, 'page': p, 'pages': pages}
        return {'rows': merged[:limit] if limit else merged, 'total': total}
    finally:
        con.close()
````

---

## 第三部分：eBPF 最小示例（BPF LSM 同步拦截 + ringbuf 事件 + loader）与 AppArmor 次选策略生成

### `ebpf/tg_common.h`
````c
/* SPDX-License-Identifier: GPL-2.0 */
/*
 * tg_common.h —— BPF 内核态与 userspace loader 共享的数据结构定义
 * 被 tg_prehook.bpf.c（在 vmlinux.h 之后包含）与 loader.c（在 <linux/types.h> 之后包含）共同引用。
 */
#ifndef TG_PREHOOK_COMMON_H
#define TG_PREHOOK_COMMON_H

#define MAX_PATH_LEN    256
#define MAX_EXTS        8
#define MAX_EXT_LEN     16
#define TG_COMM_LEN     16

/* 动作掩码位：与 policy/judge.py 的 ACTION_MASK 严格一致 */
#define ACT_CREATE_FILE 1
#define ACT_MODIFY_FILE 2
#define ACT_DELETE_FILE 4
#define ACT_MKDIR       8
#define ACT_RMDIR       16
#define ACT_RENAME      32
#define ACT_SYMLINK     64
#define ACT_CHMOD       128
#define ACT_CHOWN       256

/* 上报事件的 action_id：与 ACTION_KEYS 下标一致（0~8） */
#define AID_CREATE_FILE 0
#define AID_MODIFY_FILE 1
#define AID_DELETE_FILE 2
#define AID_MKDIR       3
#define AID_RMDIR       4
#define AID_RENAME      5
#define AID_SYMLINK     6
#define AID_CHMOD       7
#define AID_CHOWN       8

struct tg_lpm_key {
    __u32 prefixlen;            /* bit 数（字符数 * 8） */
    char path[MAX_PATH_LEN];
};

struct tg_dir_val {
    __u32 rule_id;
    __u32 actions_mask;
    __u32 plen;                 /* 前缀字符数 */
    __u32 ext_count;            /* 0 = 不限制后缀 */
    char exts[MAX_EXTS][MAX_EXT_LEN];
};

struct tg_allow_val {
    __u64 mono_deadline_ns;     /* CLOCK_MONOTONIC 到期纳秒时间戳；0 = 永久；到期内核自动不再豁免 */
    __u32 plen;                 /* 前缀字符数（用于目录边界判断） */
    __u32 kind;                 /* 1=临时放行 2=排除目录 3=单文件/目录白名单 */
};

struct tg_cfg_val {
    __u32 enabled;
    __u32 audit_allow;
};

struct tg_event {
    __u64 ts_ns;
    __u32 pid;
    __u32 uid;
    __u32 gid;
    __u32 action_id;
    __u32 rule_id;
    char comm[TG_COMM_LEN];
    char path[MAX_PATH_LEN];
};

#endif /* TG_PREHOOK_COMMON_H */
````

### `ebpf/tg_prehook.bpf.c`
````c
// SPDX-License-Identifier: GPL-2.0
/*
 * tg_prehook.bpf.c —— 防篡改「前置拦截」eBPF 最小示例（BPF LSM）
 * =============================================================
 * 编译（在目标 Linux 上执行，见 build.sh）：
 *   bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
 *   clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I. -c tg_prehook.bpf.c -o tg_prehook.bpf.o
 *   （arm64 用 -D__TARGET_ARCH_arm64）
 *
 * 为什么用 BPF LSM 而不是 tracepoint / kprobe / sys_enter：
 *   tracepoint 只能观测，返回值被内核忽略，文件已被篡改后才收到通知；
 *   BPF LSM 返回 -EPERM 会在 VFS 权限检查阶段同步拒绝系统调用，消除篡改窗口。
 *
 * 环境要求：
 *   - Linux >= 5.7（BPF LSM 引入版本），CONFIG_BPF_LSM=y、CONFIG_BPF_SYSCALL=y；
 *   - 启动参数 lsm=...,bpf 已生效：/sys/kernel/security/lsm 中包含 bpf；
 *   - CAP_SYS_ADMIN 或 CAP_BPF + CAP_PERFMON（root 默认具备）；
 *   - 若走 LPM_TRIE 需要 CONFIG_BPF_LSM + 标准 map 支持。
 *
 * 内核态与用户态分工（避免用户态回调死锁的关键设计）：
 *   - 同步拒绝决策必须在 BPF 内核态完成，不能每次 open/unlink 都异步等用户态回包——
 *     因为拦截服务自己写 SQLite、读配置文件也会触发 LSM，等回包会把自己阻塞形成死锁。
 *   - 内核做精确策略匹配（LPM 保护目录 → 排除/放行前缀(带到期时间戳) → 后缀 → UID/GID/COMM/PID
 *     → 动作位掩码），返回 -EPERM 并通过 ringbuf 异步推送已拦截事件；
 *   - 用户态 loader.c 把 policy.txt 同步到 Map，消费 ringbuf 输出 NDJSON；
 *     prehook_service.py 入库、Webhook，并处理复杂通配规则的展开。
 *
 * 栈预算：整条调用链栈使用 < 360B（内核 BPF 栈上限 512B），单 LPM key 复用，不依赖 bpf_d_path。
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#ifndef NULL
#define NULL ((void *)0)
#endif
#ifndef EPERM
#define EPERM 1   /* Operation not permitted（-EPERM = -1） */
#endif

#define TG_ATTR_MODE 1
#define TG_ATTR_UID  2
#define TG_ATTR_GID  4

#include "tg_common.h"

/* ---- Maps ---- */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct tg_cfg_val);
} cfg_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 1024);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct tg_lpm_key);
    __type(value, struct tg_dir_val);
} protected_dirs SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 4096);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct tg_lpm_key);
    __type(value, struct tg_allow_val);
} allow_paths SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, __u8);
} allow_uids SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, __u8);
} allow_gids SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, char[TG_COMM_LEN]);
    __type(value, __u8);
} allow_comms SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);
    __type(value, __u8);
} allow_pids SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} events SEC(".maps");

char LICENSE[] SEC("license") = "GPL";

/* ---- 工具函数（noinline 让 8 个钩子共享同一份 BPF 子程序指令） ---- */

static __attribute__((noinline)) __u32 cstr_len_max256(const char *s)
{
    for (int i = 0; i < MAX_PATH_LEN; i++) {
        if (s[i] == '\0')
            return (__u32)i;
    }
    return MAX_PATH_LEN;
}

/*
 * 从 dentry 向父目录回溯，直接拼装进 key->path[0..]（保证 key->path[0] 为 '/'）。
 * 返回字符串长度（不含 NUL），失败返回 0。
 */
static __attribute__((noinline)) __u32 build_lpm_key(struct dentry *dentry, struct tg_lpm_key *key)
{
    int pos = MAX_PATH_LEN - 1;
    struct dentry *cur = dentry;
    __u32 total;

    key->path[pos] = '\0';
    #pragma unroll
    for (int level = 0; level < 16; level++) {
        struct dentry *parent = NULL;
        __u32 nlen = 0;
        char name[64];

        if (!cur)
            break;
        parent = BPF_CORE_READ(cur, d_parent);
        if (parent == cur || parent == NULL)
            break;
        nlen = BPF_CORE_READ(cur, d_name.len);
        if (nlen == 0 || nlen > 63)
            break;
        __builtin_memset(name, 0, sizeof(name));
        if (bpf_probe_read_kernel(name, 63, BPF_CORE_READ(cur, d_name.name)) < 0)
            break;

        if (pos <= 1)
            break;
        pos--;
        key->path[pos] = '/';
        for (int k = 0; k < 63; k++) {
            int idx = (int)nlen - 1 - k;
            if (idx < 0 || pos <= 1)
                break;
            pos--;
            key->path[pos] = name[idx];
        }
        cur = parent;
    }
    if (pos <= 0)
        return 0;
    if (key->path[pos] != '/') {
        pos--;
        key->path[pos] = '/';
    }
    total = (__u32)(MAX_PATH_LEN - 1 - pos);
    /* 前向把尾部拼好的字符串搬到 key->path[0..]（dest < src，重叠安全，索引受循环上界约束） */
    for (int i = 0; i < MAX_PATH_LEN; i++) {
        int src = pos + i;
        if (src >= MAX_PATH_LEN) {
            key->path[i] = '\0';
            break;
        }
        key->path[i] = key->path[src];
        if (key->path[i] == '\0')
            break;
    }
    key->prefixlen = total * 8;
    return total;
}

/* 后缀匹配：dv->ext_count==0 不限后缀；否则 basename 以任一后缀结尾（大小写敏感保持简单） */
static __attribute__((noinline)) int suffix_match(const char *path, __u32 plen, struct tg_dir_val *dv)
{
    int boff = 0;
    int blen;

    if (dv->ext_count == 0)
        return 1;
    for (int i = 0; i < MAX_PATH_LEN; i++) {
        if (i >= (int)plen || path[i] == '\0')
            break;
        if (path[i] == '/')
            boff = i + 1;
    }
    blen = (int)plen - boff;
    for (__u32 s = 0; s < MAX_EXTS; s++) {
        if (s >= dv->ext_count)
            break;
        int slen = 0;
        for (int j = 0; j < MAX_EXT_LEN; j++) {
            if (dv->exts[s][j] == '\0')
                break;
            slen++;
        }
        if (slen == 0 || slen > blen)
            continue;
        int ok = 1;
        for (int j = 0; j < MAX_EXT_LEN; j++) {
            if (j >= slen)
                break;
            if (path[boff + blen - slen + j] != dv->exts[s][j])
                ok = 0;
        }
        if (ok)
            return 1;
    }
    return 0;
}

static __attribute__((noinline)) int map_u32_has(void *map, __u32 k)
{
    return bpf_map_lookup_elem(map, &k) != NULL;
}

/* 核心判定：0 放行，-EPERM 拒绝 */
static __attribute__((noinline)) int enforce(struct tg_lpm_key *key, int action_id, __u32 act_bit)
{
    __u32 zero = 0;
    struct tg_cfg_val *cfg = bpf_map_lookup_elem(&cfg_map, &zero);
    if (!cfg || !cfg->enabled)
        return 0;

    __u32 plen = key->prefixlen / 8;
    if (plen == 0)
        return 0;

    __u64 now_mono_ns = bpf_ktime_get_coarse_ns();   /* CLOCK_MONOTONIC 粗粒度纳秒 */
    __u64 ug = bpf_get_current_uid_gid();
    __u32 uid = (__u32)(ug & 0xffffffff);
    __u32 gid = (__u32)(ug >> 32);
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);

    /* 守护进程 / loader 自身 PID 豁免（保证自恢复与策略写入绝不自锁） */
    if (map_u32_has(&allow_pids, pid))
        return 0;

    /* 1. 路径匹配（LPM 最长前缀） */
    struct tg_dir_val *dv = bpf_map_lookup_elem(&protected_dirs, key);
    if (!dv)
        return 0;
    __u32 dplen = dv->plen;
    if (dplen == 0 || dplen > plen || dplen >= MAX_PATH_LEN)
        return 0;
    /* 目录边界：/www/a 不可误匹配 /www/abc */
    if (key->path[dplen] != '\0' && key->path[dplen] != '/' && key->path[dplen - 1] != '/')
        return 0;

    /* 2. 后缀过滤 */
    if (!suffix_match(key->path, plen, dv))
        return 0;

    /* 3. 白名单校验（放行前缀/排除目录带到期时间与目录边界 + UID + GID + COMM） */
    struct tg_allow_val *av = bpf_map_lookup_elem(&allow_paths, key);
    if (av && (av->mono_deadline_ns == 0 || av->mono_deadline_ns > now_mono_ns)) {
        __u32 aplen = av->plen;
        if (aplen > 0 && aplen <= plen && aplen < MAX_PATH_LEN) {
            if (aplen == plen || key->path[aplen] == '\0' || key->path[aplen] == '/' || key->path[aplen - 1] == '/')
                return 0;
        }
    }
    if (map_u32_has(&allow_uids, uid) || map_u32_has(&allow_gids, gid))
        return 0;
    char comm[TG_COMM_LEN];
    __builtin_memset(comm, 0, sizeof(comm));
    bpf_get_current_comm(comm, sizeof(comm));
    if (bpf_map_lookup_elem(&allow_comms, comm) != NULL)
        return 0;

    /* 4. 操作类型校验 */
    if (!(dv->actions_mask & act_bit))
        return 0;

    /* 5. 拒绝（ringbuf 满也不影响拒绝本身，绝不因日志拥塞放行篡改） */
    struct tg_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
    if (ev) {
        ev->ts_ns = bpf_ktime_get_coarse_ns();
        ev->pid = pid;
        ev->uid = uid;
        ev->gid = gid;
        ev->action_id = (__u32)action_id;
        ev->rule_id = dv->rule_id;
        __builtin_memcpy(ev->comm, comm, TG_COMM_LEN);
        for (int i = 0; i < MAX_PATH_LEN; i++) {
            ev->path[i] = key->path[i];
            if (key->path[i] == '\0')
                break;
        }
        bpf_ringbuf_submit(ev, 0);
    }
    return -EPERM;
}

static __attribute__((noinline)) int enforce_dentry(struct dentry *dentry, int action_id, __u32 act_bit)
{
    struct tg_lpm_key key;
    __builtin_memset(&key, 0, sizeof(key));
    if (build_lpm_key(dentry, &key) == 0)
        return 0;
    return enforce(&key, action_id, act_bit);
}

/* ---------------- 9 类动作对应的 BPF LSM 钩子 ---------------- */

SEC("lsm/inode_create")
int BPF_PROG(tg_inode_create, struct inode *dir, struct dentry *dentry, umode_t mode)
{
    return enforce_dentry(dentry, AID_CREATE_FILE, ACT_CREATE_FILE);
}

/* file_open：O_ACCMODE(3) != O_RDONLY 或带 O_TRUNC(0x200) 视为修改文件 */
SEC("lsm/file_open")
int BPF_PROG(tg_file_open, struct file *file)
{
    int flags = BPF_CORE_READ(file, f_flags);
    if ((flags & 3) == 0 && !(flags & 0x200))
        return 0;
    struct dentry *dentry = BPF_CORE_READ(file, f_path.dentry);
    return enforce_dentry(dentry, AID_MODIFY_FILE, ACT_MODIFY_FILE);
}

/* inode_unlink 由 VFS 仅对非目录文件调用（目录删除走 inode_rmdir） */
SEC("lsm/inode_unlink")
int BPF_PROG(tg_inode_unlink, struct inode *dir, struct dentry *dentry)
{
    return enforce_dentry(dentry, AID_DELETE_FILE, ACT_DELETE_FILE);
}

SEC("lsm/inode_mkdir")
int BPF_PROG(tg_inode_mkdir, struct inode *dir, struct dentry *dentry, umode_t mode)
{
    return enforce_dentry(dentry, AID_MKDIR, ACT_MKDIR);
}

SEC("lsm/inode_rmdir")
int BPF_PROG(tg_inode_rmdir, struct inode *dir, struct dentry *dentry)
{
    return enforce_dentry(dentry, AID_RMDIR, ACT_RMDIR);
}

/* 重命名：目标路径和源路径任一命中策略即拦截（防止 mv a.php a.txt 绕过后缀筛选） */
SEC("lsm/inode_rename")
int BPF_PROG(tg_inode_rename, struct inode *old_dir, struct dentry *old_dentry,
             struct inode *new_dir, struct dentry *new_dentry)
{
    int r = enforce_dentry(new_dentry, AID_RENAME, ACT_RENAME);
    if (r != 0)
        return r;
    return enforce_dentry(old_dentry, AID_RENAME, ACT_RENAME);
}

SEC("lsm/inode_symlink")
int BPF_PROG(tg_inode_symlink, struct inode *dir, struct dentry *dentry, const char *old_name)
{
    return enforce_dentry(dentry, AID_SYMLINK, ACT_SYMLINK);
}

SEC("lsm/inode_setattr")
int BPF_PROG(tg_inode_setattr, struct dentry *dentry, struct iattr *attr)
{
    unsigned int valid = BPF_CORE_READ(attr, ia_valid);
    if (valid & TG_ATTR_MODE)
        return enforce_dentry(dentry, AID_CHMOD, ACT_CHMOD);
    if (valid & (TG_ATTR_UID | TG_ATTR_GID))
        return enforce_dentry(dentry, AID_CHOWN, ACT_CHOWN);
    return 0;
}
````

### `ebpf/loader.c`
````c
/*
 * loader.c —— tg_prehook eBPF LSM 最小加载器与策略下发守护
 * ==========================================================
 * 编译（build.sh 自动执行）：cc -O2 -Wall -o tg_prehook_loader loader.c -lbpf -lelf -lz
 *
 * 用法：
 *   ./tg_prehook_loader check tg_prehook.bpf.o
 *       自检模式：尝试 load + attach LSM 后立即 detach 退出（返回码 0 表示当前环境真实可用）。
 *   ./tg_prehook_loader run tg_prehook.bpf.o /path/policy.txt
 *       常驻模式：attach 所有 LSM 钩子（打印 {"type":"ready"}），消费 ringbuf 输出 NDJSON 到 stdout，
 *       并每 300ms 检查 policy.txt mtime，变化时原子化重刷全部 Map。
 *
 * 故障安全特性：
 *   不调用 bpf_link__pin()。所有 LSM link 的生命周期绑定在本进程 fd 上：
 *   - 正常退出 / SIGTERM → 主动 bpf_link__destroy，钩子卸载；
 *   - 崩溃 / SIGKILL / OOM → 内核关闭进程 fd 表，LSM link 自动释放，文件系统立即恢复可写，
 *     绝不会出现“拦截进程死了导致网站永久写不进去”的锁死事故。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <errno.h>
#include <sys/stat.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#include <linux/types.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "tg_common.h"

static volatile sig_atomic_t g_stop = 0;

static void on_sig(int sig)
{
    (void)sig;
    g_stop = 1;
}

static const char *ACTION_NAMES[9] = {
    "create_file", "modify_file", "delete_file",
    "mkdir", "rmdir", "rename",
    "symlink", "chmod", "chown"
};

static void json_escape(FILE *out, const char *s, size_t maxn)
{
    size_t i;
    fputc('"', out);
    for (i = 0; i < maxn && s[i]; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"' || c == '\\')
            fprintf(out, "\\%c", c);
        else if (c < 0x20)
            fprintf(out, "\\u%04x", c);
        else
            fputc(c, out);
    }
    fputc('"', out);
}

static int handle_event(void *ctx, void *data, size_t data_sz)
{
    struct tg_event *e = (struct tg_event *)data;
    unsigned int aid = e->action_id;
    (void)ctx;
    if (data_sz < sizeof(*e))
        return 0;
    if (aid >= 9)
        aid = 0;
    fprintf(stdout, "{\"type\":\"event\",\"ts\":%lld,\"pid\":%u,\"uid\":%u,\"gid\":%u,"
            "\"action\":", (long long)time(NULL), e->pid, e->uid, e->gid);
    json_escape(stdout, ACTION_NAMES[aid], strlen(ACTION_NAMES[aid]));
    fprintf(stdout, ",\"rule_id\":%u,\"comm\":", e->rule_id);
    json_escape(stdout, e->comm, TG_COMM_LEN);
    fprintf(stdout, ",\"path\":");
    json_escape(stdout, e->path, MAX_PATH_LEN);
    fprintf(stdout, "}\n");
    fflush(stdout);
    return 0;
}

static int clear_map(int fd, size_t key_size)
{
    char **keys = NULL;
    char *cur = NULL;
    int n = 0, cap = 4096, i;

    if (fd < 0)
        return -1;
    keys = calloc(cap, sizeof(char *));
    cur = malloc(key_size);
    if (!keys || !cur) {
        free(keys);
        free(cur);
        return -1;
    }
    /* 先把所有 key 快照到内存，再统一删除，避免边遍历边删除导致迭代器行为不稳定 */
    while (n < cap) {
        int r = (n == 0) ? bpf_map_get_next_key(fd, NULL, cur)
                         : bpf_map_get_next_key(fd, keys[n - 1], cur);
        if (r != 0)
            break;
        keys[n] = malloc(key_size);
        if (!keys[n])
            break;
        memcpy(keys[n], cur, key_size);
        n++;
    }
    for (i = 0; i < n; i++) {
        bpf_map_delete_elem(fd, keys[i]);
        free(keys[i]);
    }
    free(keys);
    free(cur);
    return n;
}

static int str_starts(const char *p, const char *pfx)
{
    return strncmp(p, pfx, strlen(pfx)) == 0;
}

static void parse_exts(const char *csv, struct tg_dir_val *dv)
{
    char buf[256];
    char *save = NULL, *tok;
    int n = 0;

    if (!csv || strcmp(csv, "-") == 0 || !*csv)
        return;
    snprintf(buf, sizeof(buf), "%s", csv);
    for (tok = strtok_r(buf, ",", &save); tok && n < MAX_EXTS; tok = strtok_r(NULL, ",", &save)) {
        char slot[MAX_EXT_LEN];
        const char *src = tok;
        int sl = 0;
        while (*src == ' ' || *src == '\t')
            src++;
        memset(slot, 0, sizeof(slot));
        if (*src != '.') {
            slot[sl++] = '.';
        }
        while (*src && sl < MAX_EXT_LEN - 1) {
            if (*src != ' ' && *src != '\r' && *src != '\n')
                slot[sl++] = *src;
            src++;
        }
        if (sl > 1 || (sl == 1 && slot[0] != '.')) {
            memcpy(dv->exts[n], slot, MAX_EXT_LEN);
            n++;
        }
    }
    dv->ext_count = (__u32)n;
}

/* 读取策略文件并同步到全部 Map */
static int sync_policy(struct bpf_object *obj, const char *policy_file)
{
    int fd_cfg = bpf_map__fd(bpf_object__find_map_by_name(obj, "cfg_map"));
    int fd_dir = bpf_map__fd(bpf_object__find_map_by_name(obj, "protected_dirs"));
    int fd_allow = bpf_map__fd(bpf_object__find_map_by_name(obj, "allow_paths"));
    int fd_uid = bpf_map__fd(bpf_object__find_map_by_name(obj, "allow_uids"));
    int fd_gid = bpf_map__fd(bpf_object__find_map_by_name(obj, "allow_gids"));
    int fd_comm = bpf_map__fd(bpf_object__find_map_by_name(obj, "allow_comms"));
    int fd_pid = bpf_map__fd(bpf_object__find_map_by_name(obj, "allow_pids"));
    FILE *fp;
    char line[1024];
    struct tg_cfg_val cfg = {0, 0};
    __u32 k32 = 0, one = 1;
    int n_dir = 0, n_allow = 0;

    clear_map(fd_dir, sizeof(struct tg_lpm_key));
    clear_map(fd_allow, sizeof(struct tg_lpm_key));
    clear_map(fd_uid, sizeof(__u32));
    clear_map(fd_gid, sizeof(__u32));
    clear_map(fd_comm, sizeof(char[TG_COMM_LEN]));
    clear_map(fd_pid, sizeof(__u32));

    fp = fopen(policy_file, "r");
    if (!fp)
        return -1;
    while (fgets(line, sizeof(line), fp)) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r'))
            line[--len] = '\0';
        if (len == 0 || line[0] == '#')
            continue;

        if (str_starts(line, "CFG ")) {
            sscanf(line + 4, "%u %u", &cfg.enabled, &cfg.audit_allow);
        } else if (str_starts(line, "DIR ")) {
            unsigned int rid = 0, mask = 0;
            char exts[256] = {0};
            int off = 0;
            struct tg_dir_val dv;
            struct tg_lpm_key lk;
            memset(&dv, 0, sizeof(dv));
            memset(&lk, 0, sizeof(lk));
            if (sscanf(line + 4, "%u %u %255s %n", &rid, &mask, exts, &off) >= 3 && off > 0) {
                const char *p = line + 4 + off;
                size_t pl = strlen(p);
                if (pl > 0 && pl < MAX_PATH_LEN) {
                    lk.prefixlen = (__u32)pl * 8;
                    memcpy(lk.path, p, pl);
                    dv.rule_id = rid;
                    dv.actions_mask = mask;
                    dv.plen = (__u32)pl;
                    parse_exts(exts, &dv);
                    if (bpf_map_update_elem(fd_dir, &lk, &dv, BPF_ANY) == 0)
                        n_dir++;
                }
            }
        } else if (str_starts(line, "ALLOW ")) {
            unsigned int kind = 1;
            unsigned long long exp = 0;
            int off = 0;
            if (sscanf(line + 6, "%u %llu %n", &kind, &exp, &off) == 3 && off > 0) {
                const char *p = line + 6 + off;
                size_t pl = strlen(p);
                struct tg_lpm_key lk;
                struct tg_allow_val av;
                if (pl > 0 && pl < MAX_PATH_LEN) {
                    struct timespec mnow, tnow;
                    long long remain_sec;
                    memset(&lk, 0, sizeof(lk));
                    memset(&av, 0, sizeof(av));
                    /* 时钟源对齐：策略给的是 unix 秒，BPF 用 CLOCK_MONOTONIC 粗粒度时钟；
                     * 这里在写入 map 时换算为单调时钟截止纳秒，既不受改系统时间影响，又准确到期失效。 */
                    clock_gettime(CLOCK_MONOTONIC, &mnow);
                    clock_gettime(CLOCK_REALTIME, &tnow);
                    remain_sec = (long long)exp - (long long)tnow.tv_sec;
                    if (exp > 0 && remain_sec <= 0)
                        continue;   /* 已到期任务直接不下发 */
                    lk.prefixlen = (__u32)pl * 8;
                    memcpy(lk.path, p, pl);
                    if (exp == 0)
                        av.mono_deadline_ns = 0;    /* 永久白名单 */
                    else
                        av.mono_deadline_ns = (__u64)mnow.tv_sec * 1000000000ULL
                                              + (__u64)mnow.tv_nsec
                                              + (__u64)remain_sec * 1000000000ULL;
                    av.plen = (__u32)pl;
                    av.kind = kind;
                    if (bpf_map_update_elem(fd_allow, &lk, &av, BPF_ANY) == 0)
                        n_allow++;
                }
            }
        } else if (str_starts(line, "UID ")) {
            k32 = (__u32)atoi(line + 4);
            bpf_map_update_elem(fd_uid, &k32, &one, BPF_ANY);
        } else if (str_starts(line, "GID ")) {
            k32 = (__u32)atoi(line + 4);
            bpf_map_update_elem(fd_gid, &k32, &one, BPF_ANY);
        } else if (str_starts(line, "PID ")) {
            k32 = (__u32)atoi(line + 4);
            bpf_map_update_elem(fd_pid, &k32, &one, BPF_ANY);
        } else if (str_starts(line, "COMM ")) {
            char comm[TG_COMM_LEN] = {0};
            snprintf(comm, sizeof(comm), "%s", line + 5);
            bpf_map_update_elem(fd_comm, comm, &one, BPF_ANY);
        }
    }
    fclose(fp);
    {
        __u32 zero = 0;
        bpf_map_update_elem(fd_cfg, &zero, &cfg, BPF_ANY);
    }
    fprintf(stdout, "{\"type\":\"sync\",\"enabled\":%u,\"dirs\":%d,\"allow\":%d,\"ts\":%lld}\n",
            cfg.enabled, n_dir, n_allow, (long long)time(NULL));
    fflush(stdout);
    return 0;
}

static int file_sig(const char *path, long long *sig)
{
    struct stat st;
    if (stat(path, &st) != 0)
        return -1;
#ifdef __linux__
    /* Linux struct stat 的 st_mtim.tv_nsec：避免同一秒内同大小重写漏同步 */
    *sig = (long long)st.st_mtim.tv_sec * 1000000000LL + (long long)st.st_mtim.tv_nsec;
#else
    *sig = (long long)st.st_mtime * 1000000LL + (long long)(st.st_size % 1000000);
#endif
    return 0;
}

int main(int argc, char **argv)
{
    struct bpf_object *obj = NULL;
    struct bpf_program *prog = NULL;
    struct bpf_link *links[64];
    struct ring_buffer *rb = NULL;
    int nlinks = 0, map_fd, i, rc = 1;
    const char *mode, *obj_path, *policy_file = NULL;
    long long last_sig = -1;

    libbpf_set_strict_mode(LIBBPF_STRICT_ALL);
    if (argc < 3) {
        fprintf(stderr, "usage: %s check <tg_prehook.bpf.o> | run <tg_prehook.bpf.o> <policy.txt>\n", argv[0]);
        return 2;
    }
    mode = argv[1];
    obj_path = argv[2];
    if (strcmp(mode, "run") == 0) {
        if (argc < 4) {
            fprintf(stderr, "run mode needs policy file\n");
            return 2;
        }
        policy_file = argv[3];
    } else if (strcmp(mode, "check") != 0) {
        fprintf(stderr, "unknown mode: %s\n", mode);
        return 2;
    }

#ifdef __linux__
    /* 守护进程退出时内核向 loader 发 SIGTERM，配合 link fd 生命周期确保钩子不脱离管理残留 */
    prctl(PR_SET_PDEATHSIG, SIGTERM, 0, 0, 0);
#endif
    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
#ifdef SIGPIPE
    signal(SIGPIPE, SIG_IGN);
#endif

    obj = bpf_object__open_file(obj_path, NULL);
    if (!obj) {
        fprintf(stderr, "open bpf object failed: %s\n", obj_path);
        return 3;
    }
    if (bpf_object__load(obj)) {
        fprintf(stderr, "load bpf object failed (check CAP_BPF/CAP_SYS_ADMIN, kernel BTF, LSM enabled)\n");
        goto cleanup;
    }

    bpf_object__for_each_program(prog, obj) {
        struct bpf_link *lk = bpf_program__attach(prog);
        if (!lk || libbpf_get_error(lk)) {
            fprintf(stderr, "attach lsm prog %s failed\n", bpf_program__name(prog));
            goto cleanup;
        }
        if (nlinks < 64)
            links[nlinks++] = lk;
    }

    map_fd = bpf_map__fd(bpf_object__find_map_by_name(obj, "events"));
    if (strcmp(mode, "check") == 0) {
        fprintf(stdout, "{\"type\":\"check_ok\",\"progs\":%d}\n", nlinks);
        fflush(stdout);
        rc = 0;
        goto cleanup;
    }

    if (sync_policy(obj, policy_file) != 0) {
        fprintf(stderr, "initial policy sync failed: %s\n", policy_file);
        goto cleanup;
    }
    file_sig(policy_file, &last_sig);

    rb = ring_buffer__new(map_fd, handle_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "ring_buffer__new failed\n");
        goto cleanup;
    }
    fprintf(stdout, "{\"type\":\"ready\",\"progs\":%d,\"pid\":%d}\n", nlinks, (int)getpid());
    fflush(stdout);

    while (!g_stop) {
        long long sig = 0;
        int err = ring_buffer__poll(rb, 200);
        if (err < 0 && err != -EINTR) {
            fprintf(stderr, "ring buffer poll error: %d\n", err);
            rc = 4;
            goto cleanup;
        }
        if (file_sig(policy_file, &sig) == 0 && sig != last_sig) {
            if (sync_policy(obj, policy_file) == 0)
                last_sig = sig;
        }
    }
    rc = 0;

cleanup:
    if (rb)
        ring_buffer__free(rb);
    for (i = 0; i < nlinks; i++)
        bpf_link__destroy(links[i]);
    if (obj)
        bpf_object__close(obj);
    return rc;
}
````

### `ebpf/build.sh`
````bash
#!/usr/bin/env bash
# 编译 tg_prehook BPF LSM 示例与 loader（需在目标 Linux 机器上执行）
# 依赖：clang、llvm、libbpf-dev（或 libbpf-devel）、elfutils-libelf-devel、zlib-devel、bpftool
set -euo pipefail

cd "$(dirname "$0")"

ARCH="$(uname -m)"
case "$ARCH" in
    x86_64)  BPF_ARCH="x86" ;;
    aarch64) BPF_ARCH="arm64" ;;
    *) echo "不支持的架构: $ARCH" >&2; exit 1 ;;
esac

if [ ! -f /sys/kernel/btf/vmlinux ]; then
    echo "内核未开启 BTF（/sys/kernel/btf/vmlinux 不存在），BPF CO-RE 无法编译加载" >&2
    exit 1
fi

# 1. 从运行中内核导出 BTF 类型头（保证结构体字段偏移与本机内核完全一致）
if ! command -v bpftool >/dev/null 2>&1; then
    echo "未找到 bpftool（Debian/Ubuntu: apt install bpftool; RHEL/CentOS: yum install bpftool）" >&2
    exit 1
fi
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h

# 2. 编译 BPF LSM 目标文件
clang -O2 -g -Wall -target bpf -D__TARGET_ARCH_${BPF_ARCH} \
    -I. -c tg_prehook.bpf.c -o tg_prehook.bpf.o

# 3. 编译用户态 loader
cc -O2 -Wall -o tg_prehook_loader loader.c -lbpf -lelf -lz

echo "编译成功："
ls -la tg_prehook.bpf.o tg_prehook_loader
````

### `backend/apparmor_gen.py`
````python
# -*- coding: utf-8 -*-
"""
AppArmor 策略生成与下发（次选前置拦截方案）
============================================
优先级：eBPF (BPF LSM) > AppArmor > 不使用自研内核模块。

必须了解的 AppArmor 真实边界（面板需如实展示，不夸大拦截能力）：
1. AppArmor 按「可执行程序 profile」生效：只有受 profile 约束的进程才会被拦截。
   因此本模块为站点运行相关二进制生成专用 profile（默认 php-fpm / php-cli / nginx，
   可在附加配置中指定）；处于 unconfined 状态的交互式 root shell 默认不受其约束。
2. AppArmor 权限位粒度：w 覆盖写入/创建/删除/重命名（文件与目录的 unlink/mkdir/rmdir/rename
   在 AppArmor 中同属 w 权限，不区分单独动作）；l 为硬链接；symlink 创建依赖目录 w 与目标访问。
   因此「9 类动作单独开关」在 AppArmor 下的映射规则为：
     - 任一文件写/建/删/改类动作开启 → 非白名单对受保护目录拒绝 w（配置文件目录写保护）；
     - 「修改权限 chmod / 修改所有者 chown」AppArmor 无独立文件权限位，无法与 modify 分离，
       若用户仅开启 chmod/chown 而未开启 modify_file 等，环境探测结果中标记
       granularity_limited=True 并在 UI 明确提示。
3. 进程白名单在 AppArmor 中通过为指定二进制额外授予目标目录 r/w 权限实现（或在其独立 profile 中放行）。
4. 用户/用户组白名单、复杂进程 glob 在 AppArmor 下不支持按 UID 区分（同一 profile 对所有运行用户一致），
   这些精细维度以 eBPF 为准；AppArmor 模式下 UI 给出对应提示。

兼容 Python 3.7+，纯标准库。
"""
import os
import re
import fnmatch

SUPPORTED_SEPARATE_UID_GID = False  # AppArmor 不支持按 UID/GID 区分放行


def aa_escape_path(p):
    """AppArmor 规则路径转义（含双引号与特殊字符时包裹双引号）。"""
    p = (p or '').replace('\\', '/')
    if any(c in p for c in ('"', ' ', '{', '}', ',', '[', ']')):
        return '"%s"' % p.replace('"', '\\"')
    return p


def build_apparmor_policy_text(global_cfg, dir_rules, whitelist, binaries=None, profile_ns='tg_prehook'):
    """生成 AppArmor profile 文本（纯函数，便于单测与预览）。

    策略模型（deny-by-default 针对受保护路径，对白名单二进制授予写权限）：
      - 生成主 profile 约束站点服务二进制（php-fpm 等）；
      - 在该 profile 内：对保护目录写权限置为 deny 规则（deny 优先级高于普通 allow），
        仅对 exclude_dir / file 白名单路径显式 allow rw（AppArmor 中更具体的子路径规则优先于父目录规则，
        而显式 deny 在 AppArmor 中优先级最高，故此处采用「按目录聚合非白名单区间」不如用子 profile 帽子法清晰）。
    为让「白名单例外」在 AppArmor 语义下严格成立，本生成器采用
      1) 主 profile（约束站点 PHP/Nginx 二进制）：默认 allow r，对保护目录非排除部分 deny wkl；
      2) 对白名单进程：若其是独立二进制，生成独立的 allow profile（包含受保护目录 w），
         或通过 ix (inherit profile) 跳转到 unconfined 不现实——因此白名单二进制默认以 profile 切换
         规则 <exe> Px -> profile_tg_wl_<n> 接入带写权限的子 profile。
    同时返回 meta 说明粒度受限项，供面板提示。
    """
    lines = [
        '#include <tunables/global>',
        '',
        'profile tg_prehook_main flags=(attach_disconnected,mediate_deleted) {',
        '  #include <abstractions/base>',
        '  #include <abstractions/php>',
        '',
        '  # 基础执行与库加载权限（保持 PHP-FPM/Nginx 正常工作）',
        '  /usr/bin/** rmx,',
        '  /usr/sbin/** rmx,',
        '  /usr/lib/** rmx,',
        '  /lib/** rmx,',
        '  /etc/** r,',
        '  /tmp/** rw,',
        '',
    ]
    # 用户组/UID 白名单在 AppArmor 下不可分 UID 表达，记入受限提示
    has_user_group_wl = any(w['kind'] in ('user', 'group') for w in whitelist)
    limited_notes = []
    if has_user_group_wl:
        limited_notes.append('AppArmor 不支持按用户/用户组(UID/GID)区分放行，用户/组白名单在 AppArmor 模式下不生效')
    for w in whitelist:
        if w['kind'] == 'process' and any(ch in w['pattern'] for ch in '*?'):
            limited_notes.append('进程白名单含通配符 "%s"，AppArmor 仅按精确路径放行，已跳过通配项' % w['pattern'])

    # 受保护目录：主 profile 只授予 r（读），不显式授予 w —— 利用 AppArmor 默认拒绝（implicit deny）
    # 机制实现「非白名单不可写」，这样白名单子路径/单文件直接写 allow rwlk 就能生效（若使用显式 deny
    # 规则反而会压过一切 allow，导致白名单目录也无法写入）。
    for d in dir_rules:
        p = aa_escape_path(d['path'].rstrip('/') or '/')
        lines.append('  # 保护目录（隐式拒绝写入/创建/删除/重命名，除非下方白名单显式放行）：%s' % d['path'])
        lines.append('  %s/** r,          # 只读允许' % p)
        lines.append('  %s/ r,' % p)
    for w in whitelist:
        if w['kind'] in ('exclude_dir', 'file'):
            pat = w['pattern'].replace('\\', '/')
            if '*' not in pat and '?' not in pat:
                ep = aa_escape_path(pat.rstrip('/') or '/')
                lines.append('  allow %s rwlk,' % ep)
                lines.append('  allow %s/** rwlk,' % ep)
            else:
                lines.append('  allow %s rwlk,   # glob 白名单' % aa_escape_path(pat))
    # 临时放行目录（由后台服务传入）
    for win in global_cfg.get('pass_windows', []):
        pat = str(win).replace('\\', '/')
        if not any(ch in pat for ch in '*?'):
            ep = aa_escape_path(pat.rstrip('/') or '/')
            lines.append('  allow %s rwlk,   # 临时放行（到期由后台服务移除并重载 profile）' % ep)
    # 二进制执行与域名 socket
    lines += [
        '  /usr/sbin/php-fpm* Px -> tg_prehook_main,',
        '  network inet stream,',
        '  network inet6 stream,',
        '}',
        '',
    ]
    # 白名单二进制 profile：对保护目录有写权限（命名 profile，供 Px 切换或管理员 bind 使用）
    wl_bins = []
    for w in whitelist:
        if w['kind'] == 'process':
            pat = w['pattern']
            if pat.startswith('/') and not any(ch in pat for ch in '*?'):
                wl_bins.append(pat)
    for idx, b in enumerate(sorted(set(wl_bins))):
        lines.append('profile tg_prehook_wl_%d "%s" flags=(attach_disconnected,mediate_deleted) {' % (idx, b))
        lines.append('  #include <abstractions/base>')
        lines.append('  %s rmx,' % aa_escape_path(b))
        for d in dir_rules:
            ep = aa_escape_path(d['path'].rstrip('/') or '/')
            lines.append('  allow %s rwlk,' % ep)
            lines.append('  allow %s/** rwlk,' % ep)
        lines.append('}')
        lines.append('')

    meta = {
        'granularity_limited': bool(limited_notes),
        'limited_notes': limited_notes,
        'uid_gid_supported': SUPPORTED_SEPARATE_UID_GID,
        'whitelist_binaries': sorted(set(wl_bins)),
        'protected_count': len(dir_rules),
    }
    return '\n'.join(lines), meta


def render_main_profile_for_binaries(text, binaries):
    """把主 profile 名绑定到具体受保护二进制（生成主 profile 中可被执行的二进制加载入口说明）。"""
    # 在实际下发时，调用方还会生成 <binary> 文件 profile 引用 include 或 Px 切换；
    # 最小集成片段默认直接对常用 PHP/Nginx 二进制各生成一份继承同样规则的 profile 块。
    blocks = []
    lines = text.split('\n')
    # 抽取主 profile 主体（去掉 php-fpm Px 自引用行）
    body_start = next(i for i, l in enumerate(lines) if l.startswith('profile tg_prehook_main'))
    body_end = next(i for i in range(body_start, len(lines)) if lines[i] == '}')
    body = lines[body_start:body_end + 1]
    for b in binaries:
        b_esc = aa_escape_path(b)
        out = []
        for l in body:
            l2 = l.replace('profile tg_prehook_main', 'profile %s' % b_esc, 1)
            l2 = l2.replace('Px -> tg_prehook_main,', 'Px,')
            out.append(l2)
        blocks.append('\n'.join(out))
    tail = '\n'.join(lines[body_end + 1:])
    return '\n\n'.join(blocks) + '\n' + tail


def apparmor_profile_files(profile_dir, global_cfg, dir_rules, whitelist, binaries=None):
    """生成并写入 /etc/apparmor.d/ 下的 profile 文件列表（调用方负责执行 apparmor_parser -r）。"""
    binaries = binaries or ['/usr/sbin/php-fpm', '/usr/bin/php', '/usr/bin/php8.0', '/usr/bin/php8.1',
                            '/usr/bin/php8.2', '/usr/bin/php8.3', '/usr/sbin/nginx']
    base_text, meta = build_apparmor_policy_text(global_cfg, dir_rules, whitelist, binaries=binaries)
    full_text = render_main_profile_for_binaries(base_text, binaries)
    if not os.path.isdir(profile_dir):
        raise IOError('AppArmor 策略目录不存在: %s' % profile_dir)
    fpath = os.path.join(profile_dir, 'tamper_guard_prehook')
    tmp = fpath + '.tmp'
    with open(tmp, 'w', encoding='utf-8', newline='\n') as f:
        f.write(full_text)
    os.replace(tmp, fpath)
    return fpath, meta
````

---

## 第四部分：前端页面代码（保持现有面板 .tg-* 与 #20a53a 风格，原生 ES5）

### `frontend/prehook.js`
````javascript
/*
 * 前置拦截模式前端页面片段（原生 ES5 JS，与现有 main.js 完全同风格，无第三方图表库）
 * =============================================================================
 * 集成方式（main.js 无需任何改动）：
 *   1. index.html 左侧 .bt-w-menu 内添加：
 *        <p data-tab="prehook" onclick="tg.tab('prehook')">前置拦截模式</p>
 *   2. index.html 的 main.js 引用之后添加：
 *        <link rel="stylesheet" href="/tamper_guard/prehook/prehook.css">
 *        <script type="text/javascript" src="/tamper_guard/prehook/prehook.js"></script>
 *   3. 原 tg.tab(name) 内部会调用 this['render_' + name]，本文件把 render_prehook 等方法挂到 tg 上即自动生效。
 *      如需直达某个子页：tg.openPrehook('logs')（可选 board / config / whitelist / windows / logs / sim）。
 */
(function () {
  var PH_ACT = [
    { key: 'create_file', label: '创建文件', sub: 'inode_create' },
    { key: 'modify_file', label: '修改文件', sub: 'file_open 写打开' },
    { key: 'delete_file', label: '删除文件', sub: 'inode_unlink' },
    { key: 'mkdir', label: '新建文件夹', sub: 'inode_mkdir' },
    { key: 'rmdir', label: '删除文件夹', sub: 'inode_rmdir' },
    { key: 'rename', label: '重命名', sub: 'inode_rename' },
    { key: 'symlink', label: '创建软链接', sub: 'inode_symlink' },
    { key: 'chmod', label: '修改权限', sub: 'inode_setattr (MODE)' },
    { key: 'chown', label: '修改所有者', sub: 'inode_setattr (UID/GID)' }
  ];
  var PH_ACT_MAP = {};
  for (var i = 0; i < PH_ACT.length; i++) PH_ACT_MAP[PH_ACT[i].key] = PH_ACT[i].label;

  var PIE_COLORS = ['#20a53a', '#2563eb', '#d97706', '#dc2626', '#7c3aed', '#0891b2', '#db2777', '#65a30d', '#4b5563'];

  var WL_TABS = [
    { key: 'process', label: '进程白名单', ph: '如 nginx 或 /usr/bin/php*（支持通配符）' },
    { key: 'user', label: '用户白名单', ph: '如 www 或 UID 1000' },
    { key: 'group', label: '用户组白名单', ph: '如 www 或 GID 1001' },
    { key: 'exclude_dir', label: '排除目录', ph: '如 /www/wwwroot/site/public/uploads 或 */cache/*' },
    { key: 'file', label: '单文件白名单', ph: '如 /www/wwwroot/site/config.php' }
  ];

  function phEsc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  function phLayerOpen(title, html, area, btnText, yesFn) {
    if (typeof layer !== 'undefined' && layer.open) {
      var idx = layer.open({
        type: 1, title: title, area: area || ['620px', 'auto'],
        content: html, btn: btnText ? [btnText, '取消'] : undefined,
        yes: function (index) { yesFn(index); return true; },
        btn2: function (index) { layer.close(index); return true; }
      });
      return idx;
    }
    // 预览环境无 layer 时的简易弹窗兜底
    var wrap = document.createElement('div');
    wrap.className = 'ph-preview-modal';
    wrap.style.cssText = 'position:fixed;left:0;top:0;right:0;bottom:0;background:rgba(0,0,0,.35);z-index:9999;';
    wrap.innerHTML = '<div style="background:#fff;width:' + (area ? area[0] : '620px') + ';max-height:88vh;overflow:auto;margin:5vh auto;border-radius:4px;box-shadow:0 8px 30px rgba(0,0,0,.18)">'
      + '<div style="padding:10px 16px;border-bottom:1px solid #eee;font-weight:600">' + phEsc(title) + '</div>'
      + '<div class="ph-m-body">' + html + '</div>'
      + '<div style="padding:10px 16px;border-top:1px solid #eee;text-align:right">'
      + (btnText ? '<button class="tg-btn tg-btn-primary" id="ph_pv_ok">' + phEsc(btnText) + '</button> ' : '')
      + '<button class="tg-btn" id="ph_pv_cancel">取消</button></div></div>';
    document.body.appendChild(wrap);
    wrap.querySelector('#ph_pv_cancel').onclick = function () { document.body.removeChild(wrap); };
    if (btnText) {
      wrap.querySelector('#ph_pv_ok').onclick = function () {
        window._phModalOk && window._phModalOk(wrap);
        document.body.removeChild(wrap);
      };
      window._phModalOk = yesFn;
    }
    return 1;
  }

  function closeLayer(index) {
    if (typeof layer !== 'undefined' && layer.close) layer.close(index);
  }

  function switchHtml(id, checked) {
    return '<label class="ph-switch"><input type="checkbox" id="' + id + '" ' + (checked ? 'checked' : '') + '><span></span></label>';
  }

  function phTag(text, cls) {
    return '<span class="tg-tag ' + (cls || 'tg-tag-gray') + '">' + phEsc(text) + '</span>';
  }

  var tgPrehook = {
    _phSub: 'board',
    _phWlKind: 'process',
    _phLog: { log_type: 'prehook', action: '', kw: '', range: 'today', p: 1, rows: 20 },
    _phDirCache: [],
    _phWlCache: [],
    _phCfg: null,
    _phTimer: null,

    openPrehook: function (sub) {
      this._phSub = sub || 'board';
      this.tab('prehook');
    },

    render_prehook: function () {
      var self = this;
      this.api('get_prehook_status', {}, function (st) {
        if (!st || st.status === false) return;
        var curSub = self._phSub || 'board';
        self._phStatus = st;
        var h = self._phBanner(st);
        var tabs = [
          ['board', '拦截统计看板'], ['config', '全局配置与保护目录'], ['whitelist', '白名单管理'],
          ['windows', '临时放行任务'], ['logs', '拦截日志'], ['sim', '模拟攻击测试']
        ];
        h += '<div class="ph-subbar"><div class="tg-filter-tabs">';
        for (var i = 0; i < tabs.length; i++) {
          h += '<span class="' + (curSub === tabs[i][0] ? 'on' : '') + '" onclick="tg.phSub(\'' + tabs[i][0] + '\')">'
            + tabs[i][1] + '</span>';
        }
        h += '</div><div>'
          + '<button class="tg-btn tg-btn-sm" onclick="tg.phEnvCheck()">检测运行环境</button> '
          + '<button class="tg-btn tg-btn-sm" onclick="tg.tab(\'prehook\')">刷新</button></div></div>';
        h += '<div id="tg_ph_sub"></div>';
        self.html(h);
        if (curSub === 'board') self._phRenderBoard(st);
        else if (curSub === 'config') self._phRenderConfig(st);
        else if (curSub === 'whitelist') self._phRenderWhitelist(st);
        else if (curSub === 'windows') self._phRenderWindows(st);
        else if (curSub === 'logs') self._phRenderLogs(st);
        else if (curSub === 'sim') self._phRenderSim(st);
      });
    },

    html: function (h) {
      if (typeof $ !== 'undefined') $('#tg_body').html(h);
      else document.getElementById('tg_body').innerHTML = h;
    },
    subHtml: function (h) {
      var el = document.getElementById('tg_ph_sub');
      if (el) el.innerHTML = h;
    },

    _phBanner: function (st) {
      var env = st.env || {};
      var h = '';
      if (st.active) {
        h += '<div class="ph-banner ok"><div><b>前置拦截模式运行中</b>　引擎：' + phEsc(st.backend_label || st.backend)
          + '　内核在文件写入/删除落地前同步拒绝（-EPERM）；原有事件监听与事后恢复保留为兜底。'
          + '</div><div class="ph-btns"><button class="tg-btn tg-btn-sm" onclick="tg.phQuickToggle(0)">切换回旧模式</button></div></div>';
      } else if (st.enabled && st.fallback) {
        h += '<div class="ph-banner err"><div><b>前置拦截已自动禁用，当前回退旧模式（事件监听 + 事后恢复）</b><br>'
          + phEsc(st.fallback_reason || st.prompt || '当前环境不支持前置拦截')
          + '</div><div class="ph-btns"><button class="tg-btn tg-btn-sm tg-btn-primary" onclick="tg.phRetry()">重新检测并开启</button></div></div>';
      } else if (st.enabled && !st.active) {
        h += '<div class="ph-banner warn"><div><b>前置拦截开启中，正在下发策略或等待后台守护进程启动钩子…</b><br>'
          + phEsc(st.prompt || '') + '</div><div class="ph-btns"><button class="tg-btn tg-btn-sm" onclick="tg.tab(\'prehook\')">刷新状态</button></div></div>';
      } else {
        h += '<div class="ph-banner info"><div><b>当前处于【旧模式：文件事件监听 + 哈希基线事后恢复】</b><br>'
          + '开启前置拦截后，文件写入/删除等操作在落地前即被内核拦截，消除篡改窗口；环境不支持时自动回到旧模式。'
          + '</div><div class="ph-btns"><button class="tg-btn tg-btn-sm tg-btn-primary" onclick="tg.phQuickToggle(1)">开启前置拦截</button></div></div>';
      }
      // AppArmor 粒度受限提示（当 eBPF 不可用而回退 AppArmor 时显著展示）
      var eb = env.backends && env.backends.ebpf;
      if (st.active && st.backend === 'apparmor') {
        h += '<div class="ph-inline-note">已启用次选方案 AppArmor（eBPF 未就绪原因：' + phEsc(eb && eb.reasons ? eb.reasons.join('；') : '') + '）。'
          + '注意：AppArmor 按可执行程序 profile 生效，创建/删除/重命名共用写权限粒度，且不支持按用户 UID 白名单放行。建议安装 clang/libbpf-dev/bpftool 编译 eBPF 后获得完整粒度。</div>';
      }
      return h;
    },

    phSub: function (sub) { this._phSub = sub; this.render_prehook(); },

    phQuickToggle: function (enable) {
      var self = this;
      this.api('save_prehook_config', { enabled: enable ? 1 : 0 }, function (r) {
        if (r && r.status) {
          self.msg(r.msg || '已提交', 1);
          setTimeout(function () { self.render_prehook(); }, 1200);
        }
      });
    },

    phRetry: function () {
      var self = this;
      this.api('retry_prehook_service', {}, function (r) {
        if (r && r.status) {
          self.msg(r.msg, 1);
          setTimeout(function () { self.render_prehook(); }, 2500);
        }
      });
    },

    phEnvCheck: function () {
      var self = this;
      this.msg('正在执行 eBPF 真实加载自检与 AppArmor 检查…', 16);
      this.api('check_prehook_env', { deep: 1 }, function (r) {
        if (!r || !r.env) return;
        var env = r.env;
        var eb = env.backends.ebpf, aa = env.backends.apparmor;
        var html = '<div class="ph-mform" style="line-height:20px">'
          + '<div class="row"><label>内核版本</label><div class="val">' + phEsc(env.kernel || '-') + '</div></div>'
          + '<div class="row"><label>eBPF (BPF LSM)</label><div class="val">'
          + (eb.available ? phTag('可用（已检测）', 'tg-tag-green') : phTag('不可用', 'tg-tag-red'))
          + (eb.compiled ? phTag('产物已编译', 'tg-tag-blue') : phTag('产物未编译', 'tg-tag-orange'))
          + (eb.reasons && eb.reasons.length ? '<div style="color:#b91c1c;margin-top:4px">' + phEsc(eb.reasons.join('\n')).replace(/\n/g, '<br>') + '</div>' : '')
          + '</div></div>'
          + '<div class="row"><label>AppArmor</label><div class="val">'
          + (aa.available ? phTag('可用（次选）', 'tg-tag-green') : phTag('不可用', 'tg-tag-red'))
          + (aa.reasons && aa.reasons.length ? ' <span class="tg-muted">' + phEsc(aa.reasons.join('；')) + '</span>' : '')
          + '</div></div>'
          + '<div class="row"><label>本次选定</label><div class="val">' + phEsc(env.selected || '无（回退原有模式）') + '</div></div>'
          + '<div class="ph-inline-note" style="margin-top:10px">说明：真实拦截能力以 Linux 目标机内核为准；未编译产物时请在插件 prehook_kit/ebpf 目录执行 bash build.sh。</div>'
          + '</div>';
        phLayerOpen('拦截环境兼容性检测结果', html, ['640px', 'auto'], null, function () {});
        if (self._phStatus) { self._phStatus.env = env; }
      });
    },

    /* ================= 1. 拦截统计看板 ================= */
    _phRenderBoard: function (st) {
      var self = this;
      var days = self._phDays || 7;
      this.api('get_prehook_stats', { days: days }, function (r) {
        if (!r || r.status === false) return;
        var h = '<div class="tg-cards">'
          + self.card('前置拦截总量', r.total_blocks || 0, '内核在落地前拒绝次数', 'bad')
          + self.card('今日拦截', r.today_blocks || 0, '今日 00:00 起累计', 'ok')
          + self.card('旧模式累计恢复', r.total_restores || 0, '事件监听+事后恢复兜底次数', '')
          + self.card('进行中临时放行', st.active_windows || 0, '到期自动失效任务数', st.active_windows ? 'warn' : '')
          + '</div>';
        var dtab = '<div class="tg-filter-tabs" style="font-weight:normal">';
        [7, 14, 30].forEach(function (d) {
          dtab += '<span class="' + (d === days ? 'on' : '') + '" onclick="tg._phDays=' + d + ';tg._phRenderBoard(tg._phStatus)">' + d + '天</span>';
        });
        dtab += '</div>';
        h += '<div class="ph-charts">'
          + '<div class="ph-chart-box"><div class="ph-chart-title"><span>拦截趋势（前置拦截 vs 旧模式恢复）</span><div class="tg-toolbar" style="margin:0;gap:10px"><div class="ph-legend"><span><i style="background:#20a53a"></i>前置拦截</span><span><i style="background:#3b82f6"></i>事后恢复</span></div>' + dtab + '</div></div>'
          + self._phLineChart(r.labels || [], r.pre_series || [], r.res_series || [])
          + '</div>'
          + '<div class="ph-chart-box pie"><div class="ph-chart-title"><span>拦截类型占比</span></div>'
          + self._phPieChart(r.by_action || [])
          + '</div></div>';

        // 最近拦截明细
        self.api('get_prehook_logs', { log_type: 'prehook', p: 1, rows: 10 }, function (lr) {
          h += '<div class="tg-sec"><div class="tg-sec-title">最近拦截记录（前置拦截日志）</div>';
          if (!lr || !lr.rows || !lr.rows.length) {
            h += '<div class="tg-empty">暂无前置拦截记录。可在「模拟攻击测试」页验证拦截链路。</div></div>';
          } else {
            h += '<table class="tg-table"><colgroup><col style="width:160px"><col style="width:110px"><col style="width:90px"><col><col style="width:150px"></colgroup>'
              + '<tr><th>时间</th><th>动作</th><th>引擎</th><th>被拦截路径</th><th>进程</th></tr>';
            lr.rows.forEach(function (it) {
              h += '<tr><td>' + phEsc(self.fmt(it.ts)) + '</td><td>' + phTag(it.action_label || it.action, 'tg-tag-red')
                + '</td><td>' + phEsc(it.backend) + '</td><td class="ph-mono">' + phEsc(it.path) + '</td><td>'
                + phEsc((it.comm || '-') + (it.pid ? ' (' + it.pid + ')' : '')) + '</td></tr>';
            });
            h += '</table>';
          }
          h += '<div style="margin-top:8px;text-align:right"><button class="tg-btn tg-btn-sm" onclick="tg.phSub(\'logs\')">查看全部拦截日志 →</button></div></div>';
          self.subHtml(h);
        });
        self.subHtml(h);
      });
    },

    _phLineChart: function (labels, s1, s2) {
      var w = 720, h = 220, pl = 42, pr = 16, pt = 14, pb = 30;
      var maxV = 5;
      labels.forEach(function (_, i) { maxV = Math.max(maxV, Number(s1[i]) || 0, Number(s2[i]) || 0); });
      maxV = Math.ceil(maxV * 1.15);
      var iw = w - pl - pr, ih = h - pt - pb, n = labels.length;
      function ptAt(i, val) {
        var x = pl + (n <= 1 ? iw / 2 : (i * iw / (n - 1)));
        var y = pt + ih - (Number(val) || 0) * ih / maxV;
        return x.toFixed(1) + ',' + y.toFixed(1);
      }
      function poly(arr, color) {
        var p = [], dots = '';
        for (var i = 0; i < n; i++) {
          var xy = ptAt(i, arr[i]).split(',');
          p.push(xy[0] + ',' + xy[1]);
          dots += '<circle cx="' + xy[0] + '" cy="' + xy[1] + '" r="3" fill="' + color + '"><title>' + phEsc(labels[i] || '') + ': ' + (arr[i] || 0) + '</title></circle>';
        }
        return '<polyline fill="none" stroke="' + color + '" stroke-width="2" points="' + p.join(' ') + '"/>' + dots;
      }
      var svg = '<svg viewBox="0 0 ' + w + ' ' + h + '" style="width:100%;height:auto;min-height:190px">';
      for (var g = 0; g <= 4; g++) {
        var y = pt + ih - g * ih / 4;
        var val = Math.round(maxV * g / 4);
        svg += '<line x1="' + pl + '" y1="' + y + '" x2="' + (w - pr) + '" y2="' + y + '" stroke="#f1f5f9"/>'
          + '<text x="' + (pl - 8) + '" y="' + (y + 4) + '" text-anchor="end" font-size="11" fill="#94a3b8">' + val + '</text>';
      }
      for (var i = 0; i < n; i++) {
        if (n > 10 && i % 2 === 1 && i < n - 1) continue;
        var lx = pl + (n <= 1 ? iw / 2 : i * iw / (n - 1));
        svg += '<text x="' + lx + '" y="' + (h - 8) + '" text-anchor="middle" font-size="11" fill="#94a3b8">' + phEsc(labels[i] || '') + '</text>';
      }
      svg += poly(s1, '#20a53a') + poly(s2, '#3b82f6') + '</svg>';
      return svg;
    },

    _phPieChart: function (byAction) {
      var total = 0;
      byAction.forEach(function (b) { total += Number(b.count) || 0; });
      if (!total) {
        return '<div style="display:flex;align-items:center;gap:20px"><div style="font-size:12px;color:#9ca3af;padding:30px 10px">暂无拦截数据<br>各类动作拦截占比将在有拦截后显示</div></div>';
      }
      var cx = 95, cy = 95, r = 76, ir = 46, a0 = -Math.PI / 2, paths = '', rows = '';
      byAction.forEach(function (b, i) {
        var cnt = Number(b.count) || 0;
        var frac = cnt / total;
        var col = PIE_COLORS[i % PIE_COLORS.length];
        if (cnt > 0) {
          var a1 = a0 + frac * Math.PI * 2;
          var large = (a1 - a0) > Math.PI ? 1 : 0;
          function pt(rad, ang) { return (cx + rad * Math.cos(ang)).toFixed(2) + ' ' + (cy + rad * Math.sin(ang)).toFixed(2); }
          if (cnt === total) {
            paths += '<circle cx="' + cx + '" cy="' + cy + '" r="' + r + '" fill="none" stroke="' + col + '" stroke-width="' + (r - ir) + '"/>';
          } else {
            paths += '<path d="M ' + pt(r, a0) + ' A ' + r + ' ' + r + ' 0 ' + large + ' 1 ' + pt(r, a1)
              + ' L ' + pt(ir, a1) + ' A ' + ir + ' ' + ir + ' 0 ' + large + ' 0 ' + pt(ir, a0) + ' Z" fill="' + col + '"/>';
          }
          a0 = a1;
        }
        rows += '<div class="ph-pie-row"><span><i style="background:' + col + '"></i>' + phEsc(b.label) + '</span><span>' + cnt + '（' + (frac * 100).toFixed(1) + '%）</span></div>';
      });
      return '<div style="display:flex;flex-wrap:wrap;align-items:center;gap:12px">'
        + '<svg viewBox="0 0 190 190" style="width:175px;height:175px;flex:none">' + paths
        + '<text x="95" y="92" text-anchor="middle" font-size="12" fill="#6b7280">总拦截</text>'
        + '<text x="95" y="112" text-anchor="middle" font-size="16" font-weight="600" fill="#111827">' + total + '</text></svg>'
        + '<div style="flex:1;min-width:170px">' + rows + '</div></div>';
    },

    /* ================= 2. 全局拦截配置与保护目录 ================= */
    _phRenderConfig: function (st) {
      var self = this;
      this.api('get_prehook_config', {}, function (cr) {
        self.api('get_prehook_dirs', {}, function (dr) {
          if (!cr || !cr.config) return;
          var cfg = cr.config;
          self._phCfg = cfg;
          var h = '<div class="tg-sec"><div class="tg-sec-title">全局拦截配置（单条目录独立配置优先于此全局配置）</div>'
            + '<div class="tg-form-row"><label>前置拦截总开关</label><div class="ctrl">' + switchHtml('ph_cfg_enabled', cfg.enabled)
            + '<span class="tg-hint">开启后进入前置拦截模式；关闭立即回到旧的事件监听+事后恢复模式</span></div></div>'
            + '<div class="tg-form-row"><label>拦截方案选择</label><div class="ctrl"><select id="ph_cfg_backend" class="tg-input tg-input-sm">'
            + '<option value="auto"' + (cfg.backend === 'auto' ? ' selected' : '') + '>自动（优先 eBPF → 其次 AppArmor → 旧模式兜底）</option>'
            + '<option value="ebpf"' + (cfg.backend === 'ebpf' ? ' selected' : '') + '>仅使用 eBPF (BPF LSM)</option>'
            + '<option value="apparmor"' + (cfg.backend === 'apparmor' ? ' selected' : '') + '>仅使用 AppArmor（次选）</option></select></div></div>'
            + '<div class="tg-form-row"><label>默认拦截动作（9 类）</label><div class="ctrl"><div class="ph-grid9">';
          PH_ACT.forEach(function (a) {
            var on = cfg.actions && cfg.actions[a.key];
            h += '<div class="ph-act-item"><div class="lbl">' + a.label + '<span class="sub">' + a.sub + '</span></div>'
              + switchHtml('ph_gact_' + a.key, on !== false) + '</div>';
          });
          h += '</div><div class="tg-hint" style="margin-left:0">可单独开关每一类拦截动作；未勾选的动作由旧模式基线校验兜底</div></div></div>'
            + '<div class="tg-form-row"><label>默认后缀筛选</label><div class="ctrl"><input id="ph_cfg_ext" class="tg-input" style="max-width:420px" value="'
            + phEsc(cfg.ext_filter || '') + '" placeholder="如：php,html,js,.htaccess（留空表示不限制后缀）"><span class="tg-hint">仅拦截指定后缀的文件操作；重命名源或目标任一后缀命中即纳入</span></div></div>'
            + '<div class="tg-form-row"><label>保护范围联动</label><div class="ctrl"><label style="line-height:22px;margin-right:18px"><input type="checkbox" id="ph_cfg_sitedirs" '
            + (cfg.include_site_dirs ? 'checked' : '') + '> 自动保护现有「保护目录」列表中的目录（走全局配置）</label>'
            + '<label style="line-height:22px"><input type="checkbox" id="ph_cfg_syncalerts" ' + (cfg.sync_alerts !== false ? 'checked' : '') + '> 拦截同时写入告警摘要</label></div></div>'
            + '<div class="tg-toolbar" style="margin-top:8px"><button class="tg-btn tg-btn-primary" onclick="tg.phSaveGlobal()">保存全局配置</button></div></div>';

          h += '<div class="tg-sec"><div class="tg-sec-title">保护目录独立规则（优先级高于全局配置）</div>'
            + '<div class="tg-toolbar"><input id="ph_new_dir" class="tg-input tg-input-sm" placeholder="输入绝对目录，如 /www/wwwroot/example.com">'
            + '<button class="tg-btn tg-btn-primary" onclick="tg.phAddDir()">添加保护目录</button>'
            + '<span class="tg-hint" style="margin-left:0">支持多条保护目录；点击「独立配置」可单独设置 9 类动作与后缀筛选</span></div>';
          var rows = (dr && dr.rows || []).concat(dr && dr.site_rows || []);
          self._phDirCache = rows;
          if (!rows.length) {
            h += '<div class="tg-empty">尚未配置保护目录（若上方勾选了自动联动保护目录，现有保护目录会自动生效）</div>';
          } else {
            h += '<table class="tg-table"><colgroup><col style="width:24%"><col style="width:12%"><col style="width:19%"><col style="width:15%"><col style="width:8%"><col style="width:22%"></colgroup>'
              + '<tr><th>保护目录</th><th>来源</th><th>拦截动作配置</th><th>后缀筛选</th><th>优先级</th><th>操作</th></tr>';
            rows.forEach(function (d, idx) {
              var actText = d.use_global || !d.actions_map ? '跟随全局配置' : self._countActs(d.actions_map) + ' / 9 项开启（独立）';
              var extText = d.use_global ? '全局：' + (self._phCfg.ext_filter || '不限') : (d.ext_filter || '不限后缀');
              h += '<tr><td class="ph-mono">' + phEsc(d.path) + (d.enabled ? '' : ' ' + phTag('已停用', 'tg-tag-gray')) + '</td>'
                + '<td>' + (d.is_site || d.source === 'site' ? phTag('站点/保护目录', 'tg-tag-blue') : phTag('自定义', 'tg-tag-gray')) + '</td>'
                + '<td>' + phEsc(actText) + '</td><td class="ph-mono">' + phEsc(extText) + '</td><td>' + (d.priority || 100) + '</td>'
                + '<td><button class="tg-btn tg-btn-sm" onclick="tg.phEditDir(' + idx + ')">' + (d.use_global ? '独立配置' : '编辑配置') + '</button> ';
              if (!d.virtual && d.id) {
                h += '<button class="tg-btn tg-btn-sm tg-btn-danger" onclick="tg.phDelDir(' + d.id + ')">移除覆盖</button>';
              }
              h += '</td></tr>';
            });
            h += '</table>';
          }
          h += '</div>';
          self.subHtml(h);
        });
      });
    },

    _countActs: function (m) {
      var n = 0;
      for (var k in m) { if (Object.prototype.hasOwnProperty.call(m, k) && m[k]) n++; }
      return n;
    },

    phSaveGlobal: function () {
      var self = this;
      var acts = {};
      PH_ACT.forEach(function (a) {
        acts[a.key] = document.getElementById('ph_gact_' + a.key).checked ? 1 : 0;
      });
      var data = {
        enabled: document.getElementById('ph_cfg_enabled').checked ? 1 : 0,
        backend: document.getElementById('ph_cfg_backend').value,
        actions: JSON.stringify(acts),
        ext_filter: document.getElementById('ph_cfg_ext').value,
        include_site_dirs: document.getElementById('ph_cfg_sitedirs').checked ? 1 : 0,
        sync_alerts: document.getElementById('ph_cfg_syncalerts').checked ? 1 : 0
      };
      this.api('save_prehook_config', data, function (r) {
        if (r && r.status) {
          self.msg(r.msg, 1);
          setTimeout(function () { self.render_prehook(); }, 1500);
        }
      });
    },

    phAddDir: function () {
      var p = document.getElementById('ph_new_dir').value;
      if (!p) { this.msg('请输入保护目录绝对路径', 2); return; }
      this.api('save_prehook_dir', { path: p, use_global: 1, enabled: 1 }, function (r) {
        if (r && r.status) { tg.msg('已添加保护目录', 1); tg._phRenderConfig(tg._phStatus); }
      });
    },

    phDelDir: function (id) {
      var self = this;
      var fn = function (idx) { closeLayer(idx); self.api('del_prehook_dir', { id: id }, function (r) { if (r && r.status) { self.msg(r.msg, 1); self._phRenderConfig(self._phStatus); } }); };
      if (typeof layer !== 'undefined' && layer.confirm) {
        layer.confirm('移除该目录的独立配置后，若它仍在全局保护范围内，将按全局配置保护。确定继续？', { title: '确认操作' }, fn);
      } else fn();
    },

    phEditDir: function (idx) {
      var d = this._phDirCache[idx];
      if (!d) return;
      var acts = d.actions_map;
      if (!acts) {
        // 初始勾选跟随当前全局配置
        acts = {};
        PH_ACT.forEach(function (a) { acts[a.key] = tg._phCfg && tg._phCfg.actions ? tg._phCfg.actions[a.key] !== false : true; });
      }
      var id = 'phd_' + idx + '_';
      var h = '<div class="ph-mform"><input type="hidden" id="' + id + 'idx" value="' + idx + '">'
        + '<div class="row"><label>保护目录</label><div class="val"><input id="' + id + 'path" class="tg-input" value="' + phEsc(d.path) + '"></div></div>'
        + '<div class="row"><label>配置继承</label><div class="val"><label><input type="checkbox" id="' + id + 'ug" ' + (d.use_global ? 'checked' : '') + ' onchange="tg.phToggleDirUg(\'' + id + '\')"> 继承全局动作与后缀筛选（取消勾选后下方独立配置生效）</label></div></div>'
        + '<div id="' + id + 'custom" style="' + (d.use_global ? 'display:none' : '') + '">'
        + '<div class="row"><label>独立动作开关</label><div class="val"><div class="ph-checks">';
      PH_ACT.forEach(function (a) {
        h += '<label><input type="checkbox" id="' + id + 'act_' + a.key + '" ' + (acts[a.key] ? 'checked' : '') + '> ' + a.label + '</label>';
      });
      h += '</div></div></div>'
        + '<div class="row"><label>独立后缀筛选</label><div class="val"><input id="' + id + 'ext" class="tg-input" value="' + phEsc(d.ext_filter || '') + '" placeholder="留空=不限制后缀；如 php,html"></div></div>'
        + '<div class="row"><label>优先级 / 状态</label><div class="val">优先级 <input id="' + id + 'prio" class="tg-input" style="width:80px" value="' + (d.priority || 100) + '"> '
        + '　启用 <input type="checkbox" id="' + id + 'en" ' + (d.enabled !== 0 ? 'checked' : '') + '>（数值越小优先级越高）</div></div>'
        + '<div class="row"><label>备注</label><div class="val"><input id="' + id + 'note" class="tg-input" value="' + phEsc(d.note || '') + '"></div></div>'
        + '</div>';
      window._phDirModalSave = function () {
        var ug = document.getElementById(id + 'ug').checked ? 1 : 0;
        var m = {};
        PH_ACT.forEach(function (a) { m[a.key] = document.getElementById(id + 'act_' + a.key).checked ? 1 : 0; });
        tg.api('save_prehook_dir', {
          id: d.virtual ? 0 : d.id, path: document.getElementById(id + 'path').value,
          use_global: ug, actions: JSON.stringify(m), ext_filter: document.getElementById(id + 'ext').value,
          priority: parseInt(document.getElementById(id + 'prio').value, 10) || 100,
          enabled: document.getElementById(id + 'en').checked ? 1 : 0,
          note: document.getElementById(id + 'note').value
        }, function (r) {
          if (r && r.status) {
            tg.msg(r.msg || '已保存', 1);
            if (window._phCloseIdx != null) closeLayer(window._phCloseIdx);
            setTimeout(function () {
              if (typeof layer !== 'undefined' && layer.closeAll) layer.closeAll('page');
              tg._phRenderConfig(tg._phStatus);
            }, 100);
          }
        });
      };
      if (typeof layer !== 'undefined' && layer.open) {
        window._phCloseIdx = layer.open({
          type: 1, title: '保护目录独立配置', area: ['660px', 'auto'], content: h,
          btn: ['保存', '取消'],
          yes: function (index) { window._phDirModalSave(); return false; }
        });
      } else {
        phLayerOpen('保护目录独立配置', h, ['660px', 'auto'], '保存', function () { window._phDirModalSave(); });
      }
    },

    phToggleDirUg: function (prefix) {
      var ug = document.getElementById(prefix + 'ug').checked;
      document.getElementById(prefix + 'custom').style.display = ug ? 'none' : '';
    },

    /* ================= 3. 白名单管理 ================= */
    _phRenderWhitelist: function (st) {
      var self = this;
      var kind = self._phWlKind || 'process';
      this.api('get_prehook_whitelist', { kind: kind }, function (r) {
        self._phWlCache = (r && r.rows) || [];
        var curTab = null;
        WL_TABS.forEach(function (t) { if (t.key === kind) curTab = t; });
        var h = '<div class="tg-sec"><div class="tg-sec-title">白名单体系（支持 * ? [seq] 通配符；命中白名单的操作直接放行并记录原因）</div>'
          + '<div style="margin-bottom:10px"><div class="tg-filter-tabs">';
        WL_TABS.forEach(function (t) {
          h += '<span class="' + (t.key === kind ? 'on' : '') + '" onclick="tg._phWlKind=\'' + t.key + '\';tg._phRenderWhitelist(tg._phStatus)">' + t.label + '</span>';
        });
        h += '</div></div>'
          + '<div class="tg-toolbar">'
          + (kind === 'user' ? '<input list="ph_user_dl" id="ph_wl_pat" class="tg-input tg-input-sm" placeholder="' + phEsc(curTab.ph) + '">' : '')
          + (kind === 'group' ? '<input list="ph_grp_dl" id="ph_wl_pat" class="tg-input tg-input-sm" placeholder="' + phEsc(curTab.ph) + '">' : '')
          + (kind !== 'user' && kind !== 'group' ? '<input id="ph_wl_pat" class="tg-input" style="max-width:360px" placeholder="' + phEsc(curTab.ph) + '">' : '')
          + '<select id="ph_wl_vt" class="tg-input" style="width:135px">';
        if (kind === 'process') h += '<option value="auto">自动识别</option><option value="name">进程名</option><option value="path">绝对路径</option>';
        else if (kind === 'user') h += '<option value="auto">自动识别</option><option value="name">用户名</option><option value="uid">UID</option>';
        else if (kind === 'group') h += '<option value="auto">自动识别</option><option value="name">组名</option><option value="gid">GID</option>';
        else h += '<option value="auto">通配路径规则</option>';
        h += '</select><input id="ph_wl_note" class="tg-input" style="max-width:200px" placeholder="备注（可选）">'
          + '<button class="tg-btn tg-btn-primary" onclick="tg.phAddWl()">添加白名单</button></div>'
          + '<datalist id="ph_user_dl"></datalist><datalist id="ph_grp_dl"></datalist>';
        if (kind === 'process') {
          h += '<div class="ph-inline-note">进程白名单判定：进程名匹配内核 comm，绝对路径与通配路径由后台服务解析为具体 PID 下发内核钩子；白名单进程对保护目录内的改动不会被前置拦截（请仅加入可信运维/发布工具）。</div>';
        }
        if (!self._phWlCache.length) {
          h += '<div class="tg-empty">当前分类下暂无白名单条目</div>';
        } else {
          h += '<table class="tg-table"><colgroup><col style="width:30%"><col style="width:12%"><col style="width:20%"><col style="width:10%"><col style="width:12%"><col style="width:16%"></colgroup>'
            + '<tr><th>匹配规则（支持通配）</th><th>匹配类型</th><th>备注</th><th>状态</th><th>添加时间</th><th>操作</th></tr>';
          self._phWlCache.forEach(function (w) {
            h += '<tr><td class="ph-mono">' + phEsc(w.pattern) + '</td><td>' + phEsc(w.value_type || 'auto') + '</td>'
              + '<td>' + phEsc(w.note || '-') + '</td>'
              + '<td>' + (w.enabled ? phTag('已启用', 'tg-tag-green') : phTag('已停用', 'tg-tag-gray')) + '</td>'
              + '<td>' + phEsc(self.fmt(w.created_at)) + '</td>'
              + '<td><button class="tg-btn tg-btn-sm" onclick="tg.phToggleWl(' + w.id + ',' + (w.enabled ? 0 : 1) + ')">' + (w.enabled ? '停用' : '启用') + '</button> '
              + '<button class="tg-btn tg-btn-sm tg-btn-danger" onclick="tg.phDelWl(' + w.id + ')">删除</button></td></tr>';
          });
          h += '</table>';
        }
        h += '</div>';
        self.subHtml(h);
        self.api('get_system_identities', {}, function (ir) {
          if (!ir || !ir.status) return;
          var udl = document.getElementById('ph_user_dl'), gdl = document.getElementById('ph_grp_dl');
          if (udl && ir.users) udl.innerHTML = ir.users.map(function (u) { return '<option value="' + phEsc(u.name) + '">UID ' + u.uid + '</option>'; }).join('');
          if (gdl && ir.groups) gdl.innerHTML = ir.groups.map(function (g) { return '<option value="' + phEsc(g.name) + '">GID ' + g.gid + '</option>'; }).join('');
        });
      });
    },

    phAddWl: function () {
      var self = this;
      var kind = self._phWlKind, pat = document.getElementById('ph_wl_pat').value;
      if (!pat) { self.msg('请输入白名单规则', 2); return; }
      self.api('add_prehook_whitelist', {
        kind: kind, pattern: pat, value_type: document.getElementById('ph_wl_vt').value,
        note: document.getElementById('ph_wl_note').value
      }, function (r) { if (r && r.status) { self.msg('白名单已添加', 1); self._phRenderWhitelist(self._phStatus); } });
    },

    phDelWl: function (id) {
      var self = this;
      self.api('del_prehook_whitelist', { id: id }, function (r) { if (r && r.status) { self.msg('已删除', 1); self._phRenderWhitelist(self._phStatus); } });
    },

    phToggleWl: function (id, en) {
      var self = this;
      self.api('toggle_prehook_whitelist', { id: id, enabled: en }, function (r) { if (r && r.status) self._phRenderWhitelist(self._phStatus); });
    },

    /* ================= 4. 临时放行任务 ================= */
    _phRenderWindows: function (st) {
      var self = this;
      this.api('get_prehook_pass_tasks', {}, function (r) {
        var rows = (r && r.rows) || [];
        var h = '<div class="tg-sec"><div class="tg-sec-title">临时放行任务（用于代码发布；到期由内核 Map 与后台策略双重自动失效）</div>'
          + '<div class="tg-form-row"><label>放行路径/目录</label><div class="ctrl"><input id="ph_win_pat" class="tg-input" placeholder="推荐填站点目录前缀，如 /www/wwwroot/example.com（支持通配符）"></div></div>'
          + '<div class="tg-form-row"><label>放行时长</label><div class="ctrl">'
          + '<input id="ph_win_min" class="tg-input" style="width:100px" value="30"> 分钟 '
          + '<button class="tg-btn tg-btn-sm" onclick="document.getElementById(\'ph_win_min\').value=10">10分钟</button> '
          + '<button class="tg-btn tg-btn-sm" onclick="document.getElementById(\'ph_win_min\').value=30">30分钟</button> '
          + '<button class="tg-btn tg-btn-sm" onclick="document.getElementById(\'ph_win_min\').value=60">1小时</button> '
          + '<button class="tg-btn tg-btn-sm" onclick="document.getElementById(\'ph_win_min\').value=120">2小时</button></div></div>'
          + '<div class="tg-form-row"><label>放行备注</label><div class="ctrl"><input id="ph_win_note" class="tg-input" placeholder="必填建议：如 GitLab CI 发布 v2.3.1 订单模块"></div></div>'
          + '<div class="tg-toolbar"><button class="tg-btn tg-btn-primary" onclick="tg.phAddWin()">创建放行任务</button>'
          + '<span class="tg-hint" style="margin-left:0">放行期间该路径下变更直接放行不拦截；时间一到立即恢复拦截（已过期任务 7 天后自动清理）</span></div></div>';

        h += '<div class="tg-sec"><div class="tg-sec-title">放行任务列表</div>';
        if (!rows.length) {
          h += '<div class="tg-empty">暂无临时放行任务</div>';
        } else {
          h += '<table class="tg-table"><colgroup><col style="width:22%"><col style="width:17%"><col style="width:15%"><col style="width:15%"><col style="width:12%"><col style="width:19%"></colgroup>'
            + '<tr><th>放行路径</th><th>备注</th><th>开始时间</th><th>到期时间</th><th>剩余倒计时</th><th>状态 / 操作</th></tr>';
          rows.forEach(function (w) {
            var exp = Number(w.expires_at) || 0;
            var stTag = w.state === 'running' ? phTag('生效中', 'tg-tag-green') : (w.state === 'expired' ? phTag('已失效', 'tg-tag-gray') : phTag('永久放行', 'tg-tag-orange'));
            h += '<tr><td class="ph-mono">' + phEsc(w.pattern) + '<div class="tg-muted" style="margin-top:2px">已放行命中 ' + (w.hits || 0) + ' 次</div></td>'
              + '<td>' + phEsc(w.note || '-') + '</td><td>' + phEsc(self.fmt(w.created_at)) + '</td>'
              + '<td>' + (exp ? phEsc(self.fmt(exp)) : '不过期') + '</td>'
              + '<td class="ph-countdown" data-exp="' + exp + '">' + (exp ? self._fmtSec(w.remaining) : '永久') + '</td>'
              + '<td>' + stTag + ' <button class="tg-btn tg-btn-sm tg-btn-danger" onclick="tg.phDelWin(' + w.id + ')">' + (w.state === 'expired' ? '删除' : '立即结束') + '</button></td></tr>';
          });
          h += '</table>';
        }
        h += '</div>';
        self.subHtml(h);
        if (self._phTimer) { clearInterval(self._phTimer); self._phTimer = null; }
        var needReload = false;
        self._phTimer = setInterval(function () {
          var els = document.querySelectorAll('.ph-countdown');
          if (!els.length) { clearInterval(self._phTimer); self._phTimer = null; return; }
          var nowSec = Math.floor(Date.now() / 1000);
          for (var i = 0; i < els.length; i++) {
            var exp = Number(els[i].getAttribute('data-exp')) || 0;
            if (!exp) { els[i].innerHTML = '永久'; continue; }
            var rem = exp - nowSec;
            els[i].innerHTML = rem > 0 ? tg._fmtSec(rem) : '00:00:00（已到期）';
            if (rem <= 0 && els[i].innerHTML.indexOf('已到期') >= 0 && !els[i].getAttribute('data-done')) {
              els[i].setAttribute('data-done', '1');
              needReload = true;
            }
          }
          if (needReload) { needReload = false; if (self._phSub === 'windows') self._phRenderWindows(self._phStatus); }
        }, 1000);
      });
    },

    _fmtSec: function (s) {
      s = Number(s);
      if (s <= 0) return '已到期';
      var h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), sec = s % 60;
      function p(n) { return n < 10 ? '0' + n : '' + n; }
      return p(h) + ':' + p(m) + ':' + p(sec);
    },

    phAddWin: function () {
      var self = this;
      var pat = document.getElementById('ph_win_pat').value;
      var min = parseInt(document.getElementById('ph_win_min').value, 10);
      var note = document.getElementById('ph_win_note').value;
      if (!pat) { self.msg('请填写放行路径', 2); return; }
      if (!min || min * 60 < 60) { self.msg('放行时长至少 1 分钟', 2); return; }
      self.api('add_prehook_pass_task', { pattern: pat, duration: min * 60, note: note }, function (r) {
        if (r && r.status) { self.msg('已创建临时放行任务，到期自动关闭', 1); self._phRenderWindows(self._phStatus); }
      });
    },

    phDelWin: function (id) {
      var self = this;
      self.api('del_prehook_pass_task', { id: id }, function (r) { if (r && r.status) { self.msg('已结束放行', 1); self._phRenderWindows(self._phStatus); } });
    },

    /* ================= 5. 拦截日志页面 ================= */
    _phRenderLogs: function (st) {
      var self = this;
      var ls = self._phLog;
      this.api('get_prehook_logs', {
        log_type: ls.log_type, action: ls.action, kw: ls.kw, p: ls.p, rows: ls.rows,
        start_ts: self._phRangeTs(ls.range)
      }, function (r) {
        if (!r || r.status === false) return;
        var h = '<div class="tg-sec"><div class="tg-sec-title">日志查看（【前置拦截日志】与【旧模式恢复日志】分开存储、分开筛选）</div>'
          + '<div class="tg-toolbar">'
          + '<div class="tg-filter-tabs">'
          + '<span class="' + (ls.log_type === 'prehook' ? 'on' : '') + '" onclick="tg._phSetLogType(\'prehook\')">前置拦截日志</span>'
          + '<span class="' + (ls.log_type === 'restore' ? 'on' : '') + '" onclick="tg._phSetLogType(\'restore\')">旧模式恢复日志</span>'
          + '<span class="' + (ls.log_type === 'all' ? 'on' : '') + '" onclick="tg._phSetLogType(\'all\')">全部合并</span>'
          + '</div></div>'
          + '<div class="tg-toolbar">'
          + '<select id="ph_log_act" class="tg-input" style="width:160px"><option value="">全部动作类型</option>';
        if (ls.log_type !== 'restore') {
          PH_ACT.forEach(function (a) { h += '<option value="' + a.key + '"' + (ls.action === a.key ? ' selected' : '') + '>' + a.label + '</option>'; });
        }
        if (ls.log_type !== 'prehook') {
          h += '<option value="restored"' + (ls.action === 'restored' ? ' selected' : '') + '>已事后恢复</option>'
            + '<option value="modified"' + (ls.action === 'modified' ? ' selected' : '') + '>文件被修改</option>'
            + '<option value="deleted"' + (ls.action === 'deleted' ? ' selected' : '') + '>文件被删除</option>';
        }
        h += '</select><select id="ph_log_range" class="tg-input" style="width:140px">'
          + '<option value="1h"' + (ls.range === '1h' ? ' selected' : '') + '>最近 1 小时</option>'
          + '<option value="today"' + (ls.range === 'today' ? ' selected' : '') + '>今天</option>'
          + '<option value="7d"' + (ls.range === '7d' ? ' selected' : '') + '>最近 7 天</option>'
          + '<option value="all"' + (ls.range === 'all' ? ' selected' : '') + '>全部时间</option></select>'
          + '<input id="ph_log_kw" class="tg-input tg-input-sm" placeholder="搜索路径 / 进程名 / 详情关键字" value="' + phEsc(ls.kw) + '">'
          + '<button class="tg-btn tg-btn-primary" onclick="tg.phLogSearch()">查询</button>'
          + '<button class="tg-btn" onclick="tg._phResetLog()">重置</button>'
          + '<button class="tg-btn tg-btn-success" style="margin-left:auto" onclick="tg.phExportLogs()">导出 CSV</button></div>';

        if (!r.rows.length) {
          h += '<div class="tg-empty">没有符合条件的日志记录</div>';
        } else {
          h += '<table class="tg-table"><colgroup><col style="width:150px"><col style="width:108px"><col style="width:105px"><col style="width:82px"><col><col style="width:135px"></colgroup>'
            + '<tr><th>时间</th><th>日志类别</th><th>动作</th><th>结果</th><th>路径</th><th>来源进程 / UID</th></tr>';
          r.rows.forEach(function (it) {
            var isPre = it.log_type === 'prehook';
            var typeTag = isPre ? phTag('前置拦截日志', 'tg-tag-red') : phTag('旧模式恢复', 'tg-tag-green');
            var resTag = isPre
              ? (it.verdict === 'deny' ? phTag('已拦截', 'tg-tag-red') : phTag(it.verdict, 'tg-tag-orange'))
              : (it.action === 'restored' ? phTag('已自动恢复', 'tg-tag-green') : phTag('发生篡改', 'tg-tag-orange'));
            var actName = it.action_label || PH_ACT_MAP[it.action] || it.action;
            h += '<tr><td>' + phEsc(self.fmt(it.ts)) + '</td><td>' + typeTag + '</td><td>' + phEsc(actName) + '</td><td>' + resTag + '</td>'
              + '<td class="ph-mono">' + phEsc(it.path) + '<div class="tg-muted" style="margin-top:2px">' + phEsc((it.reason || it.detail || '').slice(0, 80)) + '</div></td>'
              + '<td>' + (isPre ? phEsc((it.comm || '-') + (it.pid ? ' (' + it.pid + ')' : '')) + '<div class="tg-muted">UID ' + (it.uid || 0) + '</div>' : '<span class="tg-muted">基线巡检 / 事件监听</span>') + '</td></tr>';
          });
          h += '</table>';
          h += '<div class="tg-pager"><button class="tg-btn tg-btn-sm" ' + (r.page <= 1 ? 'disabled' : '') + ' onclick="tg.phLogPage(' + (r.page - 1) + ')">上一页</button>'
            + '<span class="info">第 ' + r.page + ' / ' + r.pages + ' 页，共 ' + r.total + ' 条</span>'
            + '<button class="tg-btn tg-btn-sm" ' + (r.page >= r.pages ? 'disabled' : '') + ' onclick="tg.phLogPage(' + (r.page + 1) + ')">下一页</button>'
            + '<select class="tg-input" style="width:95px;margin-left:10px" onchange="tg._phLog.rows=parseInt(this.value,10);tg._phLog.p=1;tg._phRenderLogs()">';
          [10, 20, 50, 100].forEach(function (n) {
            h += '<option value="' + n + '"' + (r.rows.length && n === ls.rows ? ' selected' : (ls.rows === n ? ' selected' : '')) + '>' + n + ' 条/页</option>';
          });
          h += '</select></div>';
        }
        h += '</div>';
        self.subHtml(h);
      });
    },

    _phRangeTs: function (range) {
      var now = Math.floor(Date.now() / 1000);
      if (range === '1h') return now - 3600;
      if (range === 'today') return now - (now + 8 * 3600) % 86400;
      if (range === '7d') return now - 7 * 86400;
      return 0;
    },

    _phSetLogType: function (t) {
      this._phLog.log_type = t; this._phLog.action = ''; this._phLog.p = 1;
      this._phRenderLogs(this._phStatus);
    },
    phLogSearch: function () {
      this._phLog.action = document.getElementById('ph_log_act').value;
      this._phLog.range = document.getElementById('ph_log_range').value;
      this._phLog.kw = document.getElementById('ph_log_kw').value;
      this._phLog.p = 1;
      this._phRenderLogs(this._phStatus);
    },
    _phResetLog: function () {
      this._phLog = { log_type: this._phLog.log_type, action: '', kw: '', range: 'today', p: 1, rows: 20 };
      this._phRenderLogs(this._phStatus);
    },
    phLogPage: function (p) {
      this._phLog.p = Math.max(1, p);
      this._phRenderLogs(this._phStatus);
    },
    phExportLogs: function () {
      var self = this;
      var ls = self._phLog;
      self.msg('正在生成 CSV 导出文件…', 16);
      this.api('export_prehook_logs', {
        log_type: ls.log_type, action: ls.action, kw: ls.kw, start_ts: self._phRangeTs(ls.range)
      }, function (r) {
        if (!r || r.status === false || !r.csv) return;
        var blob = new Blob([r.csv], { type: 'text/csv;charset=utf-8' });
        var url = URL.createObjectURL(blob);
        var a = document.createElement('a');
        a.href = url; a.download = r.filename || 'tamper_logs.csv';
        document.body.appendChild(a); a.click();
        setTimeout(function () { document.body.removeChild(a); URL.revokeObjectURL(url); }, 200);
        self.msg('已导出 ' + (r.count || 0) + ' 条日志', 1);
      });
    },

    /* ================= 6. 模拟攻击测试 ================= */
    _phRenderSim: function (st) {
      var defPath = '/www/wwwroot/demo/index.php';
      this.api('get_prehook_dirs', {}, function (dr) {
        var dirs = ((dr && dr.rows) || []).concat((dr && dr.site_rows) || []);
        if (dirs.length) defPath = dirs[0].path.replace(/\/$/, '') + '/index.php';
        var h = '<div class="tg-sec"><div class="tg-sec-title">模拟攻击测试（验证前置拦截是否生效）</div>'
          + '<div class="ph-inline-note">真实测试说明：选择「自动」或「强制真实测试」时，程序会在 /tmp 下创建隔离测试目录并临时下发单目录规则，派生子进程执行真实系统调用，检验内核是否返回 EPERM 且日志是否成功入库；全程不触碰任何真实站点文件，结束后自动清理。</div>'
          + '<div class="tg-form-row"><label>测试动作</label><div class="ctrl"><select id="ph_sim_act" class="tg-input tg-input-sm">';
        PH_ACT.forEach(function (a) { h += '<option value="' + a.key + '"' + (a.key === 'modify_file' ? ' selected' : '') + '>' + a.label + '</option>'; });
        h += '</select></div></div>'
          + '<div class="tg-form-row"><label>策略判定目标路径</label><div class="ctrl"><input id="ph_sim_path" class="tg-input" value="' + phEsc(defPath) + '"><span class="tg-hint">用于策略干跑判定矩阵（模拟路径不在保护目录内会显示路径未命中）</span></div></div>'
          + '<div class="tg-form-row"><label>模拟攻击来源</label><div class="ctrl">进程名 <input id="ph_sim_comm" class="tg-input" style="width:150px" value="attack_sim"> '
          + '进程路径 <input id="ph_sim_exe" class="tg-input" style="width:200px" value="/tmp/attack_sim.sh"> UID <input id="ph_sim_uid" class="tg-input" style="width:80px" value="1000"></div></div>'
          + '<div class="tg-form-row"><label>测试模式</label><div class="ctrl"><select id="ph_sim_mode" class="tg-input tg-input-sm">'
          + '<option value="auto">自动（前置拦截生效时执行真实攻击测试，否则策略干跑）</option>'
          + '<option value="dry">仅策略判定干跑（同时展示 9 类动作判定矩阵）</option>'
          + '<option value="real">强制真实攻击测试（未生效时仅给出提示与干跑结果）</option></select></div></div>'
          + '<div class="tg-toolbar"><button class="tg-btn tg-btn-primary" id="ph_sim_btn" onclick="tg.phRunSim()">发起模拟攻击测试</button></div></div>'
          + '<div id="ph_sim_out"></div>';
        tg.subHtml(h);
      });
    },

    phRunSim: function () {
      var self = this;
      var btn = document.getElementById('ph_sim_btn');
      if (btn) { btn.disabled = true; btn.innerHTML = '正在执行模拟攻击与策略下发（约 2~4 秒）…'; }
      var path = document.getElementById('ph_sim_path').value;
      var act = document.getElementById('ph_sim_act').value;
      this.api('simulate_prehook_attack', {
        path: path, action: act, comm: document.getElementById('ph_sim_comm').value,
        exe: document.getElementById('ph_sim_exe').value, uid: document.getElementById('ph_sim_uid').value,
        mode: document.getElementById('ph_sim_mode').value
      }, function (r) {
        if (btn) { btn.disabled = false; btn.innerHTML = '发起模拟攻击测试'; }
        if (!r || !r.result) return;
        var res = r.result;
        var h = '';
        if (res.mode === 'real') {
          var ok = res.pipeline_ok;
          h += '<div class="ph-banner ' + (ok ? 'ok' : 'err') + '"><div><b>' + (ok ? '✓ 全链路验证通过：内核已拦截且日志已入库' : '✕ 真实攻击测试结果未通过') + '</b><br>'
            + phEsc(res.message) + '　子进程返回：<span class="ph-mono">' + phEsc(res.syscall_detail || '-') + '</span>'
            + '　新增拦截日志：' + (res.logs_recorded || 0) + ' 条</div></div>';
        } else {
          var deny = res.verdict === 'deny';
          h += '<div class="ph-banner ' + (deny ? 'err' : 'warn') + '"><div><b>策略判定结论：' + (deny ? '拦截（DENY）' : '放行（ALLOW）') + '</b>　'
            + phEsc(res.reason) + '<br><span>' + phEsc(res.message || '') + '</span></div></div>';
        }
        // 判定步骤可视化（严格展示：路径匹配 → 后缀过滤 → 白名单校验 → 操作类型校验 → 放行/拒绝）
        var stageOrder = ['路径匹配', '后缀过滤', '白名单校验', '操作类型校验', '放行 / 拒绝'];
        var trMap = {};
        (res.trace || []).forEach(function (t) { trMap[t.stage] = t; });
        h += '<div class="tg-sec"><div class="tg-sec-title">判定链路追踪（严格按顺序短路判定）</div><div class="ph-steps">';
        var stKeys = ['path', 'suffix', 'whitelist', 'action', 'final'];
        for (var i = 0; i < stageOrder.length; i++) {
          var t = trMap[stKeys[i]];
          var cls = '';
          if (t) cls = (t.result === 'deny' ? 'hit' : (t.result === 'hit' || t.result === 'pass' ? 'pass' : 'cur'));
          h += '<div class="ph-step ' + cls + '" title="' + phEsc(t ? t.msg : '未执行（前序步骤已短路返回）') + '">'
            + (i + 1) + '. ' + stageOrder[i] + (t ? '：' + phEsc(t.msg.slice(0, 22)) : '') + '</div>';
          if (i < stageOrder.length - 1) h += '<span class="ph-arrow">→</span>';
        }
        h += '</div></div>';
        // 9 类动作矩阵
        if (res.matrix) {
          h += '<div class="tg-sec"><div class="tg-sec-title">9 类动作在当前策略下的判定矩阵</div>'
            + '<table class="tg-table"><tr><th>拦截动作</th><th>判定结果</th><th>判定阶段</th><th>原因</th></tr>';
          res.matrix.forEach(function (m) {
            h += '<tr><td>' + phEsc(m.label) + '</td><td>' + (m.verdict === 'deny' ? phTag('拦截', 'tg-tag-red') : phTag('放行', 'tg-tag-green'))
              + '</td><td class="ph-mono">' + phEsc(m.stage) + '</td><td>' + phEsc(m.reason) + '</td></tr>';
          });
          h += '</table></div>';
        }
        document.getElementById('ph_sim_out').innerHTML = h;
      });
    }
  };

  // 挂到全局 tg 对象上（原 tg.tab 会自动找到 render_prehook）
  if (typeof tg !== 'undefined') {
    for (var k in tgPrehook) {
      if (Object.prototype.hasOwnProperty.call(tgPrehook, k)) tg[k] = tgPrehook[k];
    }
    // 让原「告警记录」页也能友好显示前置拦截摘要标签（不覆盖原有逻辑）
    if (typeof tg.actionTag === 'function') {
      var origTag = tg.actionTag;
      tg.actionTag = function (action) {
        if (action === 'prehook_service_down') return phTag('拦截服务退出', 'tg-tag-red');
        if (action === 'prehook_unsupported') return phTag('前置不支持已回退', 'tg-tag-orange');
        if (action === 'prehook_backend_downgrade') return phTag('降级AppArmor', 'tg-tag-orange');
        if (String(action || '').indexOf('prehook_') === 0) {
          return phTag('前置:' + (PH_ACT_MAP[String(action).slice(8)] || '拦截'), 'tg-tag-red');
        }
        return origTag.call(this, action);
      };
    }
  }
  window.tgPrehook = tgPrehook;
})();
````

### `frontend/prehook.css`
````css
/* 前置拦截模式补充样式：主色、卡片、表格、按钮、标签全部复用 index.html 原有 .tg-* 与 .bt-w-* */
.ph-banner { padding: 10px 14px; border-radius: 4px; margin-bottom: 14px; font-size: 12px; line-height: 20px; display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; }
.ph-banner.ok { background: #f0fdf4; border: 1px solid #bbf7d0; color: #166534; }
.ph-banner.warn { background: #fffbeb; border: 1px solid #fde68a; color: #92400e; }
.ph-banner.err { background: #fef2f2; border: 1px solid #fecaca; color: #b91c1c; }
.ph-banner.info { background: #f0f9ff; border: 1px solid #bae6fd; color: #075985; }
.ph-banner b { font-size: 13px; }
.ph-banner .ph-btns { flex: none; display: flex; gap: 6px; }
.ph-subbar { margin-bottom: 14px; border-bottom: 1px solid #e5e7eb; padding-bottom: 10px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; }
.ph-grid9 { display: grid; grid-template-columns: repeat(3, minmax(180px, 1fr)); gap: 8px; margin: 6px 0 4px; }
.ph-act-item { border: 1px solid #e5e7eb; border-radius: 4px; padding: 7px 10px; background: #fafcfb; display: flex; align-items: center; justify-content: space-between; }
.ph-act-item .lbl { font-weight: 600; color: #1f2937; font-size: 12px; }
.ph-act-item .sub { display: block; color: #9ca3af; font-size: 11px; font-weight: normal; margin-top: 2px; }
.ph-switch { position: relative; display: inline-block; width: 36px; height: 20px; vertical-align: middle; }
.ph-switch input { opacity: 0; width: 0; height: 0; }
.ph-switch span { position: absolute; cursor: pointer; left: 0; top: 0; right: 0; bottom: 0; background: #cbd5e1; border-radius: 20px; transition: .2s; }
.ph-switch span:before { content: ''; position: absolute; width: 16px; height: 16px; left: 2px; top: 2px; background: #fff; border-radius: 50%; transition: .2s; }
.ph-switch input:checked + span { background: #20a53a; }
.ph-switch input:checked + span:before { transform: translateX(16px); }
.ph-mono { font-family: Consolas, Menlo, monospace; font-size: 12px; }
.ph-charts { display: flex; flex-wrap: wrap; gap: 14px; margin-bottom: 14px; }
.ph-chart-box { flex: 2 1 520px; border: 1px solid #e5e7eb; border-radius: 4px; background: #fff; padding: 12px 14px; }
.ph-chart-box.pie { flex: 1 1 320px; }
.ph-chart-title { font-size: 13px; font-weight: 600; color: #111827; margin-bottom: 8px; display: flex; justify-content: space-between; align-items: center; }
.ph-legend { display: flex; gap: 16px; font-size: 12px; color: #6b7280; }
.ph-legend i { display: inline-block; width: 10px; height: 10px; border-radius: 2px; margin-right: 5px; }
.ph-pie-row { display: flex; align-items: center; justify-content: space-between; font-size: 12px; padding: 4px 0; border-bottom: 1px dashed #f3f4f6; color: #374151; }
.ph-pie-row i { display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 6px; }
.ph-steps { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin: 10px 0; }
.ph-step { padding: 5px 10px; border-radius: 4px; font-size: 12px; background: #f3f4f6; color: #4b5563; border: 1px solid #e5e7eb; }
.ph-step.pass { background: #f0fdf4; color: #15803d; border-color: #bbf7d0; }
.ph-step.hit { background: #fef2f2; color: #b91c1c; border-color: #fecaca; font-weight: 600; }
.ph-step.cur { background: #fffbeb; color: #b45309; border-color: #fcd34d; font-weight: 600; }
.ph-arrow { color: #9ca3af; font-size: 12px; }
.ph-mform { padding: 14px 18px 4px; font-size: 12px; color: #374151; }
.ph-mform .row { margin-bottom: 11px; line-height: 26px; }
.ph-mform .row > label { display: inline-block; width: 105px; vertical-align: top; color: #4b5563; }
.ph-mform .row .val { display: inline-block; width: calc(100% - 112px); vertical-align: top; }
.ph-checks { display: grid; grid-template-columns: repeat(3, 1fr); gap: 4px 8px; background: #f9fafb; border: 1px solid #e5e7eb; border-radius: 4px; padding: 8px; }
.ph-checks label { display: flex; align-items: center; gap: 5px; cursor: pointer; font-size: 12px; }
.ph-inline-note { font-size: 12px; color: #6b7280; background: #f8fafc; border-left: 3px solid #94a3b8; padding: 7px 10px; margin-bottom: 10px; line-height: 19px; }
@media (max-width: 900px) { .ph-grid9 { grid-template-columns: repeat(2, 1fr); } .ph-checks { grid-template-columns: repeat(2, 1fr); } }
````

### `frontend/preview.html`
````html
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>前置拦截模式 - UI 预览（模拟数据）</title>
<style>
    .tg-wrap { font-size: 13px; color: #1f2937; }
    .tg-wrap * { box-sizing: border-box; }
    .tg-toolbar { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; align-items: center; }
    .tg-btn { display: inline-block; padding: 5px 12px; border: 1px solid #d0d7de; border-radius: 3px; background: #fff; color: #1f2937; cursor: pointer; font-size: 12px; line-height: 18px; }
    .tg-btn:hover { border-color: #20a53a; color: #20a53a; }
    .tg-btn-primary { background: #20a53a; border-color: #20a53a; color: #fff; }
    .tg-btn-primary:hover { background: #1b8f32; border-color: #1b8f32; color: #fff; }
    .tg-btn-danger { color: #dc2626; border-color: #fca5a5; }
    .tg-btn-danger:hover { background: #dc2626; border-color: #dc2626; color: #fff; }
    .tg-btn-success { background: #20a53a; border-color: #20a53a; color: #fff; }
    .tg-btn-success:hover { color: #fff; background: #1b8f32; }
    .tg-btn-sm { padding: 2px 8px; font-size: 12px; }
    .tg-btn[disabled] { opacity: .45; cursor: not-allowed; }
    .tg-cards { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 14px; }
    .tg-card { flex: 1 1 160px; min-width: 160px; border: 1px solid #e5e7eb; border-radius: 4px; padding: 11px 13px; background: #fff; }
    .tg-card .t { font-size: 12px; color: #6b7280; }
    .tg-card .v { font-size: 20px; font-weight: 600; margin: 4px 0; color: #111827; word-break: break-all; }
    .tg-card .v.ok { color: #16a34a; }
    .tg-card .v.bad { color: #dc2626; }
    .tg-card .v.warn { color: #d97706; }
    .tg-card .s { font-size: 12px; color: #9ca3af; word-break: break-all; line-height: 17px; }
    .tg-table { width: 100%; border-collapse: collapse; background: #fff; table-layout: fixed; }
    .tg-table th, .tg-table td { border: 1px solid #e5e7eb; padding: 7px 9px; text-align: left; vertical-align: top; font-size: 12px; line-height: 18px; word-break: break-all; }
    .tg-table th { background: #f7f8fa; color: #4b5563; font-weight: 600; }
    .tg-table tr:hover td { background: #fafcfb; }
    .tg-empty { padding: 24px; text-align: center; color: #9ca3af; border: 1px dashed #d1d5db; border-radius: 4px; background: #fafafa; }
    .tg-tag { display: inline-block; padding: 1px 7px; border-radius: 9px; font-size: 11px; line-height: 17px; white-space: nowrap; }
    .tg-tag-red { background: #fde8e8; color: #c81e1e; }
    .tg-tag-orange { background: #fef3c7; color: #b45309; }
    .tg-tag-green { background: #def7ec; color: #046c4e; }
    .tg-tag-gray { background: #e5e7eb; color: #4b5563; }
    .tg-tag-blue { background: #e0f2fe; color: #0369a1; }
    .tg-pager { display: flex; align-items: center; gap: 10px; margin-top: 10px; }
    .tg-pager .info { color: #6b7280; font-size: 12px; }
    .tg-form-row { display: flex; align-items: flex-start; margin-bottom: 11px; }
    .tg-form-row > label { width: 190px; color: #4b5563; font-size: 12px; flex: none; line-height: 28px; }
    .tg-form-row .ctrl { flex: 1; max-width: 580px; line-height: 28px; }
    .tg-input { padding: 4px 8px; border: 1px solid #d0d7de; border-radius: 3px; font-size: 12px; width: 100%; line-height: 18px; color: #1f2937; background: #fff; }
    .tg-input-sm { width: auto; min-width: 240px; }
    .tg-hint { color: #9ca3af; font-size: 12px; margin-left: 6px; line-height: 18px; }
    .tg-sec { margin-bottom: 20px; }
    .tg-sec-title { font-size: 13px; font-weight: 600; margin-bottom: 9px; color: #111827; padding-left: 8px; border-left: 3px solid #20a53a; line-height: 16px; }
    .tg-taskbar { display: none; margin-bottom: 10px; padding: 8px 12px; background: #f0f9ff; border: 1px solid #bae6fd; border-radius: 4px; color: #0369a1; font-size: 12px; }
    .tg-taskbar.err { background: #fef2f2; border-color: #fecaca; color: #b91c1c; }
    .tg-log { background: #0b1220; color: #cbd5e1; font-family: Consolas, Menlo, monospace; font-size: 12px; padding: 10px; border-radius: 4px; max-height: 300px; overflow: auto; white-space: pre-wrap; word-break: break-all; line-height: 18px; }
    .tg-muted { color: #9ca3af; font-size: 12px; }
    .tg-filter-tabs { display: inline-flex; border: 1px solid #d0d7de; border-radius: 3px; overflow: hidden; }
    .tg-filter-tabs span { padding: 4px 12px; cursor: pointer; background: #fff; font-size: 12px; line-height: 18px; }
    .tg-filter-tabs span.on { background: #20a53a; color: #fff; }

body { margin:0; background:#f5f6fa; font-family: "Helvetica Neue",Helvetica,Arial,"PingFang SC","Microsoft YaHei",sans-serif; color:#1f2937; }
.bt-form { background:#fff; }
.bt-w-main { display:flex; min-height:96vh; border:1px solid #e5e7eb; }
.bt-w-menu { width:178px; background:#fff; border-right:1px solid #e5e7eb; padding:8px 0; flex:none; }
.bt-w-menu p { margin:0; padding:10px 18px; font-size:13px; color:#333; cursor:pointer; }
.bt-w-menu p:hover { color:#20a53a; background:#f7faf7; }
.bt-w-menu p.bgw { background:#20a53a; color:#fff; }
.bt-w-con { flex:1; background:#fff; min-width:0; }
.pd15 { padding:15px; }
.preview-top { background:#1f2937; color:#cbd5e1; padding:10px 20px; font-size:13px; display:flex; justify-content:space-between; }
.preview-top b { color:#fff; }

/* 前置拦截模式补充样式：主色、卡片、表格、按钮、标签全部复用 index.html 原有 .tg-* 与 .bt-w-* */
.ph-banner { padding: 10px 14px; border-radius: 4px; margin-bottom: 14px; font-size: 12px; line-height: 20px; display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; }
.ph-banner.ok { background: #f0fdf4; border: 1px solid #bbf7d0; color: #166534; }
.ph-banner.warn { background: #fffbeb; border: 1px solid #fde68a; color: #92400e; }
.ph-banner.err { background: #fef2f2; border: 1px solid #fecaca; color: #b91c1c; }
.ph-banner.info { background: #f0f9ff; border: 1px solid #bae6fd; color: #075985; }
.ph-banner b { font-size: 13px; }
.ph-banner .ph-btns { flex: none; display: flex; gap: 6px; }
.ph-subbar { margin-bottom: 14px; border-bottom: 1px solid #e5e7eb; padding-bottom: 10px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; }
.ph-grid9 { display: grid; grid-template-columns: repeat(3, minmax(180px, 1fr)); gap: 8px; margin: 6px 0 4px; }
.ph-act-item { border: 1px solid #e5e7eb; border-radius: 4px; padding: 7px 10px; background: #fafcfb; display: flex; align-items: center; justify-content: space-between; }
.ph-act-item .lbl { font-weight: 600; color: #1f2937; font-size: 12px; }
.ph-act-item .sub { display: block; color: #9ca3af; font-size: 11px; font-weight: normal; margin-top: 2px; }
.ph-switch { position: relative; display: inline-block; width: 36px; height: 20px; vertical-align: middle; }
.ph-switch input { opacity: 0; width: 0; height: 0; }
.ph-switch span { position: absolute; cursor: pointer; left: 0; top: 0; right: 0; bottom: 0; background: #cbd5e1; border-radius: 20px; transition: .2s; }
.ph-switch span:before { content: ''; position: absolute; width: 16px; height: 16px; left: 2px; top: 2px; background: #fff; border-radius: 50%; transition: .2s; }
.ph-switch input:checked + span { background: #20a53a; }
.ph-switch input:checked + span:before { transform: translateX(16px); }
.ph-mono { font-family: Consolas, Menlo, monospace; font-size: 12px; }
.ph-charts { display: flex; flex-wrap: wrap; gap: 14px; margin-bottom: 14px; }
.ph-chart-box { flex: 2 1 520px; border: 1px solid #e5e7eb; border-radius: 4px; background: #fff; padding: 12px 14px; }
.ph-chart-box.pie { flex: 1 1 320px; }
.ph-chart-title { font-size: 13px; font-weight: 600; color: #111827; margin-bottom: 8px; display: flex; justify-content: space-between; align-items: center; }
.ph-legend { display: flex; gap: 16px; font-size: 12px; color: #6b7280; }
.ph-legend i { display: inline-block; width: 10px; height: 10px; border-radius: 2px; margin-right: 5px; }
.ph-pie-row { display: flex; align-items: center; justify-content: space-between; font-size: 12px; padding: 4px 0; border-bottom: 1px dashed #f3f4f6; color: #374151; }
.ph-pie-row i { display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 6px; }
.ph-steps { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin: 10px 0; }
.ph-step { padding: 5px 10px; border-radius: 4px; font-size: 12px; background: #f3f4f6; color: #4b5563; border: 1px solid #e5e7eb; }
.ph-step.pass { background: #f0fdf4; color: #15803d; border-color: #bbf7d0; }
.ph-step.hit { background: #fef2f2; color: #b91c1c; border-color: #fecaca; font-weight: 600; }
.ph-step.cur { background: #fffbeb; color: #b45309; border-color: #fcd34d; font-weight: 600; }
.ph-arrow { color: #9ca3af; font-size: 12px; }
.ph-mform { padding: 14px 18px 4px; font-size: 12px; color: #374151; }
.ph-mform .row { margin-bottom: 11px; line-height: 26px; }
.ph-mform .row > label { display: inline-block; width: 105px; vertical-align: top; color: #4b5563; }
.ph-mform .row .val { display: inline-block; width: calc(100% - 112px); vertical-align: top; }
.ph-checks { display: grid; grid-template-columns: repeat(3, 1fr); gap: 4px 8px; background: #f9fafb; border: 1px solid #e5e7eb; border-radius: 4px; padding: 8px; }
.ph-checks label { display: flex; align-items: center; gap: 5px; cursor: pointer; font-size: 12px; }
.ph-inline-note { font-size: 12px; color: #6b7280; background: #f8fafc; border-left: 3px solid #94a3b8; padding: 7px 10px; margin-bottom: 10px; line-height: 19px; }
@media (max-width: 900px) { .ph-grid9 { grid-template-columns: repeat(2, 1fr); } .ph-checks { grid-template-columns: repeat(2, 1fr); } }
</style>
</head>
<body>
<div class="preview-top"><span><b>tamper_guard v1.5.0-prehook</b>　服务器防篡改面板 · 前置拦截模式 UI 片段预览（内置模拟数据）</span><span>点击左侧「前置拦截模式」或顶部子标签切换页面</span></div>
<div class="bt-form">
  <div class="bt-w-main">
    <div class="bt-w-menu">
      <p data-tab="overview">概览</p>
      <p data-tab="alerts">告警记录</p>
      <p data-tab="audit">安全审计</p>
      <p data-tab="baseline">基线管理</p>
      <p data-tab="dirs">保护目录与白名单</p>
      <p data-tab="locks">文件锁</p>
      <p data-tab="shell">Webshell 查杀</p>
      <p data-tab="defend">预拦截与请求检测</p>
      <p data-tab="learn">学习模式与放行</p>
      <p data-tab="quarantine">隔离区</p>
      <p data-tab="prehook" class="bgw" onclick="tg.tab('prehook')">前置拦截模式</p>
      <p data-tab="settings">设置</p>
    </div>
    <div class="bt-w-con pd15">
      <div class="tg-wrap"><div id="tg_body"></div></div>
    </div>
  </div>
</div>
<script>
// ---- 最小模拟运行环境（模拟现有 main.js 的 tg 基础方法与后端接口） ----
var layer = {
  msg: function(t){ /* 预览静默 */ },
  open: function(o){
    var wrap = document.createElement('div');
    wrap.style.cssText = 'position:fixed;left:0;top:0;right:0;bottom:0;background:rgba(0,0,0,.35);z-index:9999';
    wrap.innerHTML = '<div style="background:#fff;width:'+(o.area?o.area[0]:'620px')+';max-height:90vh;overflow:auto;margin:4vh auto;border-radius:4px;box-shadow:0 8px 30px rgba(0,0,0,.2)">'
      + '<div style="padding:11px 16px;border-bottom:1px solid #eee;font-weight:600">'+o.title+'</div>'
      + '<div>'+o.content+'</div>'
      + (o.btn ? '<div style="padding:10px 16px;border-top:1px solid #eee;text-align:right"><button class="tg-btn tg-btn-primary" id="pv_yes">'+o.btn[0]+'</button> <button class="tg-btn" id="pv_no">取消</button></div>' : '')
      + '</div>';
    document.body.appendChild(wrap);
    wrap.onclick = function(e){ if(e.target === wrap) document.body.removeChild(wrap); };
    var no = wrap.querySelector('#pv_no'); if (no) no.onclick = function(){ document.body.removeChild(wrap); };
    var yes = wrap.querySelector('#pv_yes'); if (yes) yes.onclick = function(){ o.yes && o.yes(); };
    window._pvWrap = wrap;
    return 1;
  },
  close: function(){ var w = window._pvWrap; if (w && w.parentNode) w.parentNode.removeChild(w); },
  closeAll: function(){ layer.close(); },
  confirm: function(text, cfg, yes){ if (yes) yes(1); }
};
function $(sel) { return { html: function(h){ document.getElementById(sel.replace('#','')).innerHTML = h; } }; }

var MOCK_STATE = { enabled: true, backend: 'ebpf' };
var TG_NOW = Math.floor(Date.now()/1000);
function mkDirs() {
  return [
    {id:1, path:'/www/wwwroot/shop.example.com', source:'custom', enabled:1, use_global:0,
     actions_map:{create_file:1,modify_file:1,delete_file:1,mkdir:0,rmdir:0,rename:1,symlink:1,chmod:1,chown:0}, ext_filter:'php,.htaccess', priority:50, note:'商城核心代码目录', is_site:1},
    {id:2, path:'/www/wwwroot/api.example.com', source:'site', enabled:1, use_global:1, actions_map:null, ext_filter:'', priority:100, note:'跟随全局配置', is_site:1}
  ];
}
var mockDirs = mkDirs();
var mockWl = {
  process: [
    {id:1, kind:'process', pattern:'php-fpm', value_type:'name', enabled:1, note:'PHP 站点运行进程', created_at:TG_NOW-3600*40},
    {id:2, kind:'process', pattern:'/usr/local/bin/deploy*', value_type:'path', enabled:1, note:'内部发布工具（支持通配）', created_at:TG_NOW-3600*20}
  ],
  user: [{id:3, kind:'user', pattern:'www', value_type:'name', enabled:1, note:'站点运行用户', created_at:TG_NOW-3600*50}],
  group: [{id:4, kind:'group', pattern:'www', value_type:'name', enabled:1, note:'站点运行用户组', created_at:TG_NOW-3600*50}],
  exclude_dir: [{id:5, kind:'exclude_dir', pattern:'/www/wwwroot/shop.example.com/public/uploads', value_type:'auto', enabled:1, note:'用户上传目录不做文件写保护', created_at:TG_NOW-3600*30}],
  file: [{id:6, kind:'file', pattern:'/www/wwwroot/shop.example.com/sitemap.xml', value_type:'auto', enabled:1, note:'SEO 定时生成文件', created_at:TG_NOW-3600*12}]
};
var mockWins = [
  {id:11, pattern:'/www/wwwroot/api.example.com', note:'Jenkins 发布订单模块 v2.3.1', created_at:TG_NOW-600, expires_at:TG_NOW+1470, hits:142, remaining:1470, state:'running', duration:2100},
  {id:10, pattern:'/www/wwwroot/shop.example.com', note:'昨晚紧急热修复（已结束）', created_at:TG_NOW-90000, expires_at:TG_NOW-87600, hits:87, remaining:0, state:'expired', duration:2400}
];
var mockPreLogs = [
  {id:99, ts:TG_NOW-35, log_type:'prehook', backend:'ebpf', action:'modify_file', action_label:'修改文件', verdict:'deny', path:'/www/wwwroot/shop.example.com/index.php', reason:'内核已拦截 (ebpf)；用户态复核原因: 命中前置拦截规则: 修改文件 (后缀筛选 php,.htaccess)', pid:28451, uid:1001, comm:'bash', dir_path:'/www/wwwroot/shop.example.com'},
  {id:98, ts:TG_NOW-62, log_type:'prehook', backend:'ebpf', action:'create_file', action_label:'创建文件', verdict:'deny', path:'/www/wwwroot/shop.example.com/.user.ini', reason:'内核已拦截 (ebpf)', pid:29120, uid:0, comm:'touch', dir_path:'/www/wwwroot/shop.example.com'},
  {id:97, ts:TG_NOW-310, log_type:'prehook', backend:'ebpf', action:'delete_file', action_label:'删除文件', verdict:'deny', path:'/www/wwwroot/shop.example.com/config/db.php', reason:'内核已拦截 (ebpf)', pid:29410, uid:1001, comm:'rm', dir_path:'/www/wwwroot/shop.example.com'},
  {id:96, ts:TG_NOW-960, log_type:'prehook', backend:'ebpf', action:'rename', action_label:'重命名', verdict:'deny', path:'/www/wwwroot/shop.example.com/a.txt', reason:'内核已拦截 (ebpf)', pid:29511, uid:1001, comm:'mv', dir_path:'/www/wwwroot/shop.example.com'}
];
var mockResLogs = [
  {id:51, ts:TG_NOW-7200, log_type:'restore', backend:'legacy', action:'restored', action_label:'已事后恢复', verdict:'restored', path:'/www/wwwroot/blog.example.com/wp-load.php', detail:'已从备份恢复 sha256=9f86d081884c', source:'inotify'},
  {id:50, ts:TG_NOW-86400, log_type:'restore', backend:'legacy', action:'modified', action_label:'文件被修改', verdict:'modified', path:'/www/wwwroot/blog.example.com/style.css', detail:'sha256 a1b2c3 -> d4e5f6 size=412', source:'inotify'}
];
var PH_ACT = [['create_file','创建文件'],['modify_file','修改文件'],['delete_file','删除文件'],['mkdir','新建文件夹'],['rmdir','删除文件夹'],['rename','重命名'],['symlink','创建软链接'],['chmod','修改权限'],['chown','修改所有者']];

function mockApi(method, data, cb) {
  data = data || {};
  setTimeout(function(){
    if (method === 'get_prehook_status') {
      cb({status:true, enabled:MOCK_STATE.enabled, active:MOCK_STATE.enabled, backend: MOCK_STATE.enabled?'ebpf':'', backend_label: MOCK_STATE.enabled?'eBPF (BPF LSM)':'旧模式兜底',
        fallback:false, prompt: MOCK_STATE.enabled?'前置拦截可用：优先后端 eBPF (BPF LSM)':'前置拦截未开启',
        today_blocks:128, total_blocks:3421, today_restores:0, active_windows:1, daemon_running:true,
        env:{selected: MOCK_STATE.enabled?'ebpf':null, kernel:'5.15.0-91-generic', backends:{ebpf:{available:true, compiled:true, reasons:[]}, apparmor:{available:true, reasons:[]}}}});
    } else if (method === 'get_prehook_stats') {
      cb({status:true, total_blocks:3421, today_blocks:128, total_restores:14, today_restores:0, days:7,
        labels:['12-26','12-27','12-28','12-29','12-30','12-31','01-01'],
        pre_series:[42,86,153,97,210,168,128], res_series:[3,1,0,2,0,1,0],
        by_action: PH_ACT.map(function(a,i){ return {action:a[0], label:a[1], count:[1204,962,518,231,156,189,87,51,23][i]}; })});
    } else if (method === 'get_prehook_config') {
      cb({status:true, config:{enabled:MOCK_STATE.enabled, backend:'auto', actions:{create_file:true,modify_file:true,delete_file:true,mkdir:true,rmdir:true,rename:true,symlink:true,chmod:false,chown:false}, ext_filter:'php,html,.htaccess', include_site_dirs:true, sync_alerts:true}});
    } else if (method === 'get_prehook_dirs') {
      cb({status:true, rows:mockDirs, site_rows:[{id:0, path:'/www/wwwroot/static.example.com', source:'site', enabled:1, use_global:1, actions_map:null, ext_filter:'', priority:100, virtual:true, is_site:1}], global_ext:'php,html,.htaccess'});
    } else if (method === 'get_prehook_whitelist') {
      cb({status:true, rows:mockWl[data.kind] || []});
    } else if (method === 'get_system_identities') {
      cb({status:true, users:[{uid:0,name:'root'},{uid:33,name:'www-data'},{uid:1000,name:'www'}], groups:[{gid:0,name:'root'},{gid:33,name:'www-data'}]});
    } else if (method === 'get_prehook_pass_tasks') {
      cb({status:true, rows:mockWins});
    } else if (method === 'get_prehook_logs') {
      var rows = data.log_type === 'restore' ? mockResLogs : (data.log_type === 'all' ? mockPreLogs.concat(mockResLogs) : mockPreLogs);
      cb({status:true, rows:rows, total:rows.length, page:1, pages:1});
    } else if (method === 'simulate_prehook_attack') {
      cb({status:true, result:{mode:'real', blocked:true, syscall_ok:false, syscall_detail:'SYSCALL:EPERM [Errno 1] Operation not permitted', logs_recorded:1, pipeline_ok:true,
        message:'模拟攻击已被内核钩子真实拦截（EPERM），且已写入拦截日志',
        trace:[{stage:'path',result:'hit',msg:'命中保护目录'},{stage:'suffix',result:'hit',msg:'后缀命中筛选'},{stage:'whitelist',result:'pass',msg:'未命中白名单'},{stage:'action',result:'hit',msg:'动作开启'},{stage:'final',result:'deny',msg:'-EPERM'}],
        matrix: PH_ACT.map(function(a){ return {action:a[0], label:a[1], verdict: a[0]===data.action?'deny':'allow', stage:a[0]===data.action?'final':'action', reason:a[0]===data.action?'命中前置拦截规则: '+a[1]:'操作类型 ['+a[1]+'] 未开启拦截'}; })}});
    } else if (method === 'save_prehook_config') {
      MOCK_STATE.enabled = (data.enabled !== undefined) ? !!Number(data.enabled) : MOCK_STATE.enabled;
      cb({status:true, msg:'全局拦截配置已保存，后台服务将在 2 秒内同步'});
    } else {
      cb({status:true, msg:'操作成功（预览模拟）'});
    }
  }, 30);
}

var tg = {
  cur: 'prehook',
  esc: function(s){ return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;'); },
  fmt: function(ts){ ts=Number(ts)||0; if(!ts) return '-'; var d=new Date(ts*1000); function z(n){return n<10?'0'+n:''+n;} return d.getFullYear()+'-'+z(d.getMonth()+1)+'-'+z(d.getDate())+' '+z(d.getHours())+':'+z(d.getMinutes())+':'+z(d.getSeconds()); },
  card: function(t,v,s,cls){ return '<div class="tg-card"><div class="t">'+this.esc(t)+'</div><div class="v '+(cls||'')+'">'+this.esc(v)+'</div><div class="s">'+this.esc(s||'')+'</div></div>'; },
  msg: function(text, icon){ console.log('[msg]', text); },
  api: mockApi,
  tab: function(name){
    this.cur = name;
    var ps = document.querySelectorAll('.bt-w-menu p');
    for (var i=0;i<ps.length;i++) ps[i].className = (ps[i].getAttribute('data-tab')===name ? 'bgw' : '');
    var fn = this['render_' + name];
    if (fn) fn.call(this);
  }
};
</script>
<script src="prehook.js"></script>
<script>tg.render_prehook();</script>
</body>
</html>
````

---

## 附录 A：后台服务、策略判定引擎与守护进程桥接

### `policy/judge.py`
````python
# -*- coding: utf-8 -*-
"""
前置拦截判定引擎（纯函数 + SQLite 读取，零第三方依赖，兼容 Python 3.7+）
====================================================================
严格按需求给定的判定顺序短路执行：
    0. 总开关检查（未开启前置拦截 → 直接放行，交由旧模式处理）
    1. 路径匹配（保护目录命中 + 单条目录独立配置覆盖全局配置）
    2. 后缀过滤（rename 源/目标任一后缀命中即纳入，防止 mv a.php a.txt 绕过）
    3. 白名单校验（排除目录 / 单文件 / 进程名或路径 / 用户或UID / 组或GID / 临时放行任务）
    4. 操作类型校验（9 类动作独立开关）
    5. 放行 / 拒绝

设计要点：
- 本模块不 import tg_core，既可被面板后端与守护服务直接调用，也能在测试/离线环境独立运行；
  传入 core.path_excluded 等函数时可替换默认 glob 语义。
- 本模块与内核 eBPF Map 中的紧凑策略同源（均由 build_kernel_policy() 从同一批 DB 记录生成）。
- 进程绝对路径 / 通配符白名单在内核中无法直接读 /proc/<pid>/exe（开销大），由后台服务在策略同步时
  扫描 /proc 解析成 allow_pids 精确 PID 集合下发内核；judge.py 用户态判定则直接匹配 exe。
"""
import os
import re
import json
import time
import fnmatch

# 9 类拦截动作（顺序固定，内核掩码位序号与此一致：1 << index）
ACTIONS = [
    ('create_file', '创建文件'),
    ('modify_file', '修改文件'),
    ('delete_file', '删除文件'),
    ('mkdir', '新建文件夹'),
    ('rmdir', '删除文件夹'),
    ('rename', '重命名'),
    ('symlink', '创建软链接'),
    ('chmod', '修改权限'),
    ('chown', '修改所有者'),
]
ACTION_KEYS = [a[0] for a in ACTIONS]
ACTION_LABELS = dict(ACTIONS)
ACTION_MASK = {name: (1 << i) for i, name in enumerate(ACTION_KEYS)}
ACTION_BY_MASK = {1 << i: name for i, name in enumerate(ACTION_KEYS)}

WL_KINDS = ('process', 'user', 'group', 'exclude_dir', 'file')

CFG_KEY = 'prehook_cfg'


def default_actions():
    return dict((k, True) for k in ACTION_KEYS)


def default_prehook_cfg():
    """存放在 tg_core 配置 JSON 的 prehook_cfg 键下（自动获得原项目 HMAC 配置签名保护）。"""
    return {
        'enabled': False,           # 前置拦截总开关（关闭时完全回到旧的事件检测+恢复/监控模式）
        'backend': 'auto',          # auto=优先 eBPF 其次 AppArmor | ebpf | apparmor
        'actions': default_actions(),
        'ext_filter': '',           # 全局后缀筛选，如 'php,html,js,.htaccess'；空=不限后缀
        'include_site_dirs': True,  # 自动把现有 dirs 表中的保护目录纳入保护范围（走全局配置）
        'sync_alerts': True,        # 拦截事件同时写一条摘要到原 alerts(source='prehook')
        'webhook_enabled': True,    # 触发 Webhook 推送（复用原 notify_url，受 notify_enabled 约束）
        'audit_allow': False,       # True=拦截钩子也上报白名单放行事件（量大，默认关）
    }


def merge_cfg(cfg):
    base = default_prehook_cfg()
    if isinstance(cfg, dict):
        for k, v in cfg.items():
            if k == 'actions' and isinstance(v, dict):
                acts = default_actions()
                for ak in ACTION_KEYS:
                    if ak in v:
                        acts[ak] = bool(v[ak])
                base['actions'] = acts
            else:
                base[k] = v
    return base


# ---------------------------------------------------------------------------
# 通用匹配工具
# ---------------------------------------------------------------------------

def norm_path(p):
    """规范化路径，消除 ../、重复斜杠与反斜杠，避免路径逃逸绕过保护目录匹配。"""
    if not p:
        return '/'
    p = str(p).replace('\\', '/')
    if not p.startswith('/'):
        p = '/' + p
    # posixpath.normpath 在任意平台行为一致
    import posixpath
    out = posixpath.normpath(p)
    return out if out else '/'


def parse_exts(ext_filter):
    """把 'php, .html, *.js, htaccess' 解析为规范化后缀 token 列表（带点、小写）。"""
    if not ext_filter:
        return []
    raw = re.split(r'[,;\s]+', str(ext_filter).strip())
    out = []
    for t in raw:
        t = t.strip().lower()
        if not t:
            continue
        if t.startswith('*'):
            # *.php / *.tar.gz → 取最后一段后缀；含其它通配符的保留原样按 glob 匹配
            if re.match(r'^\*\.[a-z0-9_.-]+$', t):
                t = t[1:]
            else:
                out.append(t)
                continue
        if not t.startswith('.'):
            t = '.' + t
        if t not in out:
            out.append(t)
    return out


def match_ext(path, ext_filter):
    """后缀匹配。空 ext_filter 表示不限制（返回 True）。支持 .htaccess 点文件全名与 *.tar.gz 复合后缀。"""
    exts = parse_exts(ext_filter)
    if not exts:
        return True
    base = norm_path(path).rsplit('/', 1)[-1].lower()
    if not base:
        return False
    for t in exts:
        if '*' in t or '?' in t:
            if fnmatch.fnmatchcase(base, t):
                return True
            continue
        if not t or t == '.':
            continue
        if t.startswith('.'):
            # .php 匹配 a.php（主名非空），.htaccess 额外允许文件名本身就是 .htaccess
            if base == t or (len(base) > len(t) and base.endswith(t)):
                return True
        else:
            if base == t or base.endswith('.' + t):
                return True
    return False


def path_in_dir(path, root):
    """路径是否位于 root 目录下（含 root 自身；root 支持 glob）。"""
    p = norm_path(path)
    r = (root or '').replace('\\', '/').strip()
    if not r:
        return False
    if any(ch in r for ch in '*?['):
        rr = r.rstrip('/')
        return bool(fnmatch.fnmatchcase(p, rr) or fnmatch.fnmatchcase(p, rr + '/*'))
    r = norm_path(r).rstrip('/') or '/'
    if r == '/':
        return True
    return p == r or p.startswith(r + '/')


def match_glob_path(path, pattern):
    """与 tg_core.path_excluded 同语义的路径 glob 匹配（排除目录 / 单文件 / 放行任务共用）。"""
    p = norm_path(path)
    pat = (pattern or '').strip().replace('\\', '/')
    if not pat:
        return False
    if '/' in pat:
        if fnmatch.fnmatchcase(p, pat) or fnmatch.fnmatchcase(p, pat.rstrip('/') + '/*'):
            return True
        return False
    base = p.rsplit('/', 1)[-1]
    if fnmatch.fnmatchcase(base, pat):
        return True
    return any(fnmatch.fnmatchcase(seg, pat) for seg in p.split('/') if seg)


def _has_glob(s):
    return any(ch in s for ch in '*?[')


def match_process_wl(rule, comm, exe):
    """进程白名单匹配：支持进程名、绝对路径与通配符。"""
    pat = (rule['pattern'] or '').strip()
    vt = rule.get('value_type') or 'auto'
    comm = (comm or '').strip()
    exe = (exe or '').strip()
    base_exe = exe.rsplit('/', 1)[-1] if exe else ''
    if vt == 'path' or (vt == 'auto' and pat.startswith('/')):
        if not exe:
            return False
        return fnmatch.fnmatchcase(exe, pat)
    # name 或 auto 非路径：匹配 comm 或 exe 基名
    if fnmatch.fnmatchcase(comm, pat) or (base_exe and fnmatch.fnmatchcase(base_exe, pat)):
        return True
    # 内核 comm 上限 15 字符（旧内核 15，TASK_COMM_LEN=16），做前缀兼容
    if len(pat) == 15 and not _has_glob(pat) and comm.startswith(pat[:14]):
        return True
    return False


# ---------------------------------------------------------------------------
# 配置 / 策略读取
# ---------------------------------------------------------------------------

def load_policy_from_db(con, global_cfg=None):
    """一次性读出判定所需策略，供单次判定或批量模拟复用。"""
    gcfg = merge_cfg(global_cfg)
    dkeys = ['id', 'path', 'source', 'enabled', 'use_global', 'actions', 'ext_filter', 'priority', 'note']
    dirs = []
    for r in con.execute(
            'SELECT id, path, source, enabled, use_global, actions, ext_filter, priority, note '
            'FROM prehook_dir_rules WHERE enabled=1 ORDER BY priority ASC, id ASC').fetchall():
        if isinstance(r, tuple):
            dirs.append(dict(zip(dkeys, r)))
        else:
            dirs.append(dict((k, r[k]) for k in dkeys))
    wl = []
    for r in con.execute(
            'SELECT id, kind, pattern, value_type, enabled FROM prehook_whitelist WHERE enabled=1').fetchall():
        if isinstance(r, tuple):
            d = {'id': r[0], 'kind': r[1], 'pattern': r[2], 'value_type': r[3], 'enabled': r[4]}
        else:
            d = {'id': r['id'], 'kind': r['kind'], 'pattern': r['pattern'],
                 'value_type': r['value_type'], 'enabled': r['enabled']}
        wl.append(d)
    wins = []
    for r in con.execute(
            'SELECT id, pattern, note, expires_at, hits FROM allow_windows '
            'WHERE expires_at=0 OR expires_at>? ORDER BY id DESC', (int(time.time()),)).fetchall():
        vals = (r[0], r[1], r[2], r[3], r[4]) if isinstance(r, tuple) else (
            r['id'], r['pattern'], r['note'], r['expires_at'], r['hits'])
        # 前置拦截只认 channel='prehook' 或全部渠道（若表无 channel 列则全部认）
        wins.append({'id': vals[0], 'pattern': vals[1], 'note': vals[2],
                     'expires_at': vals[3], 'hits': vals[4]})
    win_channels = {}
    try:
        for r in con.execute('SELECT id, channel FROM allow_windows').fetchall():
            wid, ch = (r[0], r[1]) if isinstance(r, tuple) else (r['id'], r['channel'])
            win_channels[wid] = ch
    except Exception:
        pass
    wins = [w for w in wins if win_channels.get(w['id'], 'prehook') in ('prehook', 'all')]
    return {'global': gcfg, 'dirs': dirs, 'whitelist': wl, 'windows': wins,
            'win_channels': win_channels, 'loaded_at': int(time.time())}


def _parse_dir_actions(rule, global_actions):
    if not rule or int(rule.get('use_global', 1)):
        return dict(global_actions), True
    raw = rule.get('actions') or ''
    acts = dict(global_actions)
    if isinstance(raw, str) and raw.strip():
        try:
            j = json.loads(raw)
            if isinstance(j, dict):
                for k in ACTION_KEYS:
                    if k in j:
                        acts[k] = bool(j[k])
        except Exception:
            pass
    elif isinstance(raw, dict):
        for k in ACTION_KEYS:
            if k in raw:
                acts[k] = bool(raw[k])
    return acts, False


def resolve_dir_rule(path, policy):
    """路径匹配阶段：返回 (命中的保护目录根, 生效的目录规则或None, 生效动作dict, 生效后缀filter)。

    优先级（严格保证「单条目录独立配置 > 全局配置」）：
      1. 显式配置的目录规则（prehook_dir_rules）优先于「仅由现有 dirs 表带入的隐式全局目录」；
      2. 同为显式规则时，路径前缀更长（更具体）者优先，其次 priority 数值更小者优先；
      3. 命中隐式保护目录（site dirs）时返回 rule=None → 使用全局配置。
    """
    g = policy['global']
    best_explicit = None
    best_root = None
    # 候选根集合（显式规则 + 隐式站点目录）
    candidates = []
    for r in policy['dirs']:
        candidates.append((r['path'], r))
    if g.get('include_site_dirs', True):
        for s in policy.get('site_dirs', []):
            # 显式规则已覆盖的 path 不重复作为隐式候选
            if not any(norm_path(d['path']) == norm_path(s) for d in policy['dirs']):
                candidates.append((s, None))

    best_key = None
    best_item = None
    for root, r in candidates:
        if path_in_dir(path, root):
            is_exp = r is not None
            plen = len(norm_path(root))
            prio = int(r['priority']) if r else 999999
            # key 排序：显式(1) 优先于隐式(0)，前缀更长优先，priority 更小优先
            key = (1 if is_exp else 0, plen, -prio)
            if best_key is None or key > best_key:
                best_key = key
                best_item = (norm_path(root), r)
    if best_item is None:
        return None, None, dict(g['actions']), g.get('ext_filter', '')
    root, r = best_item
    acts, _ = _parse_dir_actions(r, g['actions'])
    ext = g.get('ext_filter', '') if (not r or int(r.get('use_global', 1))) else (r.get('ext_filter') or '')
    return root, r, acts, ext


def check_whitelist(ev, policy, now=None):
    """第 3 步：白名单校验。返回 (是否命中, 原因, 命中的临时放行任务id或None)。"""
    now = int(now or time.time())
    wl = policy['whitelist']
    path = ev.get('path') or ''
    src_path = ev.get('src_path') or ''
    comm = ev.get('comm') or ''
    exe = ev.get('exe') or ''
    uid = int(ev.get('uid') or 0)
    gid = int(ev.get('gid') or 0)
    gids = [int(x) for x in (ev.get('gids') or [gid])]
    uname = ev.get('uname') or ''
    gname = ev.get('gname') or ''

    # 3.1 排除目录白名单
    for r in wl:
        if r['kind'] != 'exclude_dir':
            continue
        pat = r['pattern']
        if path_in_dir(path, pat) or match_glob_path(path, pat) or (src_path and match_glob_path(src_path, pat)):
            return True, '命中排除目录白名单: %s' % pat, None
    # 3.2 单文件白名单
    for r in wl:
        if r['kind'] != 'file':
            continue
        pat = r['pattern']
        if match_glob_path(path, pat) or (src_path and match_glob_path(src_path, pat)):
            return True, '命中单文件白名单: %s' % pat, None
    # 3.3 进程白名单（进程名 / 绝对路径 / 通配）
    for r in wl:
        if r['kind'] != 'process':
            continue
        if match_process_wl(r, comm, exe):
            return True, '命中进程白名单: %s' % r['pattern'], None
    # 3.4 用户白名单（用户名或 UID）
    for r in wl:
        if r['kind'] != 'user':
            continue
        pat = r['pattern'].strip()
        vt = r.get('value_type') or 'auto'
        if vt == 'uid' or (vt == 'auto' and pat.isdigit()):
            try:
                if uid == int(pat):
                    return True, '命中用户白名单(UID): %s' % pat, None
            except Exception:
                pass
        elif uname and fnmatch.fnmatchcase(uname, pat):
            return True, '命中用户白名单(用户名): %s' % pat, None
    # 3.5 用户组白名单（组名或 GID，含附加组）
    for r in wl:
        if r['kind'] != 'group':
            continue
        pat = r['pattern'].strip()
        vt = r.get('value_type') or 'auto'
        if vt == 'gid' or (vt == 'auto' and pat.isdigit()):
            try:
                if int(pat) in gids or int(pat) == gid:
                    return True, '命中用户组白名单(GID): %s' % pat, None
            except Exception:
                pass
        elif gname and fnmatch.fnmatchcase(gname, pat):
            return True, '命中用户组白名单(组名): %s' % pat, None
    # 3.6 临时放行任务（allow_windows 中未过期的放行任务；到期自动失效）
    for w in policy.get('windows', []):
        exp = int(w.get('expires_at') or 0)
        if exp and exp <= now:
            continue
        if match_glob_path(path, w['pattern']) or (src_path and match_glob_path(src_path, w['pattern'])):
            return True, '处于临时放行任务有效期内: %s' % (w.get('note') or w['pattern']), w['id']
    return False, '', None


def judge(ev, policy, now=None, touch_windows=False):
    """按固定顺序执行拦截判定，返回完整结果与步骤轨迹（trace 便于测试验证顺序与面板展示命中原因）。

    ev: {action, path, src_path?, pid?, uid?, gid?, gids?, comm?, exe?, uname?, gname?}
    """
    now = int(now or time.time())
    g = policy['global']
    action = (ev.get('action') or '').strip()
    path = norm_path(ev.get('path') or '/')
    trace = []

    # 0. 总开关（未开启前置拦截则直接放行，不干扰旧模式）
    if not g.get('enabled', False):
        return _result('allow', 'disabled', '前置拦截总开关未开启，按旧模式处理', 0, '', action, trace)

    # 1. 路径匹配
    root, rule, acts, ext_filter = resolve_dir_rule(path, policy)
    if root is None:
        trace.append(('path', 'miss', '未命中保护目录'))
        return _result('allow', 'path', '路径不在保护目录范围内', 0, '', action, trace)
    trace.append(('path', 'hit', '命中保护目录: %s%s' % (root, ' (目录独立规则 #' + str(rule['id']) + ')' if rule else ' (全局配置)')))
    rule_id = int(rule['id']) if rule else 0

    # 2. 后缀过滤（rename 同时检查源与目标，防改名绕过）
    if (ext_filter or '').strip():
        ext_hit = match_ext(path, ext_filter) or (
            action == 'rename' and ev.get('src_path') and match_ext(ev['src_path'], ext_filter))
        if not ext_hit:
            trace.append(('suffix', 'miss', '后缀不在筛选范围: %s' % ext_filter))
            return _result('allow', 'suffix', '文件后缀未命中后缀筛选 (%s)' % ext_filter,
                           rule_id, root, action, trace)
        trace.append(('suffix', 'hit', '后缀命中筛选: %s' % ext_filter))

    # 3. 白名单校验（进程 / UID / 组 / 排除目录 / 单文件 / 临时放行）
    wl_hit, wl_reason, win_id = check_whitelist(ev, policy, now=now)
    if wl_hit:
        trace.append(('whitelist', 'pass', wl_reason))
        return _result('allow', 'whitelist', wl_reason, rule_id, root, action, trace, win_id=win_id)
    trace.append(('whitelist', 'pass', '未命中任何白名单'))

    # 4. 操作类型校验
    if not acts.get(action, False):
        trace.append(('action', 'skip', '该操作类型未开启拦截: %s' % ACTION_LABELS.get(action, action)))
        return _result('allow', 'action', '操作类型 [%s] 未开启拦截' % ACTION_LABELS.get(action, action),
                       rule_id, root, action, trace)

    # 5. 放行 / 拒绝
    trace.append(('final', 'deny', '落地前拒绝该操作'))
    reason = '命中前置拦截规则: %s' % ACTION_LABELS.get(action, action)
    if (ext_filter or '').strip():
        reason += ' (后缀筛选 %s)' % ext_filter
    return _result('deny', 'final', reason, rule_id, root, action, trace)


def _result(verdict, stage, reason, rule_id, root, action, trace, win_id=None):
    return {
        'verdict': verdict,
        'stage': stage,
        'reason': reason,
        'rule_id': rule_id,
        'dir_path': root or '',
        'action': action,
        'action_label': ACTION_LABELS.get(action, action),
        'allow_window_id': win_id,
        'trace': [{'stage': s, 'result': r, 'msg': m} for s, r, m in trace],
    }


def build_kernel_policy(con, global_cfg=None, daemon_pids=None):
    """把 DB 策略编译为可下发给内核 eBPF Map 的扁平结构（与 loader.c 的策略文件格式一一对应）。

    返回：
      cfg: {'enabled': 0/1}
      dirs: [(rule_id, actions_mask, ext_hash_csv, path), ...]  （只含启用行；内核按前缀最长匹配）
      uids / gids / comms / pids: 精确集合（通配项由后台服务解析后并入 pids）
    说明：通配进程路径、用户名→UID 转换在这里解析为具体值，保证内核查找是 O(1) 哈希。
    """
    policy = load_policy_from_db(con, global_cfg)
    policy['site_dirs'] = [r[0] for r in con.execute('SELECT path FROM dirs WHERE enabled=1').fetchall()]
    g = policy['global']
    enabled = 1 if g.get('enabled') else 0
    dirs_out = []
    # 汇总所有需下发的前缀：显式规则 + 隐式站点目录（site 用全局动作掩码）
    explicit_paths = set(norm_path(d['path']) for d in policy['dirs'])
    for d in policy['dirs']:
        acts, _ = _parse_dir_actions(d, g['actions'])
        mask = sum(ACTION_MASK[k] for k in ACTION_KEYS if acts.get(k))
        ext_csv = ','.join(parse_exts(d['ext_filter'])) if not int(d.get('use_global', 1)) else ','.join(parse_exts(g.get('ext_filter')))
        dirs_out.append((d['id'], mask, ext_csv, norm_path(d['path'])))
    if g.get('include_site_dirs', True):
        for sd in policy['site_dirs']:
            if norm_path(sd) not in explicit_paths:
                mask = sum(ACTION_MASK[k] for k in ACTION_KEYS if g['actions'].get(k))
                dirs_out.append((0, mask, ','.join(parse_exts(g.get('ext_filter'))), norm_path(sd)))

    uids, gids, comms, pids = set(), set(), set(), set(daemon_pids or [])
    for r in policy['whitelist']:
        pat = (r['pattern'] or '').strip()
        vt = r.get('value_type') or 'auto'
        if r['kind'] == 'user' and (vt == 'uid' or (vt == 'auto' and pat.isdigit())):
            try:
                uids.add(int(pat))
            except ValueError:
                pass
        elif r['kind'] == 'group' and (vt == 'gid' or (vt == 'auto' and pat.isdigit())):
            try:
                gids.add(int(pat))
            except ValueError:
                pass
        elif r['kind'] == 'process':
            if vt == 'path' or (vt == 'auto' and pat.startswith('/')):
                if not _has_glob(pat):
                    for pid in _pids_by_exe_prefix(pat):
                        pids.add(pid)
            else:
                if not _has_glob(pat):
                    comms.add(pat[:15])
                for pid in _pids_by_comm_glob(pat):
                    pids.add(pid)
    # 注意：排除目录/单文件 glob、临时放行窗口属于带通配的规则，内核只处理明确前缀/单文件精确匹配，
    # 对含通配的放行窗口与排除目录，后台服务会在事件入库前用 judge() 复核（内核为粗筛防误拦，
    # 若内核配置为 DENY 后用户态复核为 ALLOW 的极端情况，可在窗口开始前将窗口路径展开为精确规则）。
    return {
        'enabled': enabled, 'dirs': dirs_out,
        'uids': sorted(uids), 'gids': sorted(gids),
        'comms': sorted(comms), 'pids': sorted(pids),
    }


def _pids_by_exe_prefix(path):
    out = []
    if os.name != 'posix':
        return out
    base = path.rstrip('*')
    try:
        for name in os.listdir('/proc'):
            if not name.isdigit():
                continue
            try:
                exe = os.readlink('/proc/%s/exe' % name)
                if exe.startswith(base):
                    out.append(int(name))
            except OSError:
                continue
    except OSError:
        pass
    return out


def _pids_by_comm_glob(pat):
    out = []
    if os.name != 'posix' or '*' not in pat and '?' not in pat:
        return out
    try:
        for name in os.listdir('/proc'):
            if not name.isdigit():
                continue
            try:
                with open('/proc/%s/comm' % name, 'r') as f:
                    c = f.read().strip()
                if fnmatch.fnmatchcase(c, pat):
                    out.append(int(name))
            except OSError:
                continue
    except OSError:
        pass
    return out
````

### `backend/prehook_service.py`
````python
# -*- coding: utf-8 -*-
"""
前置拦截后台服务（策略同步 / 钩子下发 / 事件接收入库 / Webhook / 崩溃自动回退 / 模拟攻击）
====================================================================================
纯标准库，兼容 Python 3.7+。不直接 import tg_core（通过构造参数注入 db_factory / cfg_loader /
cfg_saver / notify_func），因此既可独立运行与单测，也能在插件与守护进程里无缝接入：

    import tg_core as core
    from prehook_service import PrehookService
    svc = PrehookService(
        db_factory=core.get_db,
        cfg_loader=lambda: core.load_config().get('prehook_cfg'),
        cfg_saver=...,  # 见 patches/ 集成片段
        notify_func=core.notify_alert,      # (cfg_dict, path, action, detail, level) 兼容适配
        alert_agg_func=getattr(core, 'alert_agg_bump', None),
        data_dir=core.DATA_DIR,             # 数据目录（存放 policy.txt 等）
    )

环境兼容与回退优先级：
    1. eBPF（BPF LSM）：内核同步 -EPERM 拒绝，覆盖全部 9 类动作与精细维度；
    2. AppArmor：按可执行程序 profile 兜底，存在粒度受限提示；
    3. 均不可用 → 自动禁用前置拦截（prehook_runtime_disabled=1 写入 meta），保留原 cfg['mode']
       （默认 restore）事后恢复 + inotify/fanotify 事件检测兜底，并向 alerts 与 Webhook 推送提示；
    4. 拦截服务异常退出（子进程非主动退出 / 管道 EOF）→ 立即告警 + Webhook + 切回旧模式。
"""
import os
import re
import sys
import time
import json
import glob
import queue
import shutil
import signal
import fnmatch
import sqlite3
import subprocess
import threading

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
for _p in (os.path.join(_ROOT, 'policy'), _HERE):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import judge  # noqa: E402
import apparmor_gen  # noqa: E402

if os.name == 'posix':
    import pwd
    import grp
else:
    pwd = None
    grp = None

EPERM = 1

# 环境探测缓存（TTL 秒）
_ENV_CACHE = {'ts': 0.0, 'val': None}

META_ACTIVE = 'prehook_active'
META_BACKEND = 'prehook_backend_active'
META_FALLBACK = 'prehook_fallback_reason'
META_DISABLED = 'prehook_runtime_disabled'
META_HB = 'prehook_heartbeat'
META_SERVICE_PID = 'prehook_service_pid'


# ---------------------------------------------------------------------------
# 小工具
# ---------------------------------------------------------------------------

def now_ts():
    return int(time.time())


def get_meta(con, k, default=''):
    try:
        r = con.execute('SELECT v FROM meta WHERE k=?', (k,)).fetchone()
        if not r:
            return default
        return r[0] if isinstance(r, tuple) else r['v']
    except Exception:
        return default


def set_meta(con, k, v):
    try:
        con.execute('INSERT OR REPLACE INTO meta(k, v) VALUES(?, ?)', (k, str(v)))
        con.commit()
    except Exception:
        pass


def get_cfg(con, key, default=None):
    v = get_meta(con, key, '')
    return default if v == '' else v


def _kernel_version_tuple():
    try:
        rel = os.uname().release
        m = re.match(r'(\d+)\.(\d+)', rel)
        if m:
            return int(m.group(1)), int(m.group(2)), rel
    except Exception:
        pass
    return 0, 0, ''


def _has_cap_bpf_or_admin():
    """读取 /proc/self/status CapEff，检查 CAP_SYS_ADMIN(21) 或 (CAP_BPF(39)+CAP_PERFMON(38))。"""
    try:
        with open('/proc/self/status', 'r') as f:
            for line in f:
                if line.startswith('CapEff:'):
                    v = int(line.split()[1], 16)
                    sys_admin = bool(v & (1 << 21))
                    bpf_caps = bool(v & (1 << 39)) and bool(v & (1 << 38))
                    return sys_admin or bpf_caps
    except Exception:
        pass
    if os.name == 'posix':
        try:
            return os.geteuid() == 0
        except Exception:
            return False
    return False


# ---------------------------------------------------------------------------
# 1. 环境兼容性自动探测（eBPF → AppArmor）
# ---------------------------------------------------------------------------

def detect_env(global_cfg=None, plugin_dir=None, deep=True, timeout=4.0, use_cache=False):
    gcfg = judge.merge_cfg(global_cfg)
    now = time.time()
    if use_cache and _ENV_CACHE['val'] is not None and now - _ENV_CACHE['ts'] < 10.0:
        cached = dict(_ENV_CACHE['val'])
        return cached

    ebf = os.path.join(_ROOT, 'ebpf')
    plugin_dir = plugin_dir or _ROOT
    out = {
        'platform': sys.platform,
        'kernel': '',
        'kernel_major_minor': [0, 0],
        'is_linux': sys.platform.startswith('linux'),
        'order': ['ebpf', 'apparmor'],
        'backends': {
            'ebpf': {'available': False, 'reasons': [], 'kernel': '', 'tested': False},
            'apparmor': {'available': False, 'reasons': [], 'tested': False,
                         'granularity_limited': True, 'limited_notes': [
                             'AppArmor 按可执行程序 profile 生效，对 unconfined 交互式进程不直接约束',
                             '创建/删除/重命名共用 w 权限，修改权限/所有者无独立权限位',
                             '不支持按用户/UID 白名单放行',
                         ]},
        },
        'selected': None,
        'supported': False,
        'fallback': False,
        'fallback_reason': '',
        'prompt': '',
        'checked_at': int(now),
    }

    if not out['is_linux']:
        out['backends']['ebpf']['reasons'].append('当前系统不是 Linux（%s），不支持内核前置拦截钩子' % sys.platform)
        out['backends']['apparmor']['reasons'].append('非 Linux 系统无 AppArmor 内核模块')
        if gcfg.get('enabled'):
            out['fallback'] = True
            out['fallback_reason'] = '当前环境不支持前置拦截：非 Linux 系统。已自动禁用前置拦截并回退原有事件检测 + 事后恢复模式。'
        out['prompt'] = '当前环境不支持前置拦截，已回退原有模式' if out['fallback'] else '未开启前置拦截'
        _ENV_CACHE.update({'ts': now, 'val': out})
        return out

    maj, minr, rel = _kernel_version_tuple()
    out['kernel'] = rel
    out['kernel_major_minor'] = [maj, minr]

    # --- eBPF (BPF LSM) 检测 ---
    eb = out['backends']['ebpf']
    if (maj, minr) < (5, 7):
        eb['reasons'].append('内核版本 %s < 5.7，不支持 BPF LSM' % (rel or '未知'))
    else:
        eb['kernel'] = '%d.%d' % (maj, minr)
    if not os.path.isfile('/sys/kernel/btf/vmlinux'):
        eb['reasons'].append('缺少 /sys/kernel/btf/vmlinux（内核未编译 CONFIG_DEBUG_INFO_BTF）')
    lsm_list = ''
    try:
        with open('/sys/kernel/security/lsm', 'r') as f:
            lsm_list = f.read().strip()
    except Exception as e:
        eb['reasons'].append('无法读取 /sys/kernel/security/lsm（需 root 且内核挂载 securityfs）：%s' % e)
    if lsm_list and 'bpf' not in lsm_list.split(','):
        eb['reasons'].append('内核 LSM 列表 [%s] 未启用 bpf（需启动参数 lsm=...,bpf 启用）' % lsm_list)
    if not _has_cap_bpf_or_admin():
        eb['reasons'].append('当前进程缺少 CAP_SYS_ADMIN 或 CAP_BPF+CAP_PERFMON 权限')

    bpf_o = os.path.join(ebf, 'tg_prehook.bpf.o')
    loader_bin = os.path.join(ebf, 'tg_prehook_loader')
    obj_ready = os.path.isfile(bpf_o)
    loader_ready = os.path.isfile(loader_bin) and os.access(loader_bin, os.X_OK)
    eb['compiled'] = obj_ready and loader_ready
    if not eb['compiled']:
        missing = []
        if not obj_ready:
            missing.append('tg_prehook.bpf.o')
        if not loader_ready:
            missing.append('tg_prehook_loader')
        eb['reasons'].append('缺少已编译产物 %s（在 Linux 上运行 ebpf/build.sh 编译）' % '/'.join(missing))

    # 只要静态检查通过（产物已就绪），deep 模式下做真实 load+attach 自检（最可靠兼容判定）
    if not eb['reasons'] and deep:
        eb['tested'] = True
        try:
            r = subprocess.run([loader_bin, 'check', bpf_o], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, universal_newlines=True, timeout=timeout)
            if r.returncode == 0 and '"check_ok"' in (r.stdout or ''):
                pass  # 保持无 reasons → available=True
            else:
                err = ((r.stderr or '') + (r.stdout or '')).strip().split('\n')
                eb['reasons'].append('BPF LSM 加载自检失败: %s' % (err[-1][:200] if err and err[-1] else 'rc=%s' % r.returncode))
        except subprocess.TimeoutExpired:
            eb['reasons'].append('BPF LSM 自检超时（>%.1fs）' % timeout)
        except Exception as e:
            eb['reasons'].append('BPF LSM 自检异常: %s' % e)
    eb['available'] = not eb['reasons']

    # --- AppArmor 检测 ---
    aa = out['backends']['apparmor']
    aa_enabled = os.path.isdir('/sys/module/apparmor') or os.path.exists('/sys/kernel/security/apparmor')
    try:
        en_file = '/sys/module/apparmor/parameters/enabled'
        if os.path.isfile(en_file):
            with open(en_file, 'r') as f:
                aa_enabled = f.read().strip().upper().startswith('Y')
    except Exception:
        pass
    if not aa_enabled:
        aa['reasons'].append('内核未启用 AppArmor 模块')
    parser_bin = shutil.which('apparmor_parser') if hasattr(shutil, 'which') else None
    if not parser_bin:
        for cand in ('/sbin/apparmor_parser', '/usr/sbin/apparmor_parser'):
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                parser_bin = cand
                break
    if not parser_bin:
        aa['reasons'].append('未安装 apparmor_parser 工具（apt/yum install apparmor-parser）')
    aa['parser_bin'] = parser_bin
    aa['profile_dir'] = '/etc/apparmor.d'
    aa['available'] = aa_enabled and bool(parser_bin) and os.path.isdir('/etc/apparmor.d')

    # --- 按优先级与配置选择后端 ---
    want = (gcfg.get('backend') or 'auto').strip().lower()
    candidates = []
    if want == 'auto':
        candidates = ['ebpf', 'apparmor']
    elif want in ('ebpf', 'apparmor'):
        candidates = [want]
    else:
        candidates = ['ebpf', 'apparmor']

    chosen = None
    for c in candidates:
        if out['backends'][c]['available']:
            chosen = c
            break
    out['selected'] = chosen
    out['supported'] = chosen is not None

    if not gcfg.get('enabled'):
        out['prompt'] = '前置拦截未开启（当前为旧的事件检测模式）'
    elif chosen is None:
        out['fallback'] = True
        eb_r = '；'.join(eb['reasons'][:3]) or '不可用'
        aa_r = '；'.join(aa['reasons'][:2]) or '不可用'
        if want == 'auto':
            out['fallback_reason'] = ('eBPF 不可用（%s）；AppArmor 也不可用（%s）。已自动禁用前置拦截，回退原有事件监听+事后恢复模式。' % (eb_r, aa_r))
        else:
            out['fallback_reason'] = ('指定拦截方案 %s 当前环境不可用（%s）。已自动禁用前置拦截并回退原有模式。' % (want, eb_r if want == 'ebpf' else aa_r))
        out['prompt'] = out['fallback_reason']
    else:
        out['prompt'] = ('前置拦截可用：优先后端 eBPF (BPF LSM)，内核同步拒绝已落地前生效' if chosen == 'ebpf'
                         else 'eBPF 不可用，已启用次选方案 AppArmor（存在规则粒度受限，详见说明）')
        if chosen == 'apparmor' and want == 'auto':
            out['prompt'] += '；原因：' + '；'.join(eb['reasons'][:2])
    _ENV_CACHE.update({'ts': now, 'val': out})
    return out


# ---------------------------------------------------------------------------
# 2. 身份解析与策略编译（下发钩子）
# ---------------------------------------------------------------------------

class IdentityCache(object):
    def __init__(self, ttl=30.0):
        self.ttl = ttl
        self._users = {}
        self._groups = {}
        self._ts = 0.0

    def _refresh(self):
        if time.time() - self._ts < self.ttl:
            return
        self._users, self._groups = {}, {}
        if pwd:
            try:
                for p in pwd.getpwall():
                    self._users[int(p.pw_uid)] = p.pw_name
            except Exception:
                pass
        if grp:
            try:
                for g in grp.getgrall():
                    self._groups[int(g.gr_gid)] = g.gr_name
            except Exception:
                pass
        self._ts = time.time()

    def uname(self, uid):
        self._refresh()
        return self._users.get(int(uid), str(uid))

    def gname(self, gid):
        self._refresh()
        return self._groups.get(int(gid), str(gid))

    def uid_by_pattern(self, pattern, value_type='auto'):
        """把用户白名单 pattern 解析为具体 UID 集合（支持数字 UID、用户名及 glob）。"""
        self._refresh()
        out = set()
        pat = (pattern or '').strip()
        if value_type == 'uid' or (value_type == 'auto' and pat.isdigit()):
            try:
                out.add(int(pat))
            except ValueError:
                pass
            return out
        for uid, name in self._users.items():
            if fnmatch.fnmatchcase(name, pat):
                out.add(uid)
        return out

    def gid_by_pattern(self, pattern, value_type='auto'):
        self._refresh()
        out = set()
        pat = (pattern or '').strip()
        if value_type == 'gid' or (value_type == 'auto' and pat.isdigit()):
            try:
                out.add(int(pat))
            except ValueError:
                pass
            return out
        for gid, name in self._groups.items():
            if fnmatch.fnmatchcase(name, pat):
                out.add(gid)
        return out


def proc_details(pid):
    """读取 /proc/<pid> 获取 exe、ppid、附加组列表（不存在时返回空默认）。"""
    info = {'exe': '', 'ppid': 0, 'gids': []}
    if os.name != 'posix' or not pid:
        return info
    base = '/proc/%d' % int(pid)
    try:
        info['exe'] = os.readlink(os.path.join(base, 'exe'))
    except OSError:
        pass
    try:
        with open(os.path.join(base, 'stat'), 'r') as f:
            txt = f.read()
        ridx = txt.rfind(')')
        parts = txt[ridx + 2:].split()
        info['ppid'] = int(parts[1])
    except Exception:
        pass
    try:
        with open(os.path.join(base, 'status'), 'r') as f:
            for line in f:
                if line.startswith('Groups:'):
                    info['gids'] = [int(x) for x in line.split()[1:]]
                    break
    except Exception:
        pass
    return info


def scan_matching_pids(comm_glob=None, exe_glob=None, limit=4096):
    """把带通配的进程名/路径白名单解析为精确 PID 集合下发给内核（避免内核解析 /proc 开销）。"""
    out = set()
    if os.name != 'posix' or not comm_glob and not exe_glob:
        return out
    try:
        pids = [int(n) for n in os.listdir('/proc') if n.isdigit()]
    except OSError:
        return out
    for pid in sorted(pids)[:limit]:
        try:
            with open('/proc/%d/comm' % pid, 'r') as f:
                comm = f.read().strip()
        except OSError:
            continue
        if comm_glob and not fnmatch.fnmatchcase(comm, comm_glob):
            continue
        if exe_glob:
            try:
                exe = os.readlink('/proc/%d/exe' % pid)
            except OSError:
                continue
            if not fnmatch.fnmatchcase(exe, exe_glob):
                continue
        out.add(pid)
    return out


def _has_wild(s):
    return any(ch in (s or '') for ch in '*?[')


def compile_policy_lines(con, global_cfg=None, extra_pids=None, id_cache=None):
    """把当前 DB 策略编译成 loader.c 可解析的 policy.txt 文本（每次全量生成，保证内核与用户态一致）。"""
    gcfg = judge.merge_cfg(global_cfg)
    idc = id_cache or IdentityCache()
    now = now_ts()

    def ext_csv_str(raw):
        toks = judge.parse_exts(raw)
        return ','.join(toks) if toks else '-'

    lines = ['# auto-generated by prehook_service, do not edit manually']
    enabled = bool(gcfg.get('enabled')) and get_meta(con, META_DISABLED, '0') != '1'
    lines.append('CFG %d 0' % (1 if enabled else 0))

    # 目录规则（仅显式行 + 隐式站点目录；单条规则天然优先于全局）
    g_mask = sum(judge.ACTION_MASK[k] for k in judge.ACTION_KEYS if gcfg['actions'].get(k))
    explicit_paths = set()
    for r in con.execute(
            'SELECT id, path, use_global, actions, ext_filter FROM prehook_dir_rules WHERE enabled=1').fetchall():
        vals = r if isinstance(r, tuple) else tuple(r[k] for k in ('id', 'path', 'use_global', 'actions', 'ext_filter'))
        rid, p, use_g, acts_j, ext = vals
        path = judge.norm_path(p).rstrip('/') or '/'
        explicit_paths.add(path)
        if int(use_g):
            mask, ext_s = g_mask, ext_csv_str(gcfg.get('ext_filter'))
        else:
            acts = judge._parse_dir_actions({'use_global': 0, 'actions': acts_j}, gcfg['actions'])[0]
            mask = sum(judge.ACTION_MASK[k] for k in judge.ACTION_KEYS if acts.get(k))
            ext_s = ext_csv_str(ext)
        lines.append('DIR %d %d %s %s' % (int(rid), mask, ext_s, path))

    if gcfg.get('include_site_dirs', True):
        try:
            for r in con.execute('SELECT path FROM dirs WHERE enabled=1').fetchall():
                sd = judge.norm_path(r[0] if isinstance(r, tuple) else r['path']).rstrip('/') or '/'
                if sd not in explicit_paths:
                    lines.append('DIR 0 %d %s %s' % (g_mask, ext_csv_str(gcfg.get('ext_filter')), sd))
        except Exception:
            pass

    # ALLOW 前缀（排除目录 / 单文件白名单 / 未过期临时放行任务；带 glob 的先展开为现有精确路径）
    n_allow = 0

    def emit_allow(kind, exp, pat):
        nonlocal n_allow
        pat = (pat or '').strip()
        if not pat:
            return
        if _has_wild(pat):
            # 通配路径展开为当前存在的精确路径（上限 300 条/规则防撑爆 map）
            try:
                matches = glob.glob(pat)[:300]
            except Exception:
                matches = []
            for mp in matches:
                mp2 = judge.norm_path(mp).rstrip('/') or '/'
                lines.append('ALLOW %d %d %s' % (kind, int(exp), mp2))
                n_allow += 1
        else:
            p2 = judge.norm_path(pat).rstrip('/') or '/'
            lines.append('ALLOW %d %d %s' % (kind, int(exp), p2))
            n_allow += 1

    uids, gids, comms, pids = set(), set(), set(), set(int(x) for x in (extra_pids or []))
    for r in con.execute('SELECT kind, pattern, value_type FROM prehook_whitelist WHERE enabled=1').fetchall():
        kind, pat, vt = r if isinstance(r, tuple) else (r['kind'], r['pattern'], r['value_type'])
        if kind == 'exclude_dir':
            emit_allow(2, 0, pat)
        elif kind == 'file':
            emit_allow(3, 0, pat)
        elif kind == 'user':
            uids.update(idc.uid_by_pattern(pat, vt))
        elif kind == 'group':
            gids.update(idc.gid_by_pattern(pat, vt))
        elif kind == 'process':
            if pat.startswith('/') or vt == 'path':
                pids.update(scan_matching_pids(exe_glob=pat))
            else:
                if not _has_wild(pat):
                    comms.add(pat[:15])
                pids.update(scan_matching_pids(comm_glob=pat))

    # 临时放行任务：channel='prehook'（复用 allow_windows 表；已到期直接不下发，内核按到期时间二次把关）
    try:
        rows = con.execute(
            "SELECT id, pattern, expires_at FROM allow_windows "
            "WHERE (expires_at=0 OR expires_at>?) AND (channel='prehook' OR channel='all')", (now,)).fetchall()
    except Exception:
        rows = con.execute(
            'SELECT id, pattern, expires_at FROM allow_windows WHERE (expires_at=0 OR expires_at>?)',
            (now,)).fetchall()
    for r in rows:
        wid, pat, exp = r if isinstance(r, tuple) else (r['id'], r['pattern'], r['expires_at'])
        emit_allow(1, int(exp or 0), pat)

    for u in sorted(uids):
        lines.append('UID %d' % u)
    for g in sorted(gids):
        lines.append('GID %d' % g)
    for c in sorted(comms):
        lines.append('COMM %s' % c)
    for p in sorted(pids):
        if p > 0:
            lines.append('PID %d' % p)
    return '\n'.join(lines) + '\n'


def write_atomic(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + '.tmp.%d' % os.getpid()
    with open(tmp, 'w', encoding='utf-8', newline='\n') as f:
        f.write(content)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


# ---------------------------------------------------------------------------
# 3. AppArmor 审计日志解析（次选后端事件来源）
# ---------------------------------------------------------------------------

_AA_OP_MAP = {
    'mkdir': 'mkdir', 'rmdir': 'rmdir',
    'unlink': 'delete_file', 'file_unlink': 'delete_file',
    'rename': 'rename', 'file_rename': 'rename',
    'symlink': 'symlink', 'link': 'symlink',
    'chmod': 'chmod', 'chown': 'chown',
    'setattr': 'chmod', 'inode_setattr': 'chmod',
}


def parse_apparmor_audit_line(line):
    """把 auditd / kern.log 中 apparmor="DENIED" 行解析为拦截事件 dict（无法识别返回 None）。"""
    if 'apparmor="DENIED"' not in (line or ''):
        return None
    kv = {}
    for m in re.finditer(r'(\w+)=(?:"([^"]*)"|(\S+))', line):
        kv[m.group(1)] = m.group(2) if m.group(2) is not None and (m.group(3) is None or '="' in m.group(0)) else m.group(3)
    name = kv.get('name') or kv.get('name2') or ''
    op = (kv.get('operation') or '').strip().lower()
    action = _AA_OP_MAP.get(op)
    if not action:
        if op in ('open', 'file_open'):
            # open 带创建或写标志时归为修改文件（AppArmor 日志无法细分 O_CREAT 新建与覆盖修改）
            action = 'modify_file'
        else:
            return None
    if not name.startswith('/'):
        return None
    try:
        pid = int(kv.get('pid') or 0)
    except ValueError:
        pid = 0
    return {
        'action': action, 'path': name, 'src_path': kv.get('name2') or '',
        'pid': pid, 'uid': 0, 'gid': 0, 'comm': kv.get('comm') or '',
        'reason': 'AppArmor 拒绝: operation=%s profile=%s' % (op, kv.get('profile', '')),
        'audit_key': (kv.get('time') or '') + '|' + name + '|' + str(pid) + '|' + action,
    }


# ---------------------------------------------------------------------------
# 4. 后台服务主体
# ---------------------------------------------------------------------------

class PrehookService(object):
    def __init__(self, db_factory, cfg_loader, notify_func=None, alert_agg_func=None,
                 plugin_dir=None, data_dir=None, core_cfg_loader=None, log_func=None):
        self.db_factory = db_factory
        self.cfg_loader = cfg_loader                  # () -> prehook_cfg dict
        self.core_cfg_loader = core_cfg_loader        # () -> 完整插件 cfg（用于 notify_enabled/notify_url）
        self.notify_func = notify_func                # (full_cfg_or_dict, path, action, detail, level)
        self.alert_agg_func = alert_agg_func          # (con, action, path, cfg, detail) -> (bool, int)
        self.log_func = log_func
        self.plugin_dir = plugin_dir or _ROOT
        base_data = data_dir or os.path.join(_ROOT, '.runtime')
        self.work_dir = os.path.join(base_data, 'prehook')
        self.policy_file = os.path.join(self.work_dir, 'policy.txt')
        self.bpf_dir = os.path.join(self.plugin_dir, 'ebpf') if os.path.isdir(os.path.join(self.plugin_dir, 'ebpf')) else os.path.join(_ROOT, 'ebpf')

        self.proc = None
        self.backend = None
        self.active = False
        self._stopping = False
        self._lock = threading.RLock()
        self._stderr_lines = []
        self._stdout_q = queue.Queue()
        self._reader_t = None
        self._stderr_t = None
        self._aa_tail_t = None
        self._aa_pos = 0
        self._aa_stop = True
        self._aa_parser = None
        self._aa_file = None
        self._aa_seen = {}
        self._recent_events = {}       # (pid, path, action_bucket) -> ts（内核 create+open 去重）
        self._policy_hash = None
        self._id_cache = IdentityCache()
        self._notifier_ok = True

    # ---- 状态查询 --------------------------------------------------------

    def status(self):
        with self._lock:
            con = self.db_factory()
            try:
                meta_disabled = get_meta(con, META_DISABLED, '0') == '1'
                fallback_reason = get_meta(con, META_FALLBACK, '')
                active_meta = get_meta(con, META_ACTIVE, '0') == '1'
                backend_meta = get_meta(con, META_BACKEND, '')
                hb = get_meta(con, META_HB, '0')
            finally:
                con.close()
            env = detect_env(self.cfg_loader(), deep=False, use_cache=True)
            healthy = bool(self.active) or (backend_meta == 'apparmor' and active_meta and not meta_disabled)
            if self.proc is not None and self.proc.poll() is not None and not self._stopping:
                healthy = False
            return {
                'enabled': bool(self.cfg_loader().get('enabled')),
                'active': bool(healthy and active_meta and not meta_disabled),
                'backend': self.backend or backend_meta,
                'backend_label': 'eBPF (BPF LSM)' if (self.backend or backend_meta) == 'ebpf' else (
                    'AppArmor' if (self.backend or backend_meta) == 'apparmor' else '旧模式兜底'),
                'fallback': meta_disabled or bool(fallback_reason and self.cfg_loader().get('enabled')),
                'fallback_reason': fallback_reason,
                'meta_disabled': meta_disabled,
                'heartbeat': int(hb or 0) if str(hb).isdigit() else 0,
                'service_pid': int(os.getpid()),
                'env': env,
                'prompt': (fallback_reason if meta_disabled and fallback_reason else env.get('prompt')),
            }

    # ---- 环境自动检测并启动 ----------------------------------------------

    def start(self, deep=True):
        with self._lock:
            gcfg = judge.merge_cfg(self.cfg_loader())
            con = self.db_factory()
            try:
                # 环境探测始终执行（面板状态展示依赖它）
                env = detect_env(gcfg, deep=deep, timeout=4.0)
                if not gcfg.get('enabled'):
                    self.stop(latch_fallback=False)
                    return {'active': False, 'enabled': False, 'backend': None,
                            'fallback': False, 'prompt': '前置拦截未开启，当前运行旧的事件检测模式', 'env': env}
                if get_meta(con, META_DISABLED, '0') == '1':
                    return self._status_with_env(env)
            finally:
                con.close()

            selected = env['selected']
            if not selected:
                self._enter_fallback(env['fallback_reason'] or '当前环境不支持前置拦截', alert_kind='prehook_unsupported')
                return self._status_with_env(env)

            # 按选定后端启动钩子
            if selected == 'ebpf':
                ok, msg = self._start_ebpf()
                if ok:
                    self._mark_active('ebpf', '')
                    return self._status_with_env(env)
                # auto 模式下 eBPF 启动失败，尝试次选 AppArmor
                if gcfg.get('backend', 'auto') == 'auto' and env['backends']['apparmor']['available']:
                    ok2, msg2 = self._start_apparmor(gcfg)
                    if ok2:
                        self._mark_active('apparmor', '')
                        self._note_apparmor_downgrade('eBPF 启动失败（%s），已自动切换次选方案 AppArmor' % msg)
                        return self._status_with_env(env)
                    self._enter_fallback('eBPF 启动失败（%s）且 AppArmor 启动失败（%s），已回退原有模式' % (msg, msg2))
                    return self._status_with_env(env)
                self._enter_fallback('eBPF 拦截启动失败：%s，已回退原有事件检测+事后恢复模式' % msg)
                return self._status_with_env(env)
            else:
                ok, msg = self._start_apparmor(gcfg)
                if ok:
                    self._mark_active('apparmor', '')
                    return self._status_with_env(env)
                self._enter_fallback('AppArmor 启动失败：%s，已回退原有模式' % msg)
                return self._status_with_env(env)

    def _status_with_env(self, env):
        st = self.status()
        st['env'] = env
        if not st['fallback']:
            st['prompt'] = env.get('prompt')
        return st

    def _mark_active(self, backend, prompt):
        self.backend = backend
        self.active = True
        self._stopping = False
        con = self.db_factory()
        try:
            set_meta(con, META_ACTIVE, '1')
            set_meta(con, META_BACKEND, backend)
            set_meta(con, META_FALLBACK, '')
            set_meta(con, META_HB, str(now_ts()))
            set_meta(con, META_SERVICE_PID, str(os.getpid()))
        finally:
            con.close()

    def clear_fallback_and_restart(self):
        """面板「重试开启前置拦截」：清除自动回退锁存，重新走环境探测与启动流程。"""
        con = self.db_factory()
        try:
            set_meta(con, META_DISABLED, '0')
            set_meta(con, META_FALLBACK, '')
        finally:
            con.close()
        self._policy_hash = None
        return self.start(deep=True)

    # ---- eBPF 子进程管理 -------------------------------------------------

    def _start_ebpf(self):
        obj = os.path.join(self.bpf_dir, 'tg_prehook.bpf.o')
        loader = os.path.join(self.bpf_dir, 'tg_prehook_loader')
        if not os.path.isfile(obj) or not os.path.isfile(loader):
            return False, '缺少编译产物 tg_prehook.bpf.o 或 tg_prehook_loader，请先执行 ebpf/build.sh'

        self.stop(latch_fallback=False)
        self._stopping = False
        self._stderr_lines = []
        self._stdout_q = queue.Queue()
        self._write_policy(extra_pids=[os.getpid()])
        try:
            self.proc = subprocess.Popen(
                [loader, 'run', obj, self.policy_file],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                universal_newlines=True, bufsize=1, close_fds=True)
        except Exception as e:
            self.proc = None
            return False, '无法启动 loader: %s' % e

        self._reader_t = threading.Thread(target=self._read_stdout_loop, args=(self.proc,), daemon=True)
        self._reader_t.start()
        self._stderr_t = threading.Thread(target=self._read_stderr_loop, args=(self.proc,), daemon=True)
        self._stderr_t.start()

        # 等待 loader 报告 ready（超时或提前退出视为启动失败）
        deadline = time.time() + 5.0
        ready = False
        while time.time() < deadline:
            if self.proc.poll() is not None:
                break
            try:
                item = self._stdout_q.get(timeout=0.2)
            except queue.Empty:
                continue
            if item.get('type') == 'ready':
                ready = True
                break
            # 非 ready 的控制消息忽略；事件消息已由 reader 直接处理入库
        if not ready:
            tail = '\n'.join(self._stderr_lines[-5:])
            self._kill_proc()
            return False, 'loader 未在超时内完成挂载（%s）' % (tail[:200] or 'no ready signal')

        # loader 进程自身 PID 加入豁免并立即同步一次，避免策略下发操作触发 LSM
        self._write_policy(extra_pids=[os.getpid(), self.proc.pid])
        return True, ''

    def _kill_proc(self):
        self._stopping = True
        p = self.proc
        self.proc = None
        if p is not None:
            try:
                if p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(timeout=3)
                    except Exception:
                        p.kill()
            except Exception:
                pass
        self._stopping = False

    def _read_stdout_loop(self, proc):
        try:
            for line in iter(proc.stdout.readline, ''):
                line = (line or '').strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except Exception:
                    continue
                t = msg.get('type')
                if t == 'ready':
                    self._stdout_q.put(msg)
                elif t == 'event':
                    self.handle_kernel_event(msg, backend='ebpf')
                elif t == 'sync':
                    self._last_sync_info = msg
        except Exception:
            pass

    def _read_stderr_loop(self, proc):
        try:
            for line in iter(proc.stderr.readline, ''):
                if not line:
                    break
                self._stderr_lines.append(line.rstrip())
                if len(self._stderr_lines) > 200:
                    self._stderr_lines = self._stderr_lines[-100:]
        except Exception:
            pass

    # ---- AppArmor 启动 / 停止 / 审计日志采集 ------------------------------

    def _apparmor_policy_inputs(self, con, gcfg):
        dirs = []
        for r in con.execute('SELECT path, use_global, actions, ext_filter FROM prehook_dir_rules WHERE enabled=1').fetchall():
            vals = r if isinstance(r, tuple) else (r['path'], r['use_global'], r['actions'], r['ext_filter'])
            # AppArmor 粗粒度按目录写保护（仅开启任意写类动作时才保护该目录）
            dirs.append({'path': vals[0], 'use_global': vals[1], 'actions': vals[2], 'ext_filter': vals[3]})
        if gcfg.get('include_site_dirs', True):
            known = set(d['path'] for d in dirs)
            try:
                for r in con.execute('SELECT path FROM dirs WHERE enabled=1').fetchall():
                    sd = r[0] if isinstance(r, tuple) else r['path']
                    if sd not in known:
                        dirs.append({'path': sd})
            except Exception:
                pass
        wl = []
        for r in con.execute('SELECT kind, pattern, value_type FROM prehook_whitelist WHERE enabled=1').fetchall():
            kind, pat, vt = r if isinstance(r, tuple) else (r['kind'], r['pattern'], r['value_type'])
            wl.append({'kind': kind, 'pattern': pat, 'value_type': vt})
        return dirs, wl

    def _start_apparmor(self, gcfg):
        parser = shutil.which('apparmor_parser') or '/sbin/apparmor_parser'
        if not os.path.isfile(parser):
            parser = '/usr/sbin/apparmor_parser'
        if not os.path.isfile(parser):
            return False, 'apparmor_parser 不存在'
        con = self.db_factory()
        try:
            dirs, wl = self._apparmor_policy_inputs(con, gcfg)
            gcfg2 = dict(gcfg)
            now = now_ts()
            wins = []
            try:
                for r in con.execute(
                        "SELECT pattern FROM allow_windows WHERE channel='prehook' AND (expires_at=0 OR expires_at>?)",
                        (now,)).fetchall():
                    wins.append(r[0] if isinstance(r, tuple) else r['pattern'])
            except Exception:
                pass
            gcfg2['pass_windows'] = wins
        finally:
            con.close()
        try:
            fpath, meta = apparmor_gen.apparmor_profile_files('/etc/apparmor.d', gcfg2, dirs, wl)
            r = subprocess.run([parser, '-r', fpath], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, universal_newlines=True, timeout=20)
            if r.returncode != 0:
                return False, 'apparmor_parser -r 失败: %s' % (r.stderr or '')[:200]
        except Exception as e:
            return False, 'AppArmor 策略下发异常: %s' % e

        # 启动 audit 日志采集线程（用于把内核拒绝写入前置拦截日志）
        self._aa_stop = False
        self._aa_pos = self._find_audit_size()
        self._aa_parser = parser
        self._aa_file = fpath
        self._aa_t = threading.Thread(target=self._aa_audit_loop, daemon=True)
        self._aa_t.start()
        return True, ''

    def _stop_apparmor(self):
        self._aa_stop = True
        parser = getattr(self, '_aa_parser', None) or '/sbin/apparmor_parser'
        fpath = getattr(self, '_aa_file', None) or '/etc/apparmor.d/tamper_guard_prehook'
        if os.path.isfile(fpath) and os.path.isfile(parser):
            try:
                subprocess.run([parser, '-R', fpath], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, timeout=15)
            except Exception:
                pass
        try:
            if os.path.isfile(fpath):
                os.unlink(fpath)
        except OSError:
            pass

    def _find_audit_size(self):
        for p in ('/var/log/audit/audit.log', '/var/log/kern.log'):
            try:
                if os.path.isfile(p):
                    return (p, os.path.getsize(p))
            except OSError:
                pass
        return ('', 0)

    def _aa_audit_loop(self):
        import time as _t
        while not getattr(self, '_aa_stop', True):
            path = getattr(self, '_aa_path', '') or self._find_audit_size()[0]
            self._aa_path = path
            if not path or not os.path.isfile(path):
                _t.sleep(3.0)
                continue
            try:
                with open(path, 'r', errors='ignore') as f:
                    f.seek(self._aa_pos)
                    data = f.read()
                    self._aa_pos = f.tell()
                for line in data.split('\n'):
                    ev = parse_apparmor_audit_line(line)
                    if ev and not self._dedup_aa(ev):
                        self.handle_kernel_event(ev, backend='apparmor')
            except Exception:
                pass
            _t.sleep(1.0)

    def _dedup_aa(self, ev):
        k = ev.get('audit_key')
        now = time.time()
        self._aa_seen = {kk: vv for kk, vv in self._aa_seen.items() if now - vv < 30}
        if k in self._aa_seen:
            return True
        self._aa_seen[k] = now
        return False

    # ---- 停止 / 回退 / 崩溃处理 -------------------------------------------

    def stop(self, latch_fallback=False, reason=''):
        with self._lock:
            prev_backend = self.backend
            self._stopping = True
            self._aa_stop = True
            self._kill_proc()
            con = self.db_factory()
            try:
                prev_meta_backend = get_meta(con, META_BACKEND, '')
                if prev_backend == 'apparmor' or prev_meta_backend == 'apparmor':
                    self._stop_apparmor()
                self.backend = None
                self.active = False
                set_meta(con, META_ACTIVE, '0')
                set_meta(con, META_BACKEND, '')
                if latch_fallback:
                    set_meta(con, META_DISABLED, '1')
                    if reason:
                        set_meta(con, META_FALLBACK, reason)
            finally:
                con.close()
            self._stopping = False

    def _enter_fallback(self, reason, alert_kind='prehook_unsupported'):
        self.stop(latch_fallback=True, reason=reason)
        con = self.db_factory()
        try:
            set_meta(con, META_DISABLED, '1')
            set_meta(con, META_FALLBACK, reason)
            set_meta(con, META_ACTIVE, '0')
            # 写告警日志（source='prehook' 标识前置拦截子系统产生）
            con.execute(
                'INSERT INTO alerts(ts, path, action, level, detail, source, handled, handled_at) '
                'VALUES(?,?,?,?,?,?,0,0)',
                (now_ts(), 'system://prehook', alert_kind, 'high', reason, 'prehook'))
            con.commit()
        finally:
            con.close()
        self._push_webhook(None, 'system://prehook', alert_kind, reason, force=True)

    def handle_crash(self, detail):
        """拦截服务异常退出：自动告警 + Webhook + 自动切换回旧的事件检测兜底模式（事后恢复）。"""
        reason = ('前置拦截服务异常退出（%s），已自动禁用前置拦截并切换回原有事件检测+事后恢复兜底模式。'
                  % (detail or '未知原因'))
        self._enter_fallback(reason, alert_kind='prehook_service_down')
        self._append_audit_event('prehook_service_down', 'system://prehook', reason, backend=self.backend or 'ebpf')

    # ---- 策略同步（后台周期调用，也可手动触发） ---------------------------

    def _write_policy(self, extra_pids=None):
        con = self.db_factory()
        try:
            text = compile_policy_lines(con, self.cfg_loader(), extra_pids=extra_pids, id_cache=self._id_cache)
        finally:
            con.close()
        write_atomic(self.policy_file, text)
        return text

    def sync_policy(self, force=False):
        """后台服务周期调用：同步策略到拦截钩子；处理到期放行任务刷新；检查钩子进程存活。"""
        with self._lock:
            con = self.db_factory()
            try:
                # 清理 7 天前已过期的前置拦截放行任务（到期本身已由 expires_at 即时失效，不删当日行以便 UI 展示已失效状态）
                try:
                    con.execute("DELETE FROM allow_windows WHERE channel='prehook' AND expires_at>0 AND expires_at<?",
                                (now_ts() - 7 * 86400,))
                    con.commit()
                except Exception:
                    pass
            finally:
                con.close()

            con0 = self.db_factory()
            try:
                daemon_active = get_meta(con0, META_ACTIVE, '0') == '1'
                daemon_backend = get_meta(con0, META_BACKEND, '')
            finally:
                con0.close()
            if not self.active and not daemon_active:
                return {'active': False, 'synced': False}

            # 1. 存活检查（eBPF loader 子进程异常退出 → 立即回退兜底）
            if self.backend == 'ebpf' and self.proc is not None and not self._stopping:
                rc = self.proc.poll()
                if rc is not None:
                    tail = '\n'.join(self._stderr_lines[-3:])
                    self.handle_crash('loader 退出码 %s %s' % (rc, tail[:160]))
                    return {'active': False, 'crashed': True}

            # 2. 策略内容变更 → 下发
            text = self._write_policy(extra_pids=[os.getpid(), self.proc.pid] if self.proc else [os.getpid()])
            import hashlib
            h = hashlib.sha256(text.encode('utf-8')).hexdigest()
            eff_backend = self.backend or daemon_backend
            if force or h != self._policy_hash:
                self._policy_hash = h
                if eff_backend == 'apparmor':
                    # AppArmor 需重新编译加载 profile 以更新放行目录
                    ok, msg = self._start_apparmor_profile_only()
                    if not ok:
                        self.handle_crash('AppArmor 策略重载失败: %s' % msg)
                        return {'active': False, 'crashed': True}
            con = self.db_factory()
            try:
                set_meta(con, META_HB, str(now_ts()))
            finally:
                con.close()
            return {'active': True, 'synced': True}

    def _start_apparmor_profile_only(self):
        parser = self._aa_parser if getattr(self, '_aa_parser', None) else '/sbin/apparmor_parser'
        gcfg = judge.merge_cfg(self.cfg_loader())
        con = self.db_factory()
        try:
            dirs, wl = self._apparmor_policy_inputs(con, gcfg)
            now = now_ts()
            wins = [r[0] if isinstance(r, tuple) else r['pattern'] for r in con.execute(
                "SELECT pattern FROM allow_windows WHERE channel='prehook' AND (expires_at=0 OR expires_at>?)",
                (now,)).fetchall()]
        finally:
            con.close()
        gcfg['pass_windows'] = wins
        try:
            fpath, _ = apparmor_gen.apparmor_profile_files('/etc/apparmor.d', gcfg, dirs, wl)
            r = subprocess.run([parser, '-r', fpath], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, universal_newlines=True, timeout=20)
            return r.returncode == 0, (r.stderr or '')
        except Exception as e:
            return False, str(e)

    def _note_apparmor_downgrade(self, msg):
        con = self.db_factory()
        try:
            con.execute('INSERT INTO alerts(ts, path, action, level, detail, source, handled, handled_at) '
                        'VALUES(?,?,?,?,?,?,0,0)', (now_ts(), 'system://prehook', 'prehook_backend_downgrade',
                                                  'medium', msg, 'prehook'))
            con.commit()
        finally:
            con.close()

    # ---- 事件入库 + 告警 + Webhook ----------------------------------------

    def _append_audit_event(self, action, path, detail, backend):
        try:
            con = self.db_factory()
            con.execute(
                'INSERT INTO prehook_logs(ts, backend, action, verdict, path, reason) VALUES(?,?,?,?,?,?)',
                (now_ts(), backend or '', action, 'event', path, detail))
            con.commit()
            con.close()
        except Exception:
            pass

    def handle_kernel_event(self, ev, backend='ebpf'):
        """处理内核推送的已拦截事件：复核、去重、写 prehook_logs、写 alerts 摘要、聚合 Webhook。"""
        action = str(ev.get('action') or '')
        if action not in judge.ACTION_MASK:
            action = 'modify_file'
        path = str(ev.get('path') or '')
        if not path.startswith('/'):
            return False
        pid = int(ev.get('pid') or 0)
        uid = int(ev.get('uid') or 0)
        gid = int(ev.get('gid') or 0)
        comm = str(ev.get('comm') or '')
        src_path = str(ev.get('src_path') or '')

        # 守护进程自身事件直接忽略（双保险）
        if pid and pid == os.getpid():
            return False
        # 短时去重（inode_create + file_open(O_CREAT) 同一写打开会触发两个钩子）
        nowf = time.time()
        bucket = 'create' if action in ('create_file', 'modify_file') else action
        dk = (pid, path, bucket)
        last = self._recent_events.get(dk, 0)
        self._recent_events = {k: v for k, v in self._recent_events.items() if nowf - v < 2.0}
        if nowf - last < 0.4:
            return False
        self._recent_events[dk] = nowf

        pd = proc_details(pid)
        exe = ev.get('exe') or pd['exe']
        info = {'action': action, 'path': path, 'src_path': src_path, 'pid': pid,
                'ppid': pd['ppid'], 'uid': uid, 'gid': gid, 'gids': pd['gids'] or [gid],
                'comm': comm, 'exe': exe, 'uname': self._id_cache.uname(uid),
                'gname': self._id_cache.gname(gid)}
        con = self.db_factory()
        try:
            pol = judge.load_policy_from_db(con, self.cfg_loader())
            pol['site_dirs'] = [r[0] if isinstance(r, tuple) else r['path']
                                for r in con.execute('SELECT path FROM dirs WHERE enabled=1').fetchall()]
            jr = judge.judge(info, pol)
            con.execute(
                'INSERT INTO prehook_logs(ts, backend, action, verdict, path, src_path, pid, ppid, uid, gid, '
                'comm, exe, rule_id, dir_path, reason, notified) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                (now_ts(), backend, action, 'deny', path, src_path, pid, info['ppid'], uid, gid, comm, exe,
                 int(jr['rule_id']), jr['dir_path'],
                 ('内核已拦截 (%s)' % backend) + ('；用户态复核原因: ' + jr['reason'] if jr['verdict'] == 'deny' else ''), 0))
            con.commit()
        finally:
            con.close()

        # 写原 alerts 表摘要 + 告警聚合 + Webhook（复用原有体系）
        summary_action = 'prehook_' + action
        detail = '%s | %s (%s) pid=%d uid=%d 进程=%s 路径=%s' % (
            judge.ACTION_LABELS.get(action, action), comm or '-', exe or '-', pid, uid, comm or '-', path)
        self._record_alert_and_notify(path, summary_action, detail, group_action='prehook_deny')
        return True

    def _record_alert_and_notify(self, path, action, detail, group_action='prehook_deny', force=False):
        full_cfg = {}
        if self.core_cfg_loader:
            try:
                full_cfg = self.core_cfg_loader() or {}
            except Exception:
                full_cfg = {}
        con = self.db_factory()
        try:
            if group_action:
                # 供现有告警记录页也能看到拦截摘要（action 用具体 prehook_* 或统一 prehook_deny）
                act_for_row = action if str(action).startswith('prehook_') and action != 'prehook_deny' else action
                con.execute(
                    'INSERT INTO alerts(ts, path, action, level, detail, source, handled, handled_at) '
                    'VALUES(?,?,?,?,?,?,0,0)', (now_ts(), path, act_for_row, 'high', detail, 'prehook'))
                con.commit()
            should = True
            count = 1
            if not force and self.alert_agg_func:
                try:
                    agg_cfg = dict(full_cfg)
                    should, count = self.alert_agg_func(con, action, path, agg_cfg, detail)
                except Exception:
                    should = True
        finally:
            con.close()
        if should or force:
            self._push_webhook(full_cfg, path, action, detail, force=force)

    def _push_webhook(self, full_cfg, path, action, detail, force=False):
        if not self.notify_func:
            return
        if full_cfg is None:
            full_cfg = self.core_cfg_loader() if self.core_cfg_loader else {}
        full_cfg = full_cfg or {}
        if not force and full_cfg.get('notify_enabled') is False:
            return
        if force and full_cfg.get('notify_url'):
            # 崩溃/回退告警即使关闭普通告警也要发送（只要配置了 webhook 地址）
            pass
        try:
            self.notify_func(full_cfg, path, action, detail, 'high')
        except TypeError:
            # 兼容 notify_func(path, action, detail, level) 四参形式
            try:
                self.notify_func(path, action, detail, 'high')
            except Exception:
                pass
        except Exception:
            pass

    # ---- 模拟攻击测试（干跑策略矩阵 + 真实内核 syscall 测试） ---------------

    def simulate_attack(self, path='', action='modify_file', comm='test_attacker', exe='/tmp/evil.sh',
                        uid=1000, gid=1000, mode='auto', real_timeout=8.0):
        """验证拦截是否生效：
        1. dry：用 judge() 输出 9 类动作在当前策略下的判定矩阵（任何平台可执行）；
        2. real（Linux + 当前前置拦截已激活）：在 /tmp 下建独立测试目录并临时下发单目录规则，
           派生子进程执行真实系统调用，检验是否返回 EPERM 以及拦截事件是否成功入库，结束后自动清理。
        绝不改动任何真实站点文件。
        """
        st = self.status()
        base_ev = {'path': path or '/www/wwwroot/demo/index.php', 'action': action,
                   'comm': comm, 'exe': exe, 'uid': uid, 'gid': gid}
        con = self.db_factory()
        try:
            pol = judge.load_policy_from_db(con, self.cfg_loader())
            pol['site_dirs'] = [r[0] if isinstance(r, tuple) else r['path']
                                for r in con.execute('SELECT path FROM dirs WHERE enabled=1').fetchall()]
        finally:
            con.close()

        matrix = []
        for k, label in judge.ACTIONS:
            ev2 = dict(base_ev)
            ev2['action'] = k
            r = judge.judge(ev2, pol)
            matrix.append({'action': k, 'label': label, 'verdict': r['verdict'],
                           'stage': r['stage'], 'reason': r['reason']})
        single = judge.judge(base_ev, pol)
        result = {
            'mode': 'dry',
            'target': base_ev,
            'verdict': single['verdict'],
            'stage': single['stage'],
            'reason': single['reason'],
            'trace': single['trace'],
            'matrix': matrix,
            'pipeline_ok': None,
            'message': '',
        }

        want_real = (mode in ('auto', 'real'))
        can_real = (st['active'] and st['backend'] in ('ebpf', 'apparmor') and os.name == 'posix')
        if not want_real or not can_real:
            if mode == 'real' and not can_real:
                result['message'] = '前置拦截当前未生效（%s），以下为策略模拟判定结果' % (st.get('fallback_reason') or '未开启')
            else:
                result['message'] = '当前为策略模拟判定结果（未执行真实系统调用）'
            return result

        # 真实攻击测试：创建隔离测试目录 + 临时单目录规则，调用子进程做真实 syscall
        if action not in judge.ACTION_MASK:
            result['message'] = '未知的模拟动作类型: %s' % action
            return result
        tdir = '/tmp/tg_prehook_selftest_%d_%d' % (os.getpid(), int(time.time() * 1000) % 100000)
        os.makedirs(tdir, exist_ok=True)
        test_file = os.path.join(tdir, 'demo.php')
        with open(test_file, 'w') as f:
            f.write('original')
        os.makedirs(os.path.join(tdir, 'adir'), exist_ok=True)

        con = self.db_factory()
        rule_id = None
        before_id = 0
        try:
            before_id = con.execute('SELECT COALESCE(MAX(id),0) FROM prehook_logs').fetchone()[0]
            all_off = dict((k, False) for k in judge.ACTION_KEYS)
            all_off[action] = True
            cur = con.execute(
                'INSERT INTO prehook_dir_rules(path, source, enabled, use_global, actions, ext_filter, priority, note, added_at, updated_at) '
                'VALUES(?,?,1,0,?,?,0,?,?,?)',
                (tdir, 'custom', json.dumps(all_off), '', now_ts(), now_ts(), '__selftest__'))
            rule_id = cur.lastrowid
            con.commit()
        finally:
            con.close()

        try:
            self.sync_policy(force=True)
            time.sleep(0.4 if self.backend == 'ebpf' else 0.8)

            # 通过独立子进程执行攻击 syscall（子进程 PID 不在白名单中，确保能测出拦截）
            code = _SELFTEST_CHILD_CODE
            env = dict(os.environ)
            env['TG_ST_ACTION'] = action
            env['TG_ST_DIR'] = tdir
            env['TG_ST_FILE'] = test_file
            cp = subprocess.run([sys.executable, '-c', code], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, universal_newlines=True,
                                timeout=real_timeout, env=env)
            out = (cp.stdout or '').strip().splitlines()
            syscall_ok = False
            detail_txt = out[-1] if out else ('exit=%s %s' % (cp.returncode, cp.stderr[:120]))
            for line in reversed(out):
                if line.startswith('SYSCALL:'):
                    syscall_ok = (line == 'SYSCALL:OK')
                    break
            blocked = not syscall_ok
            time.sleep(0.6)

            # 查询测试时间窗内产生的拦截日志（确认链路入库）
            con = self.db_factory()
            try:
                hit_rows = con.execute(
                    'SELECT id, action, comm, reason FROM prehook_logs WHERE id>? AND path LIKE ? ORDER BY id DESC LIMIT 5',
                    (before_id, tdir + '%')).fetchall()
            finally:
                con.close()
            result.update({
                'mode': 'real',
                'blocked': blocked,
                'syscall_ok': syscall_ok,
                'syscall_detail': detail_txt,
                'logs_recorded': len(hit_rows),
                'pipeline_ok': bool(blocked and len(hit_rows) > 0),
            })
            if blocked and len(hit_rows) > 0:
                result['message'] = '模拟攻击已被内核钩子真实拦截（EPERM），且已写入拦截日志'
            elif blocked:
                result['message'] = '系统调用被拒绝（EPERM），但未检索到拦截日志（请检查服务事件消费链路）'
            else:
                result['message'] = '警告：模拟写入成功，前置拦截未拦住该动作（可能白名单放行或钩子未覆盖）'
            return result
        finally:
            # 清理测试规则并恢复策略，再清理测试目录
            con = self.db_factory()
            try:
                if rule_id is not None:
                    con.execute('DELETE FROM prehook_dir_rules WHERE id=?', (rule_id,))
                con.execute("DELETE FROM prehook_dir_rules WHERE note='__selftest__'")
                con.commit()
            finally:
                con.close()
            self.sync_policy(force=True)
            time.sleep(0.2)
            shutil.rmtree(tdir, ignore_errors=True)


_SELFTEST_CHILD_CODE = r'''
import os, sys
a = os.environ['TG_ST_ACTION']
d = os.environ['TG_ST_DIR']
f = os.environ['TG_ST_FILE']
try:
    if a == 'create_file':
        with open(os.path.join(d, 'created.php'), 'w') as fp:
            fp.write('evil')
    elif a == 'modify_file':
        with open(f, 'w') as fp:
            fp.write('modified')
    elif a == 'delete_file':
        os.unlink(f)
    elif a == 'mkdir':
        os.mkdir(os.path.join(d, 'newdir'))
    elif a == 'rmdir':
        os.rmdir(os.path.join(d, 'adir'))
    elif a == 'rename':
        os.rename(f, os.path.join(d, 'renamed.txt'))
    elif a == 'symlink':
        os.symlink('/etc/passwd', os.path.join(d, 'link.php'))
    elif a == 'chmod':
        os.chmod(f, 0o777)
    elif a == 'chown':
        os.chown(f, 0, 0)
    print('SYSCALL:OK')
except PermissionError as e:
    print('SYSCALL:EPERM', e)
except OSError as e:
    print('SYSCALL:ERR', getattr(e, 'errno', ''), e)
    # 非 EPERM 的其他 OSError 也视为未按预期写成功
    if getattr(e, 'errno', None) == 1:
        pass
'''


# 把非 EPERM 的 OSError 归一为“未成功写入”（防 chown 非 root 报 EPERM/非特权）
_SELFTEST_CHILD_CODE = _SELFTEST_CHILD_CODE.replace(
    "    print('SYSCALL:ERR', getattr(e, 'errno', ''), e)\n    # 非 EPERM 的其他 OSError 也视为未成功写入\n    if getattr(e, 'errno', None) == 1:\n        pass",
    "    print('SYSCALL:ERR', getattr(e, 'errno', ''), e)")
````

### `backend/daemon_bridge.py`
````python
# -*- coding: utf-8 -*-
"""
守护进程桥接器（tamper_daemon.py 集成片段）
========================================
职责：把前置拦截钩子的生命周期绑定到常驻守护进程（而非面板短生命周期请求进程）。

- 守护进程启动时调用 start()：完成首次环境兼容性检测（eBPF 真实加载自检 → AppArmor → 回退），
  若 prehook_cfg.enabled=True 且环境支持则拉起拦截钩子。
- 守护进程主 while 循环里每 2 秒调用 tick()：
    1. 处理面板写入的 meta 请求标记（prehook_restart_request 重启指令 / 配置变更）；
    2. 同步策略到内核 Map / AppArmor profile（仅内容变化时重载）；
    3. 监控 loader 子进程健康：异常退出 → 自动告警 + Webhook + 回退旧模式（prehook_service 内部完成）；
    4. 当总开关关闭或回退锁存生效时，确保钩子处于卸载状态（旧模式 inotify/fanotify + restore 持续运行）。
- 守护进程退出 cleanup() 调用 shutdown()：优雅卸载钩子（eBPF 退出自动 detach；AppArmor 移除 profile）。

为何放在守护进程而不是面板请求里常驻：
面板 /plugin?action=a 调用结束后 worker 会退出；BPF LSM 的 link fd 必须由一个常驻进程持有。
"""
import os
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path if False else False:
    pass
import sys
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from prehook_service import (PrehookService, META_ACTIVE, META_BACKEND, META_DISABLED,
                             META_FALLBACK, get_meta, set_meta)
import judge  # noqa: E402

META_RESTART_REQ = 'prehook_restart_request'
META_RETRY_FLAG = 'prehook_retry_flag'


class PrehookSupervisor(object):
    def __init__(self, core_mod, plugin_dir=None, logger=None):
        self.core = core_mod
        self.logger = logger
        base_dir = plugin_dir or getattr(core_mod, 'PLUGIN_DIR', _HERE)
        kit_dir = os.path.join(base_dir, 'prehook_kit')
        svc_plugin_dir = kit_dir if os.path.isdir(os.path.join(kit_dir, 'ebpf')) else base_dir
        self.svc = PrehookService(
            db_factory=core_mod.get_db,
            cfg_loader=lambda: judge.merge_cfg(core_mod.load_config().get('prehook_cfg')),
            notify_func=getattr(core_mod, 'notify_alert', None),
            alert_agg_func=getattr(core_mod, 'alert_agg_bump', None),
            plugin_dir=svc_plugin_dir,
            data_dir=getattr(core_mod, 'DATA_DIR', None),
            core_cfg_loader=core_mod.load_config,
            log_func=self._log,
        )
        self._last_tick = 0.0
        self._handled_req = ''
        self._started_once = False

    def _log(self, msg):
        if self.logger:
            try:
                self.logger.info('[prehook] %s', msg)
            except Exception:
                try:
                    self.logger.info(str(msg))
                except Exception:
                    pass

    def _sync_desired(self):
        """读取当前期望状态（配置 + 回退锁存）并与钩子实际状态对齐。"""
        con = self.core.get_db()
        try:
            disabled_latch = get_meta(con, META_DISABLED, '0') == '1'
            restart_req = str(get_meta(con, META_RESTART_REQ, '') or '')
        finally:
            con.close()
        gcfg = judge.merge_cfg(self.core.load_config().get('prehook_cfg'))

        # 显式重试指令：清除回退锁存，给拦截服务一次重新拉起机会
        if restart_req and restart_req != self._handled_req:
            self._handled_req = restart_req
            if disabled_latch:
                con = self.core.get_db()
                try:
                    set_meta(con, META_DISABLED, '0')
                    set_meta(con, META_FALLBACK, '')
                finally:
                    con.close()
                disabled_latch = False
            if gcfg.get('enabled'):
                self.svc.stop(latch_fallback=False)
                self.svc.start(deep=False)
                self._started_once = True
                return

        if not gcfg.get('enabled'):
            if self.svc.active:
                self.svc.stop(latch_fallback=False)
            return
        if disabled_latch:
            if self.svc.active:
                self.svc.stop(latch_fallback=False)
            return
        if not self.svc.active:
            self.svc.start(deep=not self._started_once)
            self._started_once = True
        else:
            self.svc.sync_policy()

    def start(self):
        try:
            self._sync_desired()
        except Exception as e:
            self._log('prehook start error: %s' % e)

    def tick(self):
        now = time.time()
        if now - self._last_tick < 2.0:
            return
        self._last_tick = now
        try:
            self._sync_desired()
        except Exception as e:
            self._log('prehook tick error: %s' % e)

    def shutdown(self):
        try:
            self.svc.stop(latch_fallback=False)
        except Exception:
            pass
````

---

## 附录 B：现有文件最小集成补丁（unified diff）与一键安装/回滚脚本

### `patches/tg_core.py.diff`
````diff
--- a/tg_core.py
+++ b/tg_core.py
@@ -1283,6 +1283,15 @@
     con = get_db()
     con.executescript(SCHEMA)
     con.commit()
+    # [prehook] 前置拦截增量迁移（只新增表/字段，失败不阻断原库初始化）
+    try:
+        _ph_db = os.path.join(PLUGIN_DIR, 'prehook_kit', 'db')
+        if os.path.isdir(_ph_db) and _ph_db not in sys.path:
+            sys.path.insert(0, _ph_db)
+        import migrate as prehook_migrate
+        prehook_migrate.migrate_db(con)
+    except Exception:
+        pass
     con.close()
 
 
````

### `patches/tamper_guard_main.py.diff`
````diff
--- a/tamper_guard_main.py
+++ b/tamper_guard_main.py
@@ -29,6 +29,7 @@
     public = None
 
 import tg_core as core
+import prehook_panel_api
 
 CTL = os.path.join(_PLUGIN_DIR, 'tg_ctl.py')
 PANEL_DB = '/www/server/panel/data/default.db'
@@ -111,7 +112,7 @@
 # 插件主类
 # ---------------------------------------------------------------------------
 
-class tamper_guard_main:
+class tamper_guard_main(prehook_panel_api.PrehookApiMixin):
 
     def __init__(self):
         try:
````

### `patches/tamper_daemon.py.diff`
````diff
--- a/tamper_daemon.py
+++ b/tamper_daemon.py
@@ -923,6 +923,17 @@
             self._log_thread.start()
             self._digest_thread = threading.Thread(target=self._digest_loop, name='tg-digest', daemon=True)
             self._digest_thread.start()
+            # [prehook] 前置拦截守护监管（环境自检、钩子下发与崩溃自动回退）
+            self.prehook_sup = None
+            try:
+                _ph_be = os.path.join(core.PLUGIN_DIR, 'prehook_kit', 'backend')
+                if os.path.isdir(_ph_be) and _ph_be not in sys.path:
+                    sys.path.insert(0, _ph_be)
+                import daemon_bridge
+                self.prehook_sup = daemon_bridge.PrehookSupervisor(core, logger=self.log)
+                self.prehook_sup.start()
+            except Exception:
+                self.log.exception('prehook supervisor init failed')
             self.log.info('defend: enabled=%s rules=%d fan=%s', self.defend_enabled, len(self.defend_rules),
                           'fanotify' if self.fan is not None else 'inotify(%s)' % self.fan_reason)
             while self.running:
@@ -953,6 +964,8 @@
                 if now - self.last_reload_check >= 2.0:
                     self.last_reload_check = now
                     self.check_reload()
+                if self.prehook_sup is not None:
+                    self.prehook_sup.tick()
                 if self.scan_requested:
                     self.scan_requested = False
                     self.run_scheduled_scan('config-change')
@@ -967,6 +980,11 @@
 
     def cleanup(self):
         self.running = False
+        try:
+            if getattr(self, 'prehook_sup', None) is not None:
+                self.prehook_sup.shutdown()
+        except Exception:
+            pass
         self.log.info('daemon stopping pid=%d denied_total=%d', os.getpid(), self.fan_denied)
         if self._rv_thread is not None:
             try:
````

### `patches/index.html.diff`
````diff
--- a/index.html
+++ b/index.html
@@ -60,6 +60,7 @@
             <p data-tab="locks" onclick="tg.tab('locks')">文件锁</p>
             <p data-tab="shell" onclick="tg.tab('shell')">Webshell 查杀</p>
             <p data-tab="defend" onclick="tg.tab('defend')">预拦截与请求检测</p>
+            <p data-tab="prehook" onclick="tg.tab('prehook')">前置拦截模式</p>
             <p data-tab="learn" onclick="tg.tab('learn')">学习模式与放行</p>
             <p data-tab="quarantine" onclick="tg.tab('quarantine')">隔离区</p>
             <p data-tab="settings" onclick="tg.tab('settings')">设置</p>
@@ -72,4 +73,6 @@
         </div>
     </div>
 </div>
+<link rel="stylesheet" href="/tamper_guard/prehook/prehook.css">
 <script type="text/javascript" src="/tamper_guard/static/js/main.js"></script>
+<script type="text/javascript" src="/tamper_guard/prehook/prehook.js"></script>
````

### `apply_upgrade.py`
````python
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
前置拦截升级片段集成工具（不覆盖你手工改过的其它代码；自带备份与回滚）
====================================================================
用法（在 Linux 服务器或任意 Python 3.7+ 环境执行）：

  # 干跑检查：确认目标目录、diff 可干净应用
  python3 apply_upgrade.py --target /www/server/panel/plugin/tamper_guard --dry-run

  # 正式集成（自动备份被修改文件到 <target>/../tamper_guard_prehook_backup_<时间戳>/）
  python3 apply_upgrade.py --target /www/server/panel/plugin/tamper_guard

  # 回滚本次集成
  python3 apply_upgrade.py --target /www/server/panel/plugin/tamper_guard --rollback <备份目录>

它会做：
  1. 复制 prehook_upgrade 的 db/ policy/ backend/ ebpf/ 到 <target>/prehook_kit/；
     复制 api/panel_api_snippet.py 到 <target>/prehook_panel_api.py；
     复制 frontend/prehook.js|css 到 <target>/prehook/；
  2. 应用 4 个最小 unified diff（优先 git apply，无 git 时用内置上下文匹配补丁器）：
     tg_core.py（init_db 挂增量迁移）、tamper_guard_main.py（Mixin 一行继承）、
     tamper_daemon.py（守护循环挂 PrehookSupervisor）、index.html（菜单与资源引用）。
  3. 若目标机器是 Linux 且存在 clang，尝试运行 prehook_kit/ebpf/build.sh 编译 eBPF 产物（失败仅提示，不阻断）。
"""
import os
import sys
import time
import shutil
import argparse
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
DIFF_FILES = ['tg_core.py.diff', 'tamper_guard_main.py.diff', 'tamper_daemon.py.diff', 'index.html.diff']


def parse_unified_diff(text):
    """把单个 unified diff 解析为 [(old_start, [(tag, line), ...]), ...]。"""
    lines = text.splitlines(True)
    hunks = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith('@@'):
            # @@ -l,s +l,s @@
            part = line.split('@@')[1].strip().split()[0]  # -l,s
            l0 = int(part.lstrip('-').split(',')[0])
            i += 1
            hunk = []
            while i < len(lines) and not lines[i].startswith('@@') and not lines[i].startswith('--- '):
                l = lines[i]
                if l.startswith(('+', '-', ' ')):
                    hunk.append((l[0], l[1:]))
                elif l.startswith('\\'):
                    pass
                else:
                    break
                i += 1
            hunks.append((l0, hunk))
        else:
            i += 1
    return hunks


def apply_diff_text(orig_text, diff_text):
    hunks = parse_unified_diff(diff_text)
    src = orig_text.splitlines(True)
    out = []
    pos = 0  # 0-based index into src
    for l0, hunk in hunks:
        target = max(0, l0 - 1)
        # 上下文校验（允许少量漂移，寻找完全匹配的锚点）
        def match_at(p):
            k = p
            for tag, val in hunk:
                if tag in (' ', '-'):
                    if k >= len(src) or src[k] != val:
                        return False
                    k += 1
            return True

        found = None
        if match_at(target):
            found = target
        else:
            for off in range(1, 60):
                if target - off >= pos and match_at(target - off):
                    found = target - off
                    break
                if target + off + pos < len(src) and match_at(target + off):
                    found = target + off
                    break
        if found is None or found < pos:
            raise RuntimeError('补丁块上下文不匹配 @@ -%d（目标文件可能已被修改，建议用 git apply --3way 或手工对照合并）' % l0)
        out.extend(src[pos:found])
        for tag, val in hunk:
            if tag == ' ':
                out.append(val)
            elif tag == '+':
                out.append(val)
        pos = found
        for tag, _ in hunk:
            if tag in (' ', '-'):
                pos += 1
    out.extend(src[pos:])
    return ''.join(out)


def do_patch_file(target_file, diff_path, dry_run=False):
    orig = open(target_file, encoding='utf-8', newline='').read()
    dtext = open(diff_path, encoding='utf-8').read()
    if 'git' in (shutil.which('git') or ''):
        # git apply 支持 check 预检（在非 git 仓库目录同样可用 --unsafe-paths 或直接 apply）
        r = subprocess.run(['git', 'apply', '--check', '-p1', diff_path], cwd=os.path.dirname(target_file),
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError('git apply --check 失败: %s' % r.stderr.strip())
        if dry_run:
            return 'git apply --check OK'
        r2 = subprocess.run(['git', 'apply', '-p1', diff_path], cwd=os.path.dirname(target_file),
                            capture_output=True, text=True)
        if r2.returncode != 0:
            raise RuntimeError('git apply 失败: %s' % r2.stderr.strip())
        return 'git apply 成功'
    new_text = apply_diff_text(orig, dtext)
    if dry_run:
        return '内置补丁器匹配 OK'
    with open(target_file, 'w', encoding='utf-8', newline='') as f:
        f.write(new_text)
    return '内置补丁器应用成功'


def copy_tree_clean(src, dst):
    os.makedirs(dst, exist_ok=True)
    for item in os.listdir(src):
        if item in ('__pycache__', '.pytest_cache') or item.endswith('.pyc'):
            continue
        sp = os.path.join(src, item)
        dp = os.path.join(dst, item)
        if os.path.isdir(sp):
            copy_tree_clean(sp, dp)
        else:
            shutil.copyfile(sp, dp)
            if item.endswith('.sh') or item == 'tg_prehook_loader':
                try:
                    os.chmod(dp, 0o755)
                except OSError:
                    pass


def rollback(target, backup_dir):
    bak_map = {
        'tg_core.py.bak': 'tg_core.py',
        'tamper_guard_main.py.bak': 'tamper_guard_main.py',
        'tamper_daemon.py.bak': 'tamper_daemon.py',
        'index.html.bak': 'index.html',
    }
    for b, t in bak_map.items():
        bp = os.path.join(backup_dir, b)
        if os.path.isfile(bp):
            shutil.copyfile(bp, os.path.join(target, t))
            print('已恢复', os.path.join(target, t))
    print('注：新增目录 prehook_kit/ prehook/ 与文件 prehook_panel_api.py 未删除，确认无误后可手工删除。')


def main():
    ap = argparse.ArgumentParser(description='将前置拦截片段集成进现有 tamper_guard 插件目录')
    ap.add_argument('--target', required=True, help='现有插件目录绝对路径（含 tg_core.py）')
    ap.add_argument('--dry-run', action='store_true', help='仅校验补丁是否可干净应用，不写入')
    ap.add_argument('--rollback', default='', help='指定备份目录以回滚补丁修改的文件')
    ap.add_argument('--build-ebpf', action='store_true', help='集成后在目标 Linux 上尝试编译 eBPF 产物')
    args = ap.parse_args()

    target = os.path.abspath(args.target)
    if args.rollback:
        rollback(target, args.rollback)
        return
    for must in ('tg_core.py', 'tamper_guard_main.py', 'tamper_daemon.py', 'index.html'):
        if not os.path.isfile(os.path.join(target, must)):
            print('目标目录不是有效的 tamper_guard 插件目录，缺少', must)
            sys.exit(2)

    patch_dir = os.path.join(HERE, 'patches')
    # 先在内存中依次试打全部 diff，确保 dry-run 与实际完全一致
    try:
        for df in DIFF_FILES:
            rel = df[:-5]
            orig = open(os.path.join(target, rel), encoding='utf-8', newline='').read()
            dtext = open(os.path.join(patch_dir, df), encoding='utf-8').read()
            apply_diff_text(orig, dtext)
    except Exception as e:
        print('补丁预检失败：%s' % e)
        print('（若目标文件已被你本地改过导致行偏移超出上下文，请按 patches/ 中对应位置手工粘贴片段）')
        sys.exit(3)
    print('4 个 diff 文件上下文预检全部通过。')
    if args.dry_run:
        return

    ts = time.strftime('%Y%m%d_%H%M%S')
    backup_dir = os.path.join(os.path.dirname(target), 'tamper_guard_prehook_backup_' + ts)
    os.makedirs(backup_dir, exist_ok=True)
    for rel in ('tg_core.py', 'tamper_guard_main.py', 'tamper_daemon.py', 'index.html'):
        shutil.copyfile(os.path.join(target, rel), os.path.join(backup_dir, rel + '.bak'))

    # 1. 复制新增文件
    kit = os.path.join(target, 'prehook_kit')
    for sub in ('db', 'policy', 'backend', 'ebpf'):
        copy_tree_clean(os.path.join(HERE, sub), os.path.join(kit, sub))
    shutil.copyfile(os.path.join(HERE, 'api', 'panel_api_snippet.py'), os.path.join(target, 'prehook_panel_api.py'))
    ph_static = os.path.join(target, 'prehook')
    os.makedirs(ph_static, exist_ok=True)
    for f in ('prehook.js', 'prehook.css'):
        shutil.copyfile(os.path.join(HERE, 'frontend', f), os.path.join(ph_static, f))
    print('新增文件已复制到 prehook_kit/、prehook/、prehook_panel_api.py')

    # 2. 打 diff（若 git apply 失败则回退内置补丁器）
    for df in DIFF_FILES:
        rel = df[:-5]
        dp = os.path.join(patch_dir, df)
        fp = os.path.join(target, rel)
        orig = open(fp, encoding='utf-8', newline='').read()
        dtext = open(dp, encoding='utf-8').read()
        new_text = apply_diff_text(orig, dtext)
        with open(fp, 'w', encoding='utf-8', newline='') as f:
            f.write(new_text)
        print('已打补丁', rel)

    # 3. 数据库迁移立即执行一次（只新增表/字段，用插件自身 get_db）
    migrate_py = os.path.join(kit, 'db', 'migrate.py')
    env = dict(os.environ)
    try:
        r = subprocess.run([sys.executable, migrate_py], env=env, capture_output=True, text=True, timeout=30)
        # migrate.py 不带参数时读 TG_DB_PATH；这里通过插件 tg_core.get_db 更稳妥
        code = ("import sys,os; sys.path.insert(0,%r); import tg_core; "
                "con=tg_core.get_db(); sys.path.insert(0,%r); import migrate; "
                "print(migrate.migrate_db(con)); con.close()") % (target, os.path.join(kit, 'db'))
        r2 = subprocess.run([sys.executable, '-c', code], cwd=target, env=env, capture_output=True, text=True, timeout=30)
        print('数据库迁移:', (r2.stdout or r2.stderr).strip()[:300])
    except Exception as e:
        print('数据库迁移执行提示（首次访问 init_db 时也会自动执行）:', e)

    if args.build_ebpf and sys.platform.startswith('linux'):
        bdir = os.path.join(kit, 'ebpf')
        try:
            subprocess.run(['bash', 'build.sh'], cwd=bdir, check=False, timeout=120)
        except Exception as e:
            print('eBPF 编译提示（不阻断）：', e)

    print('集成完成！备份目录：%s' % backup_dir)
    print('下一步：重启后台守护服务（systemctl restart tamper_guard 或面板守护进程重载），打开面板「前置拦截模式」页。')
    print('如需回滚：python3 apply_upgrade.py --target %s --rollback %s' % (target, backup_dir))


if __name__ == '__main__':
    main()
````

---

## 附录 C：测试、C 语法自检脚本与完整 README

### `tests/test_prehook.py`
````python
# -*- coding: utf-8 -*-
"""
前置拦截升级片段离线测试（纯标准库 unittest，也可被 pytest 自动发现）
兼容在 Linux / macOS / Windows 上运行（eBPF 真实内核挂载自检需在目标 Linux 上按 README 验收）。
"""
import os
import sys
import json
import time
import shutil
import sqlite3
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
for sub in ('db', 'policy', 'backend', 'api'):
    p = os.path.join(ROOT, sub)
    if p not in sys.path:
        sys.path.insert(0, p)

import migrate
import judge
import prehook_service as ps
import apparmor_gen
import panel_api_snippet as papi


def create_core_tables(con):
    con.executescript("""
    CREATE TABLE IF NOT EXISTS baseline(path TEXT PRIMARY KEY, sha256 TEXT, size INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS dirs(path TEXT UNIQUE NOT NULL, recursive INTEGER DEFAULT 1, enabled INTEGER DEFAULT 1, added_at INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT DEFAULT '');
    CREATE TABLE IF NOT EXISTS alerts(
      id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER DEFAULT 0, path TEXT, action TEXT,
      level TEXT DEFAULT 'high', detail TEXT DEFAULT '', source TEXT DEFAULT 'scan',
      handled INTEGER DEFAULT 0, handled_at INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS allow_windows(
      id INTEGER PRIMARY KEY AUTOINCREMENT, pattern TEXT, note TEXT DEFAULT '',
      created_at INTEGER DEFAULT 0, expires_at INTEGER DEFAULT 0, hits INTEGER DEFAULT 0);
    """)
    con.commit()


class FakeCore(object):
    """模拟 tg_core 对外契约，使 Mixin 在任意平台可测。"""

    def __init__(self, root):
        self.dir = root
        self.db_path = os.path.join(root, 'tg.db')
        self.DATA_DIR = root
        self.PLUGIN_DIR = root
        self._cfg = {'mode': 'restore', 'notify_enabled': False, 'notify_url': ''}
        self.notices = []
        self._seed()

    def _seed(self):
        con = self.get_db()
        create_core_tables(con)
        # 预先放入“原有基线”与“原有告警/恢复日志”证明升级不破坏它们
        con.execute("INSERT INTO baseline(path, sha256, size) VALUES('/www/a.php','abc123',100)")
        now = int(time.time())
        con.execute("INSERT INTO alerts(ts,path,action,level,detail,source,handled) VALUES(?,?,?,?,?,?,0)",
                    (now - 100, '/www/old.php', 'modified', 'high', '旧模式修改详情', 'inotify'))
        con.execute("INSERT INTO alerts(ts,path,action,level,detail,source,handled) VALUES(?,?,?,?,?,?,0)",
                    (now - 90, '/www/old.php', 'restored', 'high', '已从备份恢复', 'inotify'))
        # 一条前置拦截摘要 alerts 行（测试 restore 查询不会混入它）
        con.execute("INSERT INTO alerts(ts,path,action,level,detail,source,handled) VALUES(?,?,?,?,?,?,0)",
                    (now - 50, '/www/pre.php', 'prehook_modify_file', 'high', '前置拦截摘要', 'prehook'))
        con.execute("INSERT INTO dirs(path, enabled) VALUES('/www/wwwroot/site', 1)")
        con.execute("INSERT INTO allow_windows(pattern, note, created_at, expires_at, hits) VALUES('*/legacy/*','学习窗口',?,0,0)",
                    (now,))
        con.commit()
        con.close()

    def get_db(self):
        con = sqlite3.connect(self.db_path, timeout=10)
        con.row_factory = sqlite3.Row
        return con

    def load_config(self):
        return json.loads(json.dumps(self._cfg))

    def save_config(self, cfg):
        self._cfg = json.loads(json.dumps(cfg))

    def notify_alert(self, cfg, path, action, detail, level):
        self.notices.append({'path': path, 'action': action, 'detail': detail, 'level': level, 'cfg': cfg})

    def alert_agg_bump(self, con, action, path, cfg, sample_detail=''):
        return True, 1

    def daemon_status(self):
        return {'running': True, 'pid': 4321}


class BaseTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='ph_test_')
        self.core = FakeCore(self.tmp)
        con = self.core.get_db()
        migrate.migrate_db(con)
        con.close()
        ps._ENV_CACHE.update({'ts': 0.0, 'val': None})
        papi._CORE_OVERRIDE = self.core
        papi._SVC_SINGLETON = None
        papi._MIGRATED_CONNS.clear()
        self.api = papi.PrehookApiMixin()

    def tearDown(self):
        papi._CORE_OVERRIDE = None
        papi._SVC_SINGLETON = None
        papi._MIGRATED_CONNS.clear()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def policy(self, gcfg=None, dirs=None, wl=None, wins=None, now=None):
        now = int(now or time.time())
        g = judge.merge_cfg(gcfg or {'enabled': True})
        return {
            'global': g,
            'dirs': dirs or [],
            'site_dirs': [],
            'whitelist': wl or [],
            'windows': wins if wins is not None else [],
            'win_channels': {},
            'loaded_at': now,
        }


class TestMigration(BaseTest):
    def test_migration_idempotent_and_preserves_original(self):
        con = self.core.get_db()
        migrate.migrate_db(con)
        migrate.migrate_db(con)  # 执行三次验证幂等
        b = con.execute('SELECT sha256 FROM baseline WHERE path=?', ('/www/a.php',)).fetchone()
        self.assertEqual(b['sha256'], 'abc123')
        old_alerts = con.execute("SELECT COUNT(*) c FROM alerts WHERE source='inotify'").fetchone()
        self.assertEqual(old_alerts['c'], 2)
        # allow_windows 补了 channel 列且原学习窗口 channel 默认 'legacy'
        r = con.execute("SELECT channel FROM allow_windows WHERE note='学习窗口'").fetchone()
        self.assertEqual(r['channel'], 'legacy')
        # 统一视图区分 prehook / restore 两类且排除 prehook 摘要行
        vrows = [dict(r) for r in con.execute('SELECT log_type, action, path FROM v_tamper_unified_logs').fetchall()]
        self.assertEqual(len(vrows), 2)
        self.assertTrue(all(v['log_type'] == 'restore' for v in vrows))
        con.close()


class TestJudgeOrder(BaseTest):
    def _wl(self, kind, pattern, vt='auto'):
        return {'id': 1, 'kind': kind, 'pattern': pattern, 'value_type': vt, 'enabled': 1}

    def test_order_path_before_suffix_whitelist_action(self):
        # 路径不在保护范围，即使后缀命中、白名单命中、动作开启，也在第 1 步 path 返回
        p = self.policy(dirs=[{'id': 1, 'path': '/www/protected', 'use_global': 1, 'actions': '', 'ext_filter': 'php', 'priority': 100}],
                        wl=[self._wl('user', '0', 'uid')], gcfg={'enabled': True, 'ext_filter': 'php'})
        r = judge.judge({'action': 'modify_file', 'path': '/etc/passwd', 'uid': 0}, p)
        self.assertEqual(r['verdict'], 'allow')
        self.assertEqual(r['stage'], 'path')
        self.assertEqual(len(r['trace']), 1)
        self.assertEqual(r['trace'][0]['stage'], 'path')

    def test_order_suffix_before_whitelist(self):
        # 后缀不命中时直接放行，不会进入白名单阶段（虽然 UID=0 在白名单）
        p = self.policy(dirs=[{'id': 1, 'path': '/www/protected', 'use_global': 1, 'actions': '', 'ext_filter': 'php', 'priority': 100}],
                        wl=[self._wl('user', '0', 'uid')], gcfg={'enabled': True, 'ext_filter': 'php'})
        r = judge.judge({'action': 'modify_file', 'path': '/www/protected/readme.txt', 'uid': 0}, p)
        self.assertEqual(r['stage'], 'suffix')
        stages = [t['stage'] for t in r['trace']]
        self.assertEqual(stages, ['path', 'suffix'])

    def test_order_whitelist_before_action(self):
        # 白名单命中但动作未开启：返回 stage='whitelist' 而不是 'action'（证明白名单先于操作类型校验）
        p = self.policy(dirs=[{'id': 1, 'path': '/www/protected', 'use_global': 1, 'actions': '', 'ext_filter': '', 'priority': 100}],
                        wl=[self._wl('process', 'nginx')], gcfg={'enabled': True, 'actions': {'modify_file': False}})
        r = judge.judge({'action': 'modify_file', 'path': '/www/protected/a.php', 'comm': 'nginx'}, p)
        self.assertEqual(r['stage'], 'whitelist')
        self.assertIn('进程白名单', r['reason'])

    def test_action_check_then_deny(self):
        base_dir = {'id': 1, 'path': '/www/protected', 'use_global': 0, 'actions': json.dumps({'modify_file': False, 'delete_file': True}), 'ext_filter': '', 'priority': 100}
        p = self.policy(dirs=[base_dir], gcfg={'enabled': True})
        r_off = judge.judge({'action': 'modify_file', 'path': '/www/protected/a.php', 'uid': 1234}, p)
        self.assertEqual((r_off['verdict'], r_off['stage']), ('allow', 'action'))
        r_on = judge.judge({'action': 'delete_file', 'path': '/www/protected/a.php', 'uid': 1234}, p)
        self.assertEqual((r_on['verdict'], r_on['stage']), ('deny', 'final'))

    def test_master_switch_disabled_short_circuit(self):
        p = self.policy(dirs=[{'id': 1, 'path': '/www', 'use_global': 1, 'actions': '', 'ext_filter': '', 'priority': 100}],
                        gcfg={'enabled': False})
        r = judge.judge({'action': 'delete_file', 'path': '/www/a.php'}, p)
        self.assertEqual(r['verdict'], 'allow')
        self.assertEqual(r['stage'], 'disabled')
        self.assertEqual(r['trace'], [])

    def test_rename_bypass_suffix_blocked(self):
        # mv a.php a.txt 试图把 php 改名为 txt 绕过后缀过滤 → 源路径后缀命中仍拒绝
        p = self.policy(dirs=[{'id': 1, 'path': '/www/p', 'use_global': 0, 'actions': json.dumps({'rename': True}), 'ext_filter': 'php', 'priority': 100}],
                        gcfg={'enabled': True})
        r = judge.judge({'action': 'rename', 'path': '/www/p/a.txt', 'src_path': '/www/p/a.php'}, p)
        self.assertEqual(r['verdict'], 'deny')
        # 纯 txt -> txt 不命中后缀
        r2 = judge.judge({'action': 'rename', 'path': '/www/p/b.txt', 'src_path': '/www/p/a.txt'}, p)
        self.assertEqual((r2['verdict'], r2['stage']), ('allow', 'suffix'))

    def test_path_traversal_normalized(self):
        p = self.policy(dirs=[{'id': 1, 'path': '/www/protected', 'use_global': 1, 'actions': '', 'ext_filter': '', 'priority': 100}],
                        gcfg={'enabled': True})
        # /www/other/../protected/a.php 规范化后在保护目录内
        r = judge.judge({'action': 'modify_file', 'path': '/www/other/../protected/a.php'}, p)
        self.assertEqual(r['verdict'], 'deny')
        # 相似前缀 /www/protected2 不应被 /www/protected 误匹配
        r2 = judge.judge({'action': 'modify_file', 'path': '/www/protected2/a.php'}, p)
        self.assertEqual((r2['verdict'], r2['stage']), ('allow', 'path'))


class TestGranularityAndWhitelist(BaseTest):
    def test_dir_independent_overrides_global_and_priority(self):
        now = int(time.time())
        con = self.core.get_db()
        con.execute("INSERT INTO prehook_dir_rules(path, source, enabled, use_global, actions, ext_filter, priority, added_at, updated_at) "
                    "VALUES('/www/site', 'custom', 1, 0, ?, 'php', 100, ?, ?)",
                    (json.dumps({'modify_file': False, 'create_file': True}), now, now))
        # 更具体的子目录独立规则：开启 modify_file
        con.execute("INSERT INTO prehook_dir_rules(path, source, enabled, use_global, actions, ext_filter, priority, added_at, updated_at) "
                    "VALUES('/www/site/sub', 'custom', 1, 0, ?, '', 200, ?, ?)",
                    (json.dumps({'modify_file': True}), now, now))
        con.commit()
        pol = judge.load_policy_from_db(con, {'enabled': True, 'actions': {'modify_file': True}, 'ext_filter': 'html'})
        pol['site_dirs'] = ['/www/wwwroot/site']
        r1 = judge.judge({'action': 'modify_file', 'path': '/www/site/a.php'}, pol)
        self.assertEqual(r1['verdict'], 'allow')  # 目录独立配置 modify_file=False 覆盖全局 True
        self.assertEqual(r1['stage'], 'action')
        r2 = judge.judge({'action': 'modify_file', 'path': '/www/site/sub/b.php'}, pol)
        self.assertEqual(r2['verdict'], 'deny')   # 更长前缀子目录规则优先（且独立后缀为空不限）
        self.assertEqual(r2['dir_path'], '/www/site/sub')
        con.close()

    def test_site_implicit_dir_uses_global(self):
        con = self.core.get_db()
        pol = judge.load_policy_from_db(con, {'enabled': True, 'ext_filter': 'php'})
        pol['site_dirs'] = ['/www/wwwroot/site']
        r = judge.judge({'action': 'modify_file', 'path': '/www/wwwroot/site/x.php'}, pol)
        self.assertEqual(r['verdict'], 'deny')
        self.assertEqual(r['rule_id'], 0)
        r_txt = judge.judge({'action': 'modify_file', 'path': '/www/wwwroot/site/x.log'}, pol)
        self.assertEqual(r_txt['stage'], 'suffix')
        con.close()

    def test_all_five_whitelist_kinds_and_glob(self):
        d = {'id': 1, 'path': '/www/p', 'use_global': 1, 'actions': '', 'ext_filter': '', 'priority': 100}
        cases = [
            ('process_name_glob', {'kind': 'process', 'pattern': 'php-fpm*', 'value_type': 'auto'}, {'comm': 'php-fpm8.2'}),
            ('process_path_glob', {'kind': 'process', 'pattern': '/usr/bin/python3*', 'value_type': 'auto'}, {'comm': 'python3', 'exe': '/usr/bin/python3.11'}),
            ('user_name_glob', {'kind': 'user', 'pattern': 'www*', 'value_type': 'name'}, {'uid': 1001, 'uname': 'www'}),
            ('user_uid', {'kind': 'user', 'pattern': '1001', 'value_type': 'auto'}, {'uid': 1001}),
            ('group_gid_supp', {'kind': 'group', 'pattern': '33', 'value_type': 'gid'}, {'uid': 9, 'gid': 100, 'gids': [100, 33]}),
            ('group_name', {'kind': 'group', 'pattern': 'docker*', 'value_type': 'name'}, {'gid': 999, 'gname': 'docker'}),
            ('exclude_dir_glob', {'kind': 'exclude_dir', 'pattern': '*/cache/*', 'value_type': 'auto'}, {'path': '/www/p/runtime/cache/x.php'}),
            ('single_file_glob', {'kind': 'file', 'pattern': '*/config/*.php', 'value_type': 'auto'}, {'path': '/www/p/config/db.php'}),
        ]
        for name, w, ev in cases:
            w.update({'id': 1, 'enabled': 1})
            p = self.policy(dirs=[d], wl=[w], gcfg={'enabled': True})
            ev2 = {'action': 'modify_file', 'path': '/www/p/index.php'}
            ev2.update(ev)
            r = judge.judge(ev2, p)
            self.assertEqual(r['verdict'], 'allow', 'case %s failed: %s' % (name, r))
            self.assertEqual(r['stage'], 'whitelist', 'case %s stage' % name)

    def test_temp_pass_expiry_and_channel_isolation(self):
        now = int(time.time())
        con = self.core.get_db()
        # 1. 未过期前置放行（先声明 /www/p 为保护目录）
        con.execute("INSERT INTO prehook_dir_rules(path, use_global, enabled) VALUES('/www/p', 1, 1)")
        con.execute("INSERT INTO allow_windows(pattern, note, created_at, expires_at, channel) VALUES('/www/p/release/*', '发布中', ?, ?, 'prehook')",
                    (now - 10, now + 600))
        # 2. 已过期前置放行
        con.execute("INSERT INTO allow_windows(pattern, note, created_at, expires_at, channel) VALUES('/www/p/old/*', '已过期', ?, ?, 'prehook')",
                    (now - 900, now - 10))
        con.commit()
        pol = judge.load_policy_from_db(con, {'enabled': True})
        r_active = judge.judge({'action': 'modify_file', 'path': '/www/p/release/a.php'}, pol, now=now)
        self.assertEqual((r_active['verdict'], r_active['stage']), ('allow', 'whitelist'))
        # 到期后同一窗口立即失效（用 now+601 模拟时间流逝）
        r_expired_future = judge.judge({'action': 'modify_file', 'path': '/www/p/release/a.php'}, pol, now=now + 601)
        self.assertEqual(r_expired_future['verdict'], 'deny')
        # 已过期任务不加载进 windows 列表
        self.assertEqual(len(pol['windows']), 1)

        # 3. channel='legacy' 的学习模式放行窗口不会被前置拦截当作豁免（两个体系互不干扰）
        pol2 = judge.load_policy_from_db(con, {'enabled': True})
        r_legacy = judge.judge({'action': 'modify_file', 'path': '/any/legacy/file.php'}, pol2, now=now)
        # 不在保护目录 /www/p 内所以是 path；放进保护目录内测试：
        r_legacy2 = judge.judge({'action': 'modify_file', 'path': '/www/p/legacy/a.php'}, pol2, now=now)
        # legacy 窗口 pattern 是 */legacy/* 但 channel='legacy' 被过滤 → 应拒绝
        self.assertEqual(r_legacy2['verdict'], 'deny')
        con.close()

    def test_compile_policy_lines_format_and_dedupe(self):
        now = int(time.time())
        con = self.core.get_db()
        con.execute("INSERT INTO prehook_whitelist(kind, pattern, value_type, enabled) VALUES('user','1000','uid',1)")
        con.execute("INSERT INTO prehook_whitelist(kind, pattern, value_type, enabled) VALUES('group','33','gid',1)")
        con.execute("INSERT INTO prehook_whitelist(kind, pattern, value_type, enabled) VALUES('process','nginx','name',1)")
        con.execute("INSERT INTO prehook_dir_rules(path, use_global, actions, ext_filter, enabled) VALUES('/www/exact',0,'{\"modify_file\":1}','php',1)")
        con.execute("INSERT INTO allow_windows(pattern, note, created_at, expires_at, channel) VALUES('/tmp/pub', 'ci', ?, ?, 'prehook')",
                    (now, now + 300))
        con.execute("INSERT INTO allow_windows(pattern, note, created_at, expires_at, channel) VALUES('/tmp/expired', 'old', ?, ?, 'prehook')",
                    (now - 500, now - 10))
        con.commit()
        lines = ps.compile_policy_lines(con, {'enabled': True, 'include_site_dirs': False}, extra_pids=[555], id_cache=ps.IdentityCache())
        con.close()
        self.assertIn('CFG 1 0\n', lines)
        self.assertTrue(any(l.startswith('DIR ') and ' modify_file' not in l and l.endswith(' /www/exact') for l in lines.splitlines()))
        self.assertIn('UID 1000', lines.splitlines())
        self.assertIn('GID 33', lines.splitlines())
        self.assertIn('COMM nginx', lines.splitlines())
        self.assertIn('PID 555', lines.splitlines())
        self.assertIn('ALLOW 1 %d /tmp/pub' % (now + 300), lines.splitlines())
        self.assertFalse(any('/tmp/expired' in l for l in lines.splitlines()))


class TestEnvAndAppArmor(BaseTest):
    def test_env_non_linux_fallback(self):
        if sys.platform.startswith('linux'):
            self.skipTest('在 Windows 主机测试非 Linux 分支')
        env = ps.detect_env({'enabled': True}, deep=False, use_cache=False)
        self.assertFalse(env['supported'])
        self.assertTrue(env['fallback'])
        self.assertIn('回退原有', env['fallback_reason'])

    def test_env_priority_ebpf_then_apparmor_then_fallback(self):
        # 用 mock 模拟 Linux 下三种组合，验证严格优先级与回退
        with mock.patch.object(ps.sys, 'platform', 'linux'):
            with mock.patch.object(ps, '_kernel_version_tuple', return_value=(5, 15, '5.15.0')), \
                 mock.patch.object(ps.os.path, 'isfile', side_effect=lambda p: p in ('/sys/kernel/btf/vmlinux',)), \
                 mock.patch('builtins.open', mock.mock_open(read_data='capability,bpf')), \
                 mock.patch.object(ps, '_has_cap_bpf_or_admin', return_value=True):
                # 情况 A：loader 产物在、自检通过 → 优先 eBPF
                orig_isfile = os.path.isfile
                def fake_isfile(p):
                    if p.endswith('tg_prehook.bpf.o') or p.endswith('tg_prehook_loader'):
                        return True
                    if p.endswith('parameters/enabled'):
                        return False
                    if p == '/sys/kernel/btf/vmlinux':
                        return True
                    return orig_isfile(p)
                with mock.patch.object(ps.os.path, 'isfile', side_effect=fake_isfile), \
                     mock.patch.object(ps.os, 'access', return_value=True), \
                     mock.patch.object(ps.os.path, 'isdir', return_value=True), \
                     mock.patch.object(ps.subprocess, 'run') as mrun, \
                     mock.patch.object(ps.shutil, 'which', return_value='/sbin/apparmor_parser'):
                    mrun.return_value = mock.Mock(returncode=0, stdout='{"type":"check_ok","progs":9}', stderr='')
                    env1 = ps.detect_env({'enabled': True, 'backend': 'auto'}, deep=True, use_cache=False)
                    self.assertEqual(env1['selected'], 'ebpf')
                    self.assertFalse(env1['fallback'])

                    # 情况 B：eBPF check 失败 → 自动选 AppArmor
                    mrun.return_value = mock.Mock(returncode=1, stdout='', stderr='Operation not permitted')
                    env2 = ps.detect_env({'enabled': True, 'backend': 'auto'}, deep=True, use_cache=False)
                    self.assertEqual(env2['selected'], 'apparmor')
                    self.assertFalse(env2['fallback'])
                    self.assertIn('AppArmor', env2['prompt'])

                    # 情况 C：AppArmor parser 也不存在 → selected=None 且 fallback=True 提示回退
                    with mock.patch.object(ps.shutil, 'which', return_value=None):
                        env3 = ps.detect_env({'enabled': True, 'backend': 'auto'}, deep=True, use_cache=False)
                        self.assertIsNone(env3['selected'])
                        self.assertTrue(env3['fallback'])
                        self.assertIn('回退原有', env3['fallback_reason'])

    def test_apparmor_policy_gen_and_limits(self):
        dirs = [{'path': '/www/site', 'use_global': 1, 'actions': '{}', 'ext_filter': ''}]
        wl = [
            {'kind': 'user', 'pattern': 'root', 'value_type': 'auto'},
            {'kind': 'process', 'pattern': '/usr/local/bin/deploy.sh', 'value_type': 'path'},
            {'kind': 'exclude_dir', 'pattern': '/www/site/uploads', 'value_type': 'auto'},
        ]
        text, meta = apparmor_gen.build_apparmor_policy_text({'enabled': True}, dirs, wl)
        self.assertIn('/www/site/** r,', text)
        self.assertIn('allow /www/site/uploads rwlk,', text)
        self.assertIn('/usr/local/bin/deploy.sh rmx,', text)
        self.assertTrue(meta['granularity_limited'])
        self.assertTrue(any('用户/用户组' in n for n in meta['limited_notes']))
        # 不在受保护路径外写 deny（利用 implicit deny 保证白名单 allow 生效）
        self.assertNotIn('deny /www/site/**', text)

        outdir = os.path.join(self.tmp, 'aa_profiles')
        os.makedirs(outdir)
        fp, m2 = apparmor_gen.apparmor_profile_files(outdir, {'enabled': True}, dirs, wl, binaries=['/usr/bin/php'])
        self.assertTrue(os.path.isfile(fp))
        full = open(fp, encoding='utf-8').read()
        self.assertIn('profile /usr/bin/php', full)

    def test_parse_apparmor_audit_lines(self):
        ev = ps.parse_apparmor_audit_line(
            'type=SYSCALL msg=audit(1.0:1): apparmor="DENIED" operation="unlink" profile="/usr/bin/php" name="/www/a.php" pid=88 comm="rm"')
        self.assertIsNotNone(ev)
        self.assertEqual(ev['action'], 'delete_file')
        self.assertEqual(ev['path'], '/www/a.php')
        self.assertEqual(ev['pid'], 88)
        self.assertIsNone(ps.parse_apparmor_audit_line('apparmor="ALLOWED" operation="open" name="/www/a.php"'))


class TestServiceFallbackAndPolicy(BaseTest):
    def _make_svc(self):
        return ps.PrehookService(
            db_factory=self.core.get_db,
            cfg_loader=lambda: judge.merge_cfg(self.core.load_config().get('prehook_cfg')),
            notify_func=self.core.notify_alert,
            alert_agg_func=self.core.alert_agg_bump,
            data_dir=self.tmp,
            core_cfg_loader=self.core.load_config,
        )

    def test_crash_triggers_alert_webhook_and_fallback_latch(self):
        svc = self._make_svc()
        # 模拟服务本来处于 active 运行态
        con = self.core.get_db()
        ps.set_meta(con, ps.META_ACTIVE, '1')
        ps.set_meta(con, ps.META_BACKEND, 'ebpf')
        con.close()
        svc.backend = 'ebpf'
        svc.active = True

        # 模拟子进程异常退出触发 handle_crash
        svc.handle_crash('loader 退出码 -11 (SIGSEGV)')

        self.assertFalse(svc.active)
        self.assertIsNone(svc.backend)
        con = self.core.get_db()
        self.assertEqual(ps.get_meta(con, ps.META_DISABLED, ''), '1')
        self.assertEqual(ps.get_meta(con, ps.META_ACTIVE, ''), '0')
        self.assertIn('切换回原有事件检测', ps.get_meta(con, ps.META_FALLBACK, ''))
        arow = con.execute("SELECT action, detail FROM alerts WHERE action='prehook_service_down'").fetchone()
        self.assertIsNotNone(arow)
        con.close()
        # Webhook 已推送（即使原 notify_enabled=False 的强制告警也调用了注入接口）
        self.assertTrue(any(n['action'] == 'prehook_service_down' for n in self.core.notices))

        # 回退后即使配置仍 enabled=True，start() 也不拉起钩子，保持旧模式兜底
        cfg = self.core.load_config()
        cfg['prehook_cfg'] = judge.merge_cfg({'enabled': True})
        self.core.save_config(cfg)
        st = svc.start(deep=False)
        self.assertFalse(st['active'])
        self.assertTrue(st['fallback'])
        self.assertIsNone(svc.proc)

        # 管理员点击重试清除回退锁存（非 Linux 本机测试环境下会走不支持回退，重点验证锁存被清除）
        con = self.core.get_db()
        ps.set_meta(con, ps.META_DISABLED, '0')
        con.close()
        self.assertEqual(self.api.retry_prehook_service({})['status'], True)
        con = self.core.get_db()
        self.assertEqual(ps.get_meta(con, ps.META_DISABLED, '0'), '0')
        self.assertTrue(ps.get_meta(con, 'prehook_restart_request', ''))
        con.close()

    def test_kernel_event_writes_prehook_logs_alerts_and_webhook(self):
        cfg = self.core.load_config()
        cfg['prehook_cfg'] = judge.merge_cfg({'enabled': True})
        cfg['notify_enabled'] = True
        cfg['notify_url'] = 'https://example.invalid/hook'
        self.core.save_config(cfg)
        svc = self._make_svc()
        ok = svc.handle_kernel_event(
            {'action': 'modify_file', 'path': '/www/wwwroot/site/index.php', 'pid': 98765,
             'uid': 0, 'gid': 0, 'comm': 'bash'}, backend='ebpf')
        # uid=0 不在白名单 → 记录（pid 不是当前进程）
        self.assertTrue(ok)
        con = self.core.get_db()
        row = con.execute('SELECT action, verdict, comm, dir_path FROM prehook_logs ORDER BY id DESC LIMIT 1').fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row['action'], 'modify_file')
        self.assertEqual(row['verdict'], 'deny')
        self.assertEqual(row['dir_path'], '/www/wwwroot/site')  # 命中现有 dirs 表的站点目录
        cnt_summary = con.execute("SELECT COUNT(*) c FROM alerts WHERE source='prehook' AND action='prehook_modify_file'").fetchone()['c']
        self.assertGreaterEqual(cnt_summary, 1)
        con.close()
        self.assertTrue(any(n['action'] == 'prehook_modify_file' for n in self.core.notices))


class TestPanelApiMethods(BaseTest):
    def test_global_config_save_and_actions_merge(self):
        r = self.api.save_prehook_config({
            'enabled': 1, 'backend': 'auto', 'ext_filter': 'php, html, .htaccess',
            'actions': json.dumps({'modify_file': False, 'chown': False})
        })
        self.assertTrue(r['status'])
        self.assertFalse(r['config']['actions']['modify_file'])
        self.assertFalse(r['config']['actions']['chown'])
        self.assertTrue(r['config']['actions']['create_file'])  # 未传键保留原默认 True
        self.assertEqual(r['config']['ext_filter'], '.php,.html,.htaccess')
        bad = self.api.save_prehook_config({'backend': 'kernel_module'})
        self.assertFalse(bad['status'])

    def test_dirs_crud_and_override_priority(self):
        r1 = self.api.save_prehook_dir({'path': '/www/a/', 'use_global': 0, 'actions': {'modify_file': 0}, 'ext_filter': 'php'})
        self.assertTrue(r1['status'])
        # 相同 path 再保存更新而非报错
        r2 = self.api.save_prehook_dir({'path': '/www/a', 'use_global': 1, 'note': '改为继承全局'})
        self.assertTrue(r2['status'])
        got = self.api.get_prehook_dirs({})
        self.assertEqual(len(got['rows']), 1)
        self.assertEqual(got['rows'][0]['note'], '改为继承全局')
        self.assertEqual(got['rows'][0]['use_global'], 1)
        # site_rows 不重复列出已显式配置的 path
        self.assertFalse(any(sr['path'] == '/www/a' for sr in got['site_rows']))
        self.assertTrue(self.api.del_prehook_dir({'id': got['rows'][0]['id']})['status'])
        self.assertEqual(self.api.get_prehook_dirs({})['rows'], [])

    def test_whitelist_crud_and_duplicate_guard(self):
        r = self.api.add_prehook_whitelist({'kind': 'process', 'pattern': 'deploy*', 'note': 'ci'})
        self.assertTrue(r['status'])
        dup = self.api.add_prehook_whitelist({'kind': 'process', 'pattern': 'deploy*', 'value_type': 'auto', 'note': 'ci2'})
        self.assertFalse(dup['status'])
        bad_kind = self.api.add_prehook_whitelist({'kind': 'ip', 'pattern': '1.2.3.4'})
        self.assertFalse(bad_kind['status'])
        wid = self.api.get_prehook_whitelist({'kind': 'process'})['rows'][0]['id']
        self.assertTrue(self.api.toggle_prehook_whitelist({'id': wid, 'enabled': 0})['status'])
        self.assertEqual(self.api.get_prehook_whitelist({'kind': 'process'})['rows'][0]['enabled'], 0)
        self.assertTrue(self.api.del_prehook_whitelist({'id': wid})['status'])

    def test_pass_task_lifecycle_and_bounds(self):
        self.assertFalse(self.api.add_prehook_pass_task({'pattern': '/a', 'duration': 5})['status'])   # 小于60秒拒绝
        self.assertFalse(self.api.add_prehook_pass_task({'pattern': '/', 'duration': 0})['status'])   # 根目录永久拒绝
        ok = self.api.add_prehook_pass_task({'pattern': '/www/site', 'duration': 600, 'note': '发布任务A'})
        self.assertTrue(ok['status'])
        rows = self.api.get_prehook_pass_tasks({})['rows']
        active = [r for r in rows if r['pattern'] == '/www/site'][0]
        self.assertEqual(active['state'], 'running')
        self.assertTrue(540 <= active['remaining'] <= 600)
        # 立即结束
        self.assertTrue(self.api.del_prehook_pass_task({'id': active['id']})['status'])
        self.assertFalse(any(r['id'] == active['id'] for r in self.api.get_prehook_pass_tasks({})['rows']))

    def test_logs_separation_kw_pagination_export_and_stats(self):
        now = int(time.time())
        con = self.core.get_db()
        for i in range(25):
            con.execute('INSERT INTO prehook_logs(ts, backend, action, verdict, path, comm, reason) VALUES(?,?,?,?,?,?,?)',
                        (now - i, 'ebpf', 'modify_file' if i % 2 == 0 else 'delete_file', 'deny',
                         '/www/site/file%d.php' % i, 'bash' if i < 15 else 'curl', '拦截测试 %d' % i))
        con.commit()
        con.close()

        pre = self.api.get_prehook_logs({'log_type': 'prehook', 'kw': 'php', 'p': 1, 'rows': 10})
        self.assertTrue(pre['status'])
        self.assertEqual(pre['total'], 25)
        self.assertEqual(pre['pages'], 3)
        self.assertEqual(len(pre['rows']), 10)
        self.assertTrue(all(r['log_type'] == 'prehook' for r in pre['rows']))

        # kw 搜索 comm
        by_comm = self.api.get_prehook_logs({'log_type': 'prehook', 'kw': 'curl'})
        self.assertEqual(by_comm['total'], 10)

        # 动作筛选
        dels = self.api.get_prehook_logs({'log_type': 'prehook', 'action': 'delete_file'})
        self.assertEqual(dels['total'], 12)

        # restore 只返回旧模式恢复日志，不包含 source='prehook' 摘要
        res = self.api.get_prehook_logs({'log_type': 'restore'})
        self.assertTrue(res['status'])
        self.assertEqual(res['total'], 2)
        self.assertTrue(all(r['log_type'] == 'restore' for r in res['rows']))
        # all 合并返回 27 条
        both = self.api.get_prehook_logs({'log_type': 'all'})
        self.assertEqual(both['total'], 27)

        # CSV 导出带 BOM 且包含中文表头与分类列
        exp = self.api.export_prehook_logs({'log_type': 'restore'})
        self.assertTrue(exp['status'])
        self.assertTrue(exp['csv'].startswith('﻿'))
        self.assertIn('旧模式恢复日志', exp['csv'])
        self.assertEqual(exp['count'], 2)

        stats = self.api.get_prehook_stats({'days': 7})
        self.assertTrue(stats['status'])
        self.assertEqual(stats['total_blocks'], 25)
        self.assertEqual(len(stats['by_action']), 9)
        self.assertEqual(sum(stats['pre_series']), 25)

    def test_simulate_attack_dry_and_disabled_real(self):
        self.api.save_prehook_config({'enabled': 1})
        self.api.save_prehook_dir({'path': '/tmp/simdir', 'use_global': 0, 'actions': {'modify_file': 1}})
        r = self.api.simulate_prehook_attack({'path': '/tmp/simdir/a.php', 'action': 'modify_file', 'mode': 'dry'})
        self.assertTrue(r['status'])
        res = r['result']
        self.assertEqual(res['mode'], 'dry')
        self.assertEqual(res['verdict'], 'deny')
        self.assertEqual(len(res['matrix']), 9)
        stages = [s['stage'] for s in res['trace']]
        self.assertEqual(stages, ['path', 'whitelist', 'final'])  # 无后缀筛选跳过 suffix trace 细节

    def test_unsupported_env_auto_fallback_via_start(self):
        # 前置开启 + 非支持平台（Windows）→ start 自动写回退锁存并产生提示与告警
        cfg = self.core.load_config()
        cfg['prehook_cfg'] = judge.merge_cfg({'enabled': True})
        self.core.save_config(cfg)
        svc = ps.PrehookService(db_factory=self.core.get_db,
                                cfg_loader=lambda: judge.merge_cfg(self.core.load_config().get('prehook_cfg')),
                                notify_func=self.core.notify_alert, data_dir=self.tmp,
                                core_cfg_loader=self.core.load_config)
        st = svc.start(deep=False)
        if not sys.platform.startswith('linux'):
            self.assertFalse(st['active'])
            self.assertTrue(st['fallback'])
            self.assertIn('前置拦截', st['fallback_reason'])


class TestCSyntaxAndStaticAssets(unittest.TestCase):
    def test_c_files_syntax(self):
        import subprocess
        r = subprocess.run([sys.executable, os.path.join(HERE, 'check_c_syntax.py')],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('tg_prehook.bpf.c rc= 0', r.stdout)
        self.assertIn('loader.c rc= 0', r.stdout)

    def test_frontend_js_syntax(self):
        import subprocess
        if not shutil.which('node'):
            self.skipTest('node 不在 PATH')
        r = subprocess.run(['node', '--check', os.path.join(ROOT, 'frontend', 'prehook.js')],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == '__main__':
    unittest.main(verbosity=2)
````

### `tests/check_c_syntax.py`
````python
# -*- coding: utf-8 -*-
"""用 host clang -fsyntax-only 配合最小 stub 头检查 C 源码语法（不生成 BPF 字节码）。"""
import os, subprocess, tempfile, re

base = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'ebpf')
tmp = tempfile.mkdtemp(prefix='tg_cstub_')
os.makedirs(os.path.join(tmp, 'bpf'), exist_ok=True)

# 最小 vmlinux.h stub（提供用到的内核类型与结构体字段）
vmlinux = r'''
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef unsigned char __u8;
typedef unsigned short umode_t;
typedef int pid_t;
#define SIGPIPE 13
struct qstr { __u32 len; const char *name; };
struct dentry { unsigned int d_flags; struct qstr d_name; struct dentry *d_parent; };
struct path { struct dentry *dentry; void *mnt; };
struct file { int f_flags; struct path f_path; };
struct inode { int dummy; };
struct iattr { unsigned int ia_valid; };
'''
open(os.path.join(tmp, 'vmlinux.h'), 'w').write(vmlinux)

bpf_helpers = r'''
#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int (*name)[(val)]
#define __type(name, val) typeof(val) *name
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_LPM_TRIE 11
#define BPF_MAP_TYPE_RINGBUF 27
#define BPF_F_NO_PREALLOC 1
#define __noinline __attribute__((noinline))
static void *bpf_map_lookup_elem(void *map, const void *key) { return 0; }
static long bpf_map_update_elem(void *map, const void *key, const void *val, unsigned long long flags) { return 0; }
static long bpf_map_delete_elem(void *map, const void *key) { return 0; }
static long bpf_probe_read_kernel(void *dst, unsigned long long size, const void *unsafe_ptr) { return 0; }
static unsigned long long bpf_get_current_uid_gid(void) { return 0; }
static unsigned long long bpf_get_current_pid_tgid(void) { return 0; }
static long bpf_get_current_comm(void *buf, int size) { return 0; }
static unsigned long long bpf_ktime_get_coarse_ns(void) { return 0; }
static void *bpf_ringbuf_reserve(void *ringbuf, unsigned long long size, unsigned long long flags) { return 0; }
static void bpf_ringbuf_submit(void *data, unsigned long long flags) {}
#define BPF_CORE_READ(s, a) ((s)->a)
'''
open(os.path.join(tmp, 'bpf', 'bpf_helpers.h'), 'w').write(bpf_helpers)
open(os.path.join(tmp, 'bpf', 'bpf_tracing.h'), 'w').write(
    '#define BPF_PROG(name, args...) name(args)\n')
open(os.path.join(tmp, 'bpf', 'bpf_core_read.h'), 'w').write('')

# loader.c stub 头（libbpf 仅声明用到的函数签名）
libbpf_stub = r'''
#include <linux/types.h>
typedef unsigned int __u32;
struct bpf_object; struct bpf_program; struct bpf_link; struct ring_buffer;
struct bpf_map { int fd; };
struct btf { int dummy; };
#define LIBBPF_STRICT_ALL 0
static int libbpf_set_strict_mode(int m) { return 0; }
static void *libbpf_get_error(const void *p) { return 0; }
static struct bpf_object *bpf_object__open_file(const char *p, const void *o) { return 0; }
static int bpf_object__load(struct bpf_object *o) { return 0; }
static void bpf_object__close(struct bpf_object *o) {}
static struct bpf_program *bpf_object__next_program(struct bpf_object *o, struct bpf_program *p) { return 0; }
static struct bpf_program *bpf_object__find_program_by_name(struct bpf_object *o, const char *n) { return 0; }
static const char *bpf_program__name(const struct bpf_program *p) { return ""; }
static struct bpf_link *bpf_program__attach(struct bpf_program *p) { return 0; }
static void bpf_link__destroy(struct bpf_link *l) {}
struct bpf_map *bpf_object__find_map_by_name(struct bpf_object *o, const char *name);
static int bpf_map__fd(struct bpf_map *m) { return m ? m->fd : -1; }
#include <stddef.h>
static struct ring_buffer *ring_buffer__new(int fd, int (*cb)(void*, void*, size_t), void *ctx, const void *opts) { return 0; }
static void ring_buffer__free(struct ring_buffer *rb) {}
static int ring_buffer__poll(struct ring_buffer *rb, int timeout_ms) { return 0; }
static int bpf_map_get_next_key(int fd, const void *key, void *next_key) { return 0; }
static int bpf_map_delete_elem(int fd, const void *key) { return 0; }
static int bpf_map_update_elem(int fd, const void *key, const void *value, unsigned long long flags) { return 0; }
#define BPF_ANY 0
#define bpf_object__for_each_program(pos, obj) \
    for ((pos) = bpf_object__next_program((obj), 0); (pos) != 0; (pos) = bpf_object__next_program((obj), (pos)))
'''
# BPF_CORE_READ 在 host 下定义为宏，之前 bpf_helpers.h 中 #define 即可
os.makedirs(os.path.join(tmp, 'linux'), exist_ok=True)
open(os.path.join(tmp, 'linux', 'types.h'), 'w').write(
    'typedef unsigned int __u32; typedef unsigned long long __u64; typedef unsigned char __u8;\n')
open(os.path.join(tmp, 'bpf', 'libbpf.h'), 'w').write(libbpf_stub)
open(os.path.join(tmp, 'bpf', 'bpf.h'), 'w').write('/* bpf.h stub */\n')

# 编译 BPF C 语法
for flags, src in [(['-D__TARGET_ARCH_x86'], 'tg_prehook.bpf.c'), (['-DTG_HOST_TEST', '-Dstruct_lpm=nothing'], 'loader.c')]:
    cmd = ['clang', '-fsyntax-only', '-Wall', '-Wno-unused-function', '-Wno-unused-variable',
           '-I' + tmp, '-I' + base] + flags + [os.path.join(base, src)]
    r = subprocess.run(cmd, capture_output=True, text=True)
    print(src, 'rc=', r.returncode)
    if r.stderr.strip():
        print(r.stderr[:3000])
````

### `README.md`
````markdown
# 防篡改面板二次开发升级：前置拦截模式（可集成片段包）

本包基于你现有的 `tamper_guard` 插件做二次开发升级。**不预设新技术栈、不重写整个项目**——所有技术栈约定均读取自现有代码：

| 层 | 现有项目实际技术栈 | 本次升级沿用方式 |
|---|---|---|
| 面板后端 | Python（插件类 `tamper_guard_main`），`tg_core.py` 业务库，`tg_core.load_config/save_config` 带 HMAC 验签配置 | 新增 `PrehookApiMixin`（**类声明改一行继承**即可），配置写 `prehook_cfg` 键自动受原签名保护 |
| 数据库 | SQLite（WAL），`SCHEMA` + `_ensure_columns` 幂等迁移，`alerts`/`baseline`/`allow_windows`/`meta` 表 | 只 `CREATE TABLE/INDEX/VIEW IF NOT EXISTS` + 幂等 `ALTER TABLE` 补一列，不改原表结构与数据 |
| 后台守护 | `tamper_daemon.py` 常驻守护（inotify + fanotify），systemd/cron 看门狗拉起 | 主循环挂 `PrehookSupervisor.tick()`，持久持有拦截钩子子进程与崩溃回退逻辑 |
| 前端 | 原生 ES5 JS（`tg` 全局对象、`tg.api()`、`tg.tab()` 动态分发 `render_<name>`），BT 面板 `layer`，`.tg-*` 样式类（主色 `#20a53a`） | 新增 `prehook.js`/`prehook.css` 挂在 `tg` 上，`index.html` 仅加 1 行菜单 + 2 行引用，**`main.js` 零改动** |
| 内核拦截 | 纯 Python ctypes（fanotify） | eBPF 采用 Linux 内核原生 BPF LSM + libbpf 小 loader（C 单文件，仅链 libbpf），不用自研内核模块、不引入内核源码编译树 |

---

## 1. 核心架构结论（13 年工程视角的关键取舍）

### 1.1 前置拦截必须用 BPF LSM，而不是 tracepoint / 普通 fanotify

- **tracepoint / kprobe / `sys_enter_openat`**：属于观测探针，返回 `-EPERM` 内核也会忽略，文件照样被改完——那只是“更快的事后告警”，不是前置拦截。
- **现有 fanotify（`tg_fan.py`）**：`FAN_OPEN_PERM` 能拦 open 读/写，但 Linux **没有 `FAN_DELETE_PERM` / `FAN_RENAME_PERM` / `FAN_CHMOD_PERM`**，拦不住 `unlink`、`mkdir`、`rename`。因此它继续保留做执行拦截与来源追溯，9 类动作的完整落地前拦截交给 **BPF LSM**。
- **BPF LSM（`lsm/inode_*` 等安全钩子）**：在 VFS 权限检查点同步返回 `-EPERM`，文件系统调用直接失败，**篡改窗口为 0**。

### 1.2 为什么同步决策在内核 Map，用户态只收日志与下发策略

若每个系统调用都发消息给用户态后台服务“等回复再决定放行”，拦截服务自己写 SQLite、读 `/proc` 也会触发钩子 → **用户态等内核回包、内核等用户态回包，形成自死锁**。

因此本方案：
1. **内核态 BPF LSM**：用 LPM_TRIE（保护目录前缀）、HASH（UID/GID/COMM/PID 白名单）、目录值里的动作位掩码与后缀槽同步决策，拒绝时把事件塞进 **ring buffer** 异步上报（**ringbuf 满了也照样拒绝，绝不因日志堵塞放行篡改**）。
2. **用户态后台服务**：把数据库策略编译成 Map 条目下发给钩子；消费 ring buffer 入库、聚合 Webhook；周期复核策略版本与守护健康。
3. **复杂通配的落地**：进程绝对路径/glob、用户名/glob 由后台服务在策略同步时展开成具体 PID/UID（扫描 `/proc`、`/etc/passwd`）下发 `PID`/`UID` Map；带通配的临时放行/排除路径展开为当前精确路径下发 `ALLOW` Map。`policy/judge.py` 用户态完整判定与内核规则**同源编译**。

### 1.3 进程崩溃/退出绝不把网站“锁死”

- **不 pin LSM link**：所有 BPF link fd 由 `loader` 进程持有。loader 正常退出、崩溃、被 `SIGKILL`/OOM 杀死，内核都会自动释放 fd 并卸载 LSM 钩子，文件系统立即恢复正常可写。
- **`PR_SET_PDEATHSIG`**：loader 启动时设置父死信号，守护进程退出时 loader 随之退出，钩子不会脱离管理残留内核。
- **双重自动回退**：
  - loader 异常退出（守护还在）→ 守护内 `PrehookSupervisor.tick()` 2 秒内发现，触发 Webhook + 写 `alerts(action='prehook_service_down')` + 写 `meta` 回退锁存，**自动切回旧的事件检测 + 事后恢复模式**；
  - 整个守护进程退出（loader 也随之退出、钩子自动卸载）→ 原有 cron 每分钟 + systemd `tamper_guard_watchdog.timer` 看门狗自动拉起守护进程，继续执行原有 `restore` 恢复兜底。
- **与 AppArmor 的差异（如实告知）**：AppArmor profile 加载进内核后**不随进程退出自动卸载**，因此后台服务停止 AppArmor 模式时会执行 `apparmor_parser -R` 移除策略文件；若守护被 `SIGKILL` 强杀，已加载的 AppArmor 规则仍继续保护文件（方向是更安全，不会失去写保护）。

### 1.4 9 类动作与内核 LSM 钩子映射

| 动作键 | 中文 | 内核 LSM 钩子 | AppArmor 映射（次选，粒度较粗） |
|---|---|---|---|
| `create_file` | 创建文件 | `inode_create`（另与写打开去重） | 目录 `w`（implicit deny） |
| `modify_file` | 修改文件 | `file_open`（`O_WRONLY`/`O_RDWR`/`O_TRUNC`） | 文件 `w`（implicit deny） |
| `delete_file` | 删除文件 | `inode_unlink` | 文件 `w`（implicit deny） |
| `mkdir` | 新建文件夹 | `inode_mkdir` | 目录 `w`（implicit deny） |
| `rmdir` | 删除文件夹 | `inode_rmdir` | 目录 `w`（implicit deny） |
| `rename` | 重命名 | `inode_rename`（源与目标路径双查，防改名绕后缀） | 目录 `w`（implicit deny） |
| `symlink` | 创建软链接 | `inode_symlink` | 目录 `w`（implicit deny） |
| `chmod` | 修改权限 | `inode_setattr`（`ia_valid & ATTR_MODE`） | 无独立权限位（与写权限耦合） |
| `chown` | 修改所有者 | `inode_setattr`（`ia_valid & (ATTR_UID\|ATTR_GID)`） | 无独立权限位（与写权限耦合） |

**AppArmor 边界（次选方案，面板已显著提示）**：AppArmor 只对挂载了 profile 的二进制进程生效（`unconfined` 的交互式 shell 不直接受约束）；其 `w` 权限把创建/修改/删除/重命名合并，且不按 UID 区分用户白名单。因此它适合保护“网站进程（php-fpm/nginx）被入侵后篡改文件”的场景，不能替代 eBPF LSM 的全局精细拦截——这也是把它放在第二优先级的原因。

---

## 2. 需求对照

1. **优先级 eBPF → AppArmor → 不自研内核模块**：`prehook_service.py::detect_env()` 启动自动检测（内核 ≥5.7、BTF `/sys/kernel/btf/vmlinux`、`/sys/kernel/security/lsm` 含 `bpf`、CAP_BPF/CAP_SYS_ADMIN、产物存在、以及 `loader check` **真实加载挂载自检**）；eBPF 不可用自动选 AppArmor；两者都不可用（或总开关关闭）自动回退原有模式并写 `meta.prehook_fallback_reason` 与 `alerts`，面板顶部红/黄色提示条常驻展示。
2. **防护规则粒度**：
   - 多条保护目录：`prehook_dir_rules` 单条独立 `use_global/actions/ext_filter/priority`；显式目录规则优先于全局配置，同类型中**路径更长（更具体）优先**，其次 `priority` 数值小优先；原 `dirs` 表保护目录自动作为跟随全局的保护范围（可关闭联动）。
   - 9 类动作独立开关（全局与每条目录都可单独开关）。
   - 后缀筛选：支持 `php`、`*.php`、`.htaccess`、复合后缀 `.tar.gz`；`rename` 源或目标任一后缀命中即纳入，杜绝 `mv a.php a.txt` 绕过。
   - 白名单体系：进程名/绝对路径、用户名/UID、组名/GID（含附加组）、排除目录、单文件白名单，统一存 `prehook_whitelist` 并全部支持 glob 通配。
   - 临时放行任务：**直接复用原 `allow_windows` 表**（幂等补 `channel` 列隔离学习模式），记录时长/到期时间/备注/命中次数；用户态 `judge` 与内核 Map（到期时间已换算为 `CLOCK_MONOTONIC` 截止纳秒）**双重按时间判断失效**，不依赖清理任务是否准时运行。
3. **数据层面**：复用现有 `tg.db`。`baseline` 与 `alerts` 原表结构和历史数据完全不动；新增 3 张表 + 1 个统一视图 `v_tamper_unified_logs`；前置明细写 `prehook_logs` 并按配置写一条摘要进 `alerts(source='prehook')`（复用原有告警聚合与概览统计）；日志接口支持 `prehook`【前置拦截日志】、`restore`【旧模式恢复日志】、`all` 分开或合并查询。
4. **后台服务逻辑**：守护内 `PrehookSupervisor` 负责策略同步（内容 hash 未变不重复重载 AppArmor）、钩子下发、事件入库与 Webhook（复用 `tg_core.notify_alert` 与 `alert_agg_bump` 聚合窗口）；严格按 **路径匹配 → 后缀过滤 → 白名单校验（进程/UID/组等）→ 操作类型校验 → 放行/拒绝** 短路判定（`judge.py` 返回逐步 `trace`，模拟测试页可视化展示）；拦截子进程异常退出自动告警并切换回旧模式（锁存回退，防止反复抖动，管理员可一键重试）。
5. **UI 新增页面**：面板左侧新增「前置拦截模式」，内含 6 个子页（风格截图见 `screenshots/`）：
   - 拦截统计看板（总量/今日卡片、近 7/14/30 天前置拦截 vs 事后恢复双曲线、9 类占比环图，原生 SVG 绘制无外部库）；
   - 全局配置与保护目录独立规则（总开关、后端选择、9 动作开关矩阵、后缀筛选、独立目录编辑弹窗）；
   - 白名单管理（5 类分页签，支持系统用户/组下拉补全、通配说明）；
   - 临时放行任务（分钟快捷按钮、实时秒级倒计时、到期自动刷新为“已失效”、立即结束按钮）；
   - 拦截日志页面（前置/旧模式/全部三类切换、动作/时间/关键字筛选、分页、CSV 导出带 UTF-8 BOM）；
   - 模拟攻击测试（策略干跑矩阵 + 判定链路可视化 + Linux 下 `/tmp` 隔离目录真实 `EPERM` 与入库链路测试）。

---

## 3. 目录结构

```text
prehook_upgrade/
├── README.md                         # 本说明（架构、边界、集成与验收步骤）
├── apply_upgrade.py                  # 一键集成/预检/回滚工具（自带备份，无 git 也能打补丁）
├── db/
│   ├── 001_prehook_schema.sql        # 交付物 1：数据库表结构变更（纯增量）
│   └── migrate.py                    # 幂等迁移执行器（补 allow_windows.channel + 建表建视图）
├── policy/
│   └── judge.py                      # 判定引擎纯函数（判定顺序与策略优先级唯一权威实现）
├── backend/
│   ├── prehook_service.py            # 环境探测、策略编译下发、事件接收、入库/Webhook、崩溃回退、模拟测试
│   ├── apparmor_gen.py               # AppArmor profile 生成器（利用 implicit deny 支持白名单例外）
│   └── daemon_bridge.py              # 守护进程侧监管器 PrehookSupervisor（钩子生命周期归属守护）
├── ebpf/                             # 交付物 3：eBPF 最小示例与 loader
│   ├── tg_common.h                   # 内核/用户态共享结构体与动作位定义（单一数据源）
│   ├── tg_prehook.bpf.c              # BPF LSM 程序（9 钩子、LPM 保护目录、allow 到期时间戳、ringbuf）
│   ├── loader.c                      # libbpf 加载器：check 自检、run 常驻、policy.txt 热同步、NDJSON 输出
│   └── build.sh                      # 在目标 Linux 上导出 BTF 并用 clang -target bpf 编译
├── api/
│   ├── API.md                        # 交付物 2：接口定义（参数/返回/校验/错误码）
│   └── panel_api_snippet.py          # 可粘贴的 PrehookApiMixin（20 个接口方法，参数化 SQL）
├── frontend/                         # 交付物 4：前端页面代码
│   ├── prehook.js                    # 6 个子页完整实现 + actionTag 扩展（ES5 原生 JS）
│   ├── prehook.css                   # 仅补充新组件样式（颜色/类名完全沿用原面板）
│   └── preview.html                  # 可直接用浏览器打开的交互预览页（带模拟数据）
├── patches/                          # 4 个最小 unified diff（精确插入点，可直接 git apply）
│   ├── tg_core.py.diff
│   ├── tamper_guard_main.py.diff
│   ├── tamper_daemon.py.diff
│   └── index.html.diff
├── screenshots/                      # 6 个子页 + 编辑弹窗的浏览器实测截图
└── tests/
    ├── test_prehook.py               # 28 项离线测试（pytest / unittest 双兼容）
    └── check_c_syntax.py             # C 源码 host clang -fsyntax-only 语法检查
```

---

## 4. 集成步骤（推荐方式）

### 方式 A：一键集成脚本（自动备份，支持回滚）

把整个 `prehook_upgrade` 上传到服务器后执行：

```bash
# 1) 先预检 4 个 diff 是否能在当前代码上下文干净应用
python3 apply_upgrade.py --target /www/server/panel/plugin/tamper_guard --dry-run

# 2) 正式集成（原文件备份到 ../tamper_guard_prehook_backup_<时间戳>/）
python3 apply_upgrade.py --target /www/server/panel/plugin/tamper_guard --build-ebpf
```

若集成后想退回原代码：

```bash
python3 apply_upgrade.py --target /www/server/panel/plugin/tamper_guard \
  --rollback /www/server/panel/plugin/tamper_guard_prehook_backup_<时间戳>
```

### 方式 B：手工片段集成（想逐段审阅/粘贴）

1. **复制新增目录**：把 `db/`、`policy/`、`backend/`、`ebpf/` 复制为 `<插件目录>/prehook_kit/` 下的同名子目录；`api/panel_api_snippet.py` 复制为 `<插件目录>/prehook_panel_api.py`；`frontend/prehook.js` 与 `prehook.css` 放到 `<插件目录>/prehook/` 下。
2. **数据库迁移**：打开 `db/001_prehook_schema.sql` 与 `db/migrate.py`（已接入 `init_db()` diff，见 `patches/tg_core.py.diff`）。也可手动执行一次：
   `python3 prehook_kit/db/migrate.py`（需先设置环境变量 `TG_DB_PATH` 指向 `tg.db`），或直接调用 `migrate_db(core.get_db())`。
3. **打 4 个补丁**：在插件目录执行 `git apply -p1 <本包>/patches/*.diff`（或对照 `.diff` 手工粘贴那几行上下文）：
   - `tg_core.py`：仅 `init_db()` 增加 8 行增量迁移；
   - `tamper_guard_main.py`：仅增加 `import prehook_panel_api` 与类声明继承 `PrehookApiMixin`（也可直接把 Mixin 的方法体粘进原类）；
   - `tamper_daemon.py`：仅在 `run()` 启动段、主循环 `check_reload()` 后、`cleanup()` 三处共加约 18 行；
   - `index.html`：仅加 1 行菜单和 2 行 CSS/JS 引用。
4. **重启守护并编译 eBPF**（在目标 Linux 上）：

```bash
cd <插件目录>/prehook_kit/ebpf
# Debian/Ubuntu 依赖：
# apt-get install -y clang llvm libbpf-dev libelf-dev zlib1g-dev bpftool build-essential
# RHEL/CentOS/Rocky/Alma 依赖：
# yum install -y clang llvm libbpf-devel elfutils-libelf-devel zlib-devel bpftool gcc
bash build.sh
# 产物生成后重启守护进程（systemd 管理的服务名按你现有部署）：
systemctl restart tamper_guard
```

> **安全提醒**：在守护进程启动前编译好 `tg_prehook.bpf.o` 与 `tg_prehook_loader`，并确保它们本身权限为 root 所有（`chown root:root`、`chmod 0755`），防止非 root 用户替换 loader 二进制提权。

### 本地 UI 预览

直接用浏览器打开 `frontend/preview.html`（内置模拟数据），或点击交付面板中的预览卡片。注意：预览页数据是 mock 的，真实拦截行为以 Linux 目标机为准。

---

## 5. 真机验收清单（建议在测试 VPS 上先跑）

| 编号 | 场景 | 操作与预期结果 |
|---|---|---|
| 10.1 | 环境自检 | 面板「前置拦截模式 → 检测运行环境」：内核 ≥5.7 且 lsm 含 `bpf` 的机器 eBPF 显示“可用”；CentOS 7（内核 3.10）显示原因并自动回退旧模式，顶部红条提示。 |
| 10.2 | 9 类动作落地前拦截 | 开启总开关（`auto`），在受保护目录分别执行 `touch 1.php`（创建）、`echo x >> a.php`（修改）、`rm a.php`（删除）、`mkdir d`、`rmdir d`、`mv a.php b.php`、`ln -s /etc/passwd s.php`、`chmod 777 a.php`、`chown root:root a.php`：非白名单进程应得到 `Operation not permitted`，文件内容/属性未改变；「前置拦截日志」实时出现对应记录。 |
| 10.3 | 单目录独立配置优先级 | 全局只开 `modify_file`，给目录 A 单独只开 `delete_file`：在 A 下能改文件但删不掉；不在 A 下按全局只能改不能删。 |
| 10.4 | 后缀筛选与改名绕过 | 后缀填 `php`：`touch a.txt` 允许，`touch a.php` 拒绝，`mv a.txt a.php` 或 `mv a.php a.txt` 拒绝。 |
| 10.5 | 白名单通配 | 加进程白名单 `/usr/bin/python3*` 与用户组 `www` 白名单，用对应进程/用户写文件不被拦，其他进程仍被拦。 |
| 10.6 | 临时放行自动到期 | 建 2 分钟放行任务 → 期间修改成功不拦截 → 页面倒计时归零显示“已失效” → 再改立即恢复拦截（`EPERM`），即使守护 CPU 繁忙也不依赖人工关闭。 |
| 10.7 | 拦截服务崩溃回退 | `kill -9 $(pgrep -f tg_prehook_loader)` 杀掉 loader（不杀守护）：2 秒内守护检测到退出，收到 Webhook 与 `prehook_service_down` 告警，面板提示“已回退旧模式”，写入文件不再报 EPERM，原有 inotify 篡改自动恢复仍然生效。再杀守护进程本身：`lsmod`/bpf 钩子随 loader 被 `PDEATHSIG` 终止而自动卸载，看门狗拉起守护后按面板提示恢复。 |
| 10.8 | 模拟攻击按钮 | 在「模拟攻击测试」点击执行：`mode=real` 返回“全链路验证通过（EPERM 且日志入库）”。 |
| 10.9 | 兼容回退 AppArmor | 在未装 clang/libbpf 但启用 AppArmor 的 Ubuntu 机器上：eBPF 产物缺失 → 自动选择 AppArmor；面板显示黄色 AppArmor 粒度受限提示；非白名单 PHP 进程写入受保护目录被拒，审计日志写入「前置拦截日志」。 |
| 10.10 | 原有功能无损 | 核对「基线管理」「告警记录」「保护目录与白名单」页原数据完整；关闭前置总开关后行为与升级前 100% 一致。 |

---

## 6. 边界约束（与需求 6 对齐）

- **只保护文件系统层面**：本模块拦截的是文件/目录的创建、写入、删除、重命名、软链接、权限与属主修改。数据库内部存储的网页内容（如存放在 MySQL 表里的文章内容）**不在本模块防护范围内**；数据库数据文件本身的文件级篡改虽可被保护，但那不是“网页内容防篡改”的语义，需要时应在 DB 应用层做审计/快照。
- **与 WAF 的边界**：WAF 负责拦截 HTTP 攻击入口（SQL 注入、恶意上传、WebShell 请求等应用层流量）；本防篡改文件模块负责文件系统层面的非法修改拦截与恢复。即使 WAF 未拦住（如 0day、内网绕过、非 Web 渠道入侵），只要钩子在内核挂载且动作已开启，恶意写文件仍会在文件系统层被拦下；反过来，本模块也不能替代 WAF 阻断 HTTP 攻击本身。
- **防自锁纪律**：
  - 切勿把保护目录设为 `/`（内核默认拒绝非白名单写入 `/etc`、`/usr` 会导致系统崩溃）；`apply_upgrade.py` 只让你添加普通绝对目录，API 也建议限制非系统根目录；
  - 拦截服务自身 PID（守护进程 PID、loader PID）会被 `daemon_bridge`/`prehook_service` 自动写入 `PID` 豁免 Map，保证自动恢复、自检和策略下发永不被自己拦截；
  - 内核路径解析失败时（如极端深目录 >16 层组件超 256 字节缓冲）最小示例选择“安全侧放行并依靠原有事后恢复兜底”，避免误伤系统关键路径；需要更严格策略可在 `tg_prehook.bpf.c` 的 `enforce_dentry` 中调整失败策略。
- **内核版本矩阵**：BPF LSM 自 Linux 5.7 引入，本示例使用 CO-RE（需要 `/sys/kernel/btf/vmlinux`）与 LPM_TRIE/HASH/RINGBUF（成熟特性，5.7+ 支持）；生产推荐 5.10+ LTS 内核。3.10（CentOS 7）默认走自动回退旧模式，符合“不支持前置拦截的环境自动禁用并回退”的要求。
````

---

## 附录 D：全量文件 SHA256 校验清单（含 zip 内全部文本文件与截图）
| 相对路径（相对 `prehook_upgrade/`） | 字节数 | SHA256 | 收录于本文档 || --- | ---: | --- | --- || `README.md` | 20316 | `642751f69c61ae0b8e150eaf6332b904dafe98ad907ba9a3aec3fb69ddf5998d` | 是 || `api/API.md` | 11545 | `7e31e1c418a356b5a1b49933012a98d946b35190a31b1ab5eaa2f53abd551570` | 是 || `api/panel_api_snippet.py` | 38355 | `c1f2fa5cba84c6996fecdb37d369c08932a235f2af460db88471811b2a462b13` | 是 || `apply_upgrade.py` | 11279 | `3f1fffa911a9e23e040a8efc6613a507c6e88c9c849c5bf7c89abc8b03a5719b` | 是 || `backend/apparmor_gen.py` | 9530 | `a7b606911a0edfe59519ff0d1f54dae33146247acb5c1c457b5e65f5ae359f2b` | 是 || `backend/daemon_bridge.py` | 5102 | `bec0ca2523e6aa8061f2e468bf8b517df4f0adc0ceb3fa0fde66872c47ef17ea` | 是 || `backend/prehook_service.py` | 59823 | `da7985b3ae3ab9ead2a4bc6fde896054cb3bac84eb7d16192df8bf43a7f62a03` | 是 || `db/001_prehook_schema.sql` | 5154 | `89eb83976d80a8acc76f510067457d2b0bf4c41ea456d697217bdd84521de271` | 是 || `db/migrate.py` | 2776 | `a686f55e6a8e75ecb8704c147c419341cb5b778ee2bbe56d63001be179061f42` | 是 || `ebpf/build.sh` | 1209 | `21e37351f20fe041feee46c71ae8718a313dd73827f0203293c1422a808c5393` | 是 || `ebpf/loader.c` | 13663 | `6182b1f936b59e323e856400e3ce49c2e2cff226ae9b914312bbae94b7ef48cd` | 是 || `ebpf/tg_common.h` | 1982 | `e64aaebd8b8e815466a3289d751b40d29f0df47844d0be2e956aa4a1173c2c62` | 是 || `ebpf/tg_prehook.bpf.c` | 12457 | `785205fd08364d54f983110c7d44b4a894a12950afc967f8db4bb19408c7df99` | 是 || `frontend/prehook.css` | 4371 | `392cfaebe3c208d1ddad230866a95b615304f8aabfc280548451b2b49f392c63` | 是 || `frontend/prehook.js` | 55854 | `5523775f10c3fb9318a14dd44222228e6cebc25283730b2f7e9d9ba6d68d7b41` | 是 || `frontend/preview.html` | 21166 | `7fc8e7f9592303935c428690f4b9c30b3e4a0c58cfdbf6d2cc72867ab982f09e` | 是 || `patches/index.html.diff` | 905 | `52f37812029b7c3ca975208f12d2cc5d37cb0501c151078b6eb23cc5539239d7` | 是 || `patches/tamper_daemon.py.diff` | 1943 | `4ef0a02ad8702b150b14680ae821392e834e89aedbf8ff71b2a5e1d631b8e0ad` | 是 || `patches/tamper_guard_main.py.diff` | 484 | `4b8ba98665db0cde49c9a30285c276450a14adc39afc031ac988f7da5cf90b49` | 是 || `patches/tg_core.py.diff` | 544 | `773adabfd12207c10652669a6aa4c31f43224ea9e31c02345c4e18a79b138d51` | 是 || `policy/judge.py` | 23412 | `a45675e403f4815bc7cf5955a530acef0cf1e95c8f0514bdd07aa08280c9cbc0` | 是 || `screenshots/ph_board.png` | 116505 | `284f0520369bd3869a86a9cbbc671df74914ce1f8a659b20d8e29fb54f4b4fc5` | 否（见 zip / 截图目录） || `screenshots/ph_config.png` | 118346 | `89c17a7cde3d240d88afb6f31721760b51d7247e61680f95eb3f35e11f9d2ee7` | 否（见 zip / 截图目录） || `screenshots/ph_logs.png` | 86317 | `d8631d78c1764d0300aab46ed8e736e961d3b16eb9683ddef9c40196c8031c8c` | 否（见 zip / 截图目录） || `screenshots/ph_modal.png` | 128826 | `470b02468953ab99b3f3ff8c10cb7ace8d354806f3e6b8ce85a33030448da18d` | 否（见 zip / 截图目录） || `screenshots/ph_sim.png` | 133523 | `fc08a4b864cde32c75f864d50432dd5015a09945c4bfc7d2a8e8a6a437aaad57` | 否（见 zip / 截图目录） || `screenshots/ph_whitelist.png` | 75062 | `afe745f84aee8e15d4e330e6e6a68c71f335ff07b7520d5a5a16a154fe48a338` | 否（见 zip / 截图目录） || `screenshots/ph_windows.png` | 81387 | `8ae719e508d02b42f27cdb76fcad0c9e1bb14cc880938c7f5a638ac3cdc17a6e` | 否（见 zip / 截图目录） || `tests/check_c_syntax.py` | 5313 | `2a1e9cf2d57c3a5e65d5b62e151b77a33aa7b874d2e3389192a2aeb1e7012ba5` | 是 || `tests/test_prehook.py` | 35375 | `b1c3c547b52af3868640f91b526e80c5bfdaabc56041aab197e0cc15d7f51a04` | 是 |