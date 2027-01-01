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
