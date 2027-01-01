# 服务器防篡改（tamper_guard）— 宝塔面板插件

面向 Linux 服务器的核心文件防篡改插件：SHA256 完整性基线、inotify 实时监听、篡改/删除自动从备份还原、`chattr +i` 文件锁与失锁自愈、Webshell 启发式查杀与隔离区、Webhook 告警；v1.1.0 增加自保护层（HMAC-SHA256 审计链与锚点、配置签名、插件自检封存、签名心跳与看门狗）；v1.2.0 修复三条边界——滚动全量校验（中间记录改写自动检出）、带签名归档段与锚点压缩（审计表与锚点不再无限增长）、锚点外送 / 密钥外置 / 双路看门狗（本机证据被整机清除后仍有外部锚点可比对）；v1.2.1 把滚动校验提速到「每 3 秒一轮、每轮 5 万行、独立线程」，中间记录改写从约 50 分钟缩短到 3~6 秒检出。v1.3.0 补上三块产品级能力：**fanotify 预拦截 + 进程溯源**（命中规则在 open/exec 之前直接 DENY，事件自带 pid/uid/exe/cmdline/父进程链，不再只有「某路径变了」）、**Webshell 规则外置 + 请求侧检测**（`rules/webshell.json` 可独立热更新并 HMAC 签名；解析访问日志对 eval/base64/php://input 等请求打分，可联动隔离）、**白名单学习模式 + 告警聚合**（学习期只记录不告警，候选可一键转为临时放行窗口或永久白名单；同动作同目录告警窗口内合并并定时推送摘要）。核心链路仅依赖 Python 标准库（缺失任何第三方包都会自动降级）；v1.4.0 增加**可选增强引擎**：YARA 规则引擎（`yara-python`，与正则规则叠加打分）、快速指纹预筛（`blake3` / `xxhash`，内容未变时免去 sha256 重算）、系统资源采集（`psutil`）与 JSON 加速（`orjson`），统一收口在 `tg_opt.py`。**不需要 pip 安装任何第三方包即可运行**；安装了则功能更全、性能更好。

## 目录结构

```
tamper_guard/                  ← 整个目录放到 /www/server/panel/plugin/tamper_guard/
├── info.json                  插件元信息
├── icon.png                   插件图标
├── index.html                 面板内嵌页面（片段，非完整 HTML）
├── static/js/main.js          前端交互脚本（jQuery，面板自带）
├── tamper_guard_main.py       面板后端主类 tamper_guard_main（API 入口）
├── tg_core.py                 核心库：基线/扫描/恢复/锁/查杀/通知/学习/聚合
├── tg_opt.py                  v1.4 可选依赖适配层（yara/blake3/xxhash/psutil/orjson，缺失自动降级）
├── tg_fan.py                  fanotify 预拦截与进程溯源引擎（ctypes 直调 libc）
├── tamper_daemon.py           实时守护进程（inotify + fanotify 双引擎）
├── tg_ctl.py                  命令行工具（安装脚本、异步任务、排障）
├── rules/webshell.json        外置 Webshell 规则（可热更新，独立 HMAC 签名）
├── rules/yara/webshell.yar    外置 YARA 规则（可热更新，独立 HMAC 签名，内置 14 条默认规则）
├── requirements-runtime.txt   可选增强依赖清单（install.sh 安装到数据目录 pylib，可缺）
├── requirements-dev.txt       开发/测试依赖（pytest 等，不进运行环境）
├── pytest.ini                 pytest 配置
├── tests/conftest.py          pytest 全局夹具
├── tests/test_v13.py          v1.3 回归测试（24 项）
├── tests/test_v14.py          v1.4 回归测试（17 项，pytest）：可选引擎与全部降级路径
├── install.sh / uninstall.sh  安装与卸载脚本
├── tamper_guard.service       systemd 单元模板
└── tamper_guard.init          SysV init 模板
```

运行期数据目录：`/www/server/tamper_guard/`

```
/www/server/tamper_guard/
├── tg.db                  SQLite（基线、保护目录、白名单、告警、审计链、文件锁、Webshell、隔离区、任务、元数据）
├── config.json            插件配置（每次保存同时写 config.sig 签名与 config.bak.json 备份）
├── config.sig             配置 HMAC-SHA256 签名
├── config.bak.json        最近一次签名通过的配置备份（配置被篡改时回退来源）
├── config.json.tampered   被篡改时的留证副本（仅出现于检出篡改后）
├── secret.key             HMAC 密钥（32 字节随机数 hex，0600，仅 root 可读）
├── key_location           密钥外置标记（执行 key-move 后写入，一行绝对路径）
├── selfcheck.json         插件自身文件哈希封存清单（HMAC 签名）
├── audit.anchor           审计链锚点（追加写，每条带签名；归档时压缩为边界行 + 保留尾部）
├── vault/<xx>/<sha>       内容寻址备份库（自动还原的来源）
├── quarantine/            隔离区（按日期分目录，.quar 文件）
├── logs/                  daemon.log / service.log / task.log / watchdog.log / verify.log
├── logs/audit/            审计归档段 audit-<first>-<last>.jsonl.gz（带校验和与 HMAC 段签名）
└── run/                   daemon.pid / task.lock / heartbeat.json / daemon.disabled
```

## 安装

### 方式 A：面板导入（推荐）

1. 面板「面板设置 → 开发者选项」打开开发者模式；
2. 「软件商店 → 第三方应用 → 导入插件」，选择 `dist/tamper_guard_v1.4.0.zip`；
3. 安装完成后点击「设置」进入插件页面。

### 方式 B：手动安装

```bash
# 将整个 tamper_guard 目录上传/解压到 /www/server/panel/plugin/
scp -r tamper_guard root@<server>:/www/server/panel/plugin/
ssh root@<server>
bash /www/server/panel/plugin/tamper_guard/install.sh install
```

`install.sh` 会：创建数据目录 → 尝试安装可选增强依赖到 `<数据目录>/pylib`（逐个安装，失败自动降级，`TG_SKIP_PIP=1` 可跳过）→ 初始化数据库、默认配置与 HMAC 密钥 → 首次建立基线 → 写入 `/etc/systemd/system/tamper_guard.service` 与 `/etc/init.d/tamper_guard` → 写入 `/etc/cron.d/tamper_guard`（每分钟看门狗巡检 + 每日 03:17 全量校验与归档）→ 写入第二路看门狗 `tamper_guard_watchdog.timer`（systemd 环境，与 cron 独立，cron 被删仍能巡检与拉起）→ 封存自检清单（`self-seal`）→ 开机自启并启动守护进程；同时把 `fs.inotify.max_user_watches` 提升到 524288（站点文件多时默认值不够用）。

卸载：面板卸载，或 `bash /www/server/panel/plugin/tamper_guard/install.sh uninstall`。卸载会自动停止服务并解除全部 `chattr +i` 锁；`/www/server/tamper_guard/` 下的历史数据、备份与隔离文件会保留，需要彻底清理时手动 `rm -rf /www/server/tamper_guard`。

## 功能与面板页面

| 页面 | 说明 |
|---|---|
| 概览 | 守护进程状态、防护模式、基线/备份统计、未处理告警与 Webshell 数量、最近告警、快捷操作（立即扫描 / 更新基线 / 重建基线 / Webshell 扫描 / 启动或停止实时防护） |
| 告警记录 | 分页查看 modified / deleted / created / attrib / webshell / restored / quarantined / lock_lost 等事件；可单条「恢复备份」「接受」「忽略」或全部标记已处理 |
| 安全审计 | 自保护状态卡片（审计链 / 滚动校验 / 审计归档 / 自检清单 / 配置签名 / HMAC 密钥 / 守护心跳 / 锚点与外送）；HMAC 审计链分页检索；「校验审计链」「归档旧审计」「重新封存自检清单」「导出锚点」 |
| 基线管理 | 搜索基线文件（路径、大小、SHA256、权限、属主、基线时间）；「更新基线」以当前文件为准增量更新，「重建基线」清空重来，「立即扫描」触发全量比对 |
| 保护目录与白名单 | 增删/启停保护目录，「从宝塔站点导入」自动读取面板 `sites` 表；维护白名单通配规则 |
| 文件锁 | `chattr +i` 加锁/解锁/查看锁定状态；守护进程发现锁被移除会自动重新加锁并告警 |
| Webshell 查杀 | 对保护目录内脚本做正则特征打分，列表展示评分与命中规则，支持隔离（可恢复）/ 彻底删除 / 忽略 |
| 隔离区 | 查看被隔离文件，恢复到原路径或彻底删除 |
| 设置 | 防护模式、扫描间隔、去抖、大小上限、Webshell 阈值、去重窗口、自动处置开关、Webhook 通知配置、守护进程控制与日志查看 |

### 两种防护模式

- **自动恢复（restore，默认）**：发现受保护文件被修改或删除时，立即从 `vault` 备份还原（连同权限、属主、mtime），并记录 `modified` + `restored` 告警；若文件在锁列表或开启「恢复后自动锁定」，还原后补 `chattr +i`。
- **仅告警（monitor）**：只记录告警不做还原，适合上线前观察误报。

> 自动恢复模式下，管理员正常修改受保护文件（如改 nginx 配置）同样会被还原。正确做法：在面板用「接受变更」更新单文件基线，或运维窗口临时停止实时防护，改完再启动；批量变更完成后可执行「更新基线」。

### 默认保护范围

`/www/wwwroot`、`/www/server/nginx/conf`、`/www/server/apache/conf`、`/www/server/cron`、`/etc/nginx`、`/etc/apache2`、`/etc/httpd`、`/etc/cron.d`、`/etc/crontab`、`/var/spool/cron`、`/etc/ssh/sshd_config`、`/etc/passwd`、`/etc/shadow`、`/etc/group`、`/etc/sudoers`、`/etc/rc.local`、`/root/.ssh/authorized_keys`。不存在的路径自动跳过；可在「保护目录」中任意增删（支持单文件路径）。

默认白名单：`*.log`、`*.log.*`、`*.tmp`、`*.temp`、`*.swp`、`*.swo`、`*~`、`.DS_Store`、`*/runtime/*`、`*/cache/*`、`*/logs/*`、`*/log/*`、`*/tmp/*`、`*/temp/*`、`*/sessions/*`、`*/session/*`、`*/uploads/*`、`*/upload/*`、`*/attachment/*`、`*/attachments/*`、`.git/*`、`*/node_modules/*`。

- 含 `/` 的规则：按完整路径 `fnmatch`（`*` 跨目录匹配）；
- 不含 `/` 的规则：按路径分量 `fnmatch`（匹配文件名或任一级目录名）；
- 白名单路径不做完整性校验，但**上传目录中的脚本文件仍参与 Webshell 内容检测**（守护进程事件与「Webshell 查杀」均覆盖）。

### Webshell 启发式规则

`tg_core.WS_RULES` 共 33 条规则，按权重累加，达到阈值（默认 6）判定命中：`eval/assert/系统命令函数 + $_POST/$_GET/$_REQUEST/$_COOKIE`、`eval(base64_decode(...))`、`preg_replace /e`、`create_function`、可变函数 `$f($_POST)`、`include $_GET`、`file_put_contents($_POST)`、`$GLOBALS` + eval、长十六进制/注释混淆、`chr()` 拼接、`php://input`、JSP `Runtime.exec(request.getParameter)` / `defineClass`、ASP `eval(request(...))` / `Execute(request(...))`，以及 `.user.ini` 的 `auto_prepend_file`、`.htaccess` 的 `AddType ... php`。阈值越小越严格，可在设置页调整。

### 文件锁说明

`chattr +i` 使文件对包括 root 在内的所有进程不可修改/删除/重命名，需 root 权限且文件系统支持不可变属性（ext4/xfs 等本地文件系统，overlay/tmpfs/NFS 通常不支持，失败会返回明确错误）。仅支持普通文件，不支持目录与符号链接。锁列表独立于基线：若文件不在基线中，加锁时会自动加入基线并保存备份副本。

### 告警通知

支持四种 Webhook：`generic`（`{"event":"tamper_guard","text":...}` 及 path/action/detail/level 字段）、`wecom`（企业微信机器人）、`dingtalk`（钉钉机器人，安全关键词请设为「防篡改」，消息正文以 `[防篡改]` 开头）、`feishu`（飞书机器人）。仅 `high` / `medium` 级别告警会推送，同一路径同一动作在 `min_alert_interval` 秒内去重。

## v1.3 三条产品级能力

### 1. fanotify 预拦截 + 进程溯源（`tg_fan.py`）

| 项 | 行为 |
|---|---|
| 引擎 | `fanotify_init(FAN_CLASS_CONTENT|FAN_CLOEXEC|FAN_NONBLOCK)`，与 inotify 并跑；`fanotify_init`/`fanotify_mark` 失败自动降级回 inotify 并在面板标明原因（`fan_mode/fan_available/fan_reason` 写入 meta，心跳同名字段） |
| 预拦截范围 | ① 受保护目录树挂 `FAN_OPEN_EXEC_PERM`：目录内任何文件被执行前询问插件；② 高危目录（`uploads/upload/attachment/attachments/data/backup`）挂 `FAN_OPEN_PERM`；③ 隔离区与已判定 Webshell 文件单文件挂 `FAN_OPEN_PERM|FAN_OPEN_EXEC_PERM`；④ `defend_rules` 表可增删任意 `open/exec/both` 规则 |
| 判定 | 纯函数 `policy_allows(path, kind, rules, allow_pids, allow_uids, proc, pid)`：pid 白名单 → uid 白名单（默认只信任 `0`，避免自锁面板/备份）→ 规则命中即 `FAN_DENY`。**允许/拒绝都在事件处理里 `write` 响应，绝不漏回**（否则调用进程会挂住） |
| 溯源 | 每个事件带 `pid`，采 `uid/gid/exe/cmdline/ppid 链（最多 3 层）`；告警写入 `alerts.pid/uid/exe/cmd` 四列，`detail` 追加 `by[pid=.. uid=.. exe=.. cmd=.. ppid=..(..)]`，审计链同步落库 |
| 默认规则 | 上传/附件目录脚本（`*.php *.phtml *.php5 *.phar`）、`.user.ini`、`.htaccess`、隔离区 `open/exec`，播种到 `defend_rules` 可停用 |
| 降级 | 非 Linux / 内核 < 4.15 / 无 `CAP_SYS_ADMIN` / 容器限制 → `fanotify unavailable, fallback to inotify`，仅失去事前拒绝与事件 pid，其余功能不变 |

> 注意：`FAN_OPEN_PERM` 不区分 open 的读写标志，因此"写拦截"的可靠边界是「高危路径任何 open 都拒」＋「锁定文件用 `chattr +i`」。对普通业务文件的普通写，仍是「inotify 发现 → 秒级还原」，但告警现在能给出改它的进程。

### 2. Webshell 规则外置 + 请求侧检测

| 项 | 行为 |
|---|---|
| 规则文件 | `rules/webshell.json`：`{version, updated, note, rules:[{name, pattern, weight, flags}]}`；`load_ws_rules()` 按 mtime 热加载，非法/缺失回退内置 33 条并置 `error` |
| 签名 | 每次保存把文件 SHA256 与 `HMAC(key, "rules:" + sha256)` 写入 `meta.ws_rules_sha/ws_rules_sig`；守护进程每 60 秒校验，不符即 `rules_tamper` 告警，面板显示「校验失败」 |
| 更新途径 | 面板「预拦截与请求检测 → 规则文件」编辑 JSON 保存；或 `tg_ctl.py rules update --file rules.json`；`rules reset` 回内置 |
| 请求侧 | 守护进程线程 `_log_loop` 每 `access_log_interval` 秒 tail 配置的访问日志（inode 变化/截断自动从头），`parse_access_line` 解析 nginx/apache combined，`analyze_access_line` 对 target 做两轮 URL 解码后按 16 条规则打分（`eval(`9 / `system(`9 / `php://input`8 / `$_POST[`7 / `\$x(`3 等）＋上传目录脚本访问 +4 ＋POST 组合 +2；达 `access_log_threshold` 落 `access_hits` 表并告警 `webshell_traffic` |
| 联动 | `access_log_auto_quarantine=true` 时，把命中请求的 URL 映射到磁盘脚本、过一遍内容规则，达阈值即隔离并同步 fanotify 标记 |

### 3. 白名单学习模式 + 告警聚合

| 项 | 行为 |
|---|---|
| 学习 | `learn_start(days)` 写 `meta.learn_until`，期间 `created/modified/deleted/attrib` 只写 `learn_events`（按 60 秒去重）不告警不通知，仍写审计（`learn:<action>`）；`webshell / webshell_traffic / denied_* / 自保护类`照常告警；到期自动结束 |
| 候选 | `learn_candidates()` 按目录聚合：同目录 ≥3 个路径变更 → `dir/*` 目录候选，否则单文件候选；过滤已在白名单中的模式 |
| 应用 | `learn_apply(patterns, ttl_days, mode)`：`mode=window` 写 `allow_windows`（到期自动失效，期内匹配路径的变更自动接受为新基线不告警，用于发布窗口，支持 `ttl_days=0` 永久）；`mode=exclude` 直接写 `excludes` 永久白名单 |
| 聚合 | `agg_window`（默认 300 秒）内同一 `(action, 目录)` 只在首次或窗口到期时通知一次，`alerts` 照常逐条落库；`alert_agg` 表记录累计次数；`_digest_loop` 每 `agg_digest_interval` 秒把 `count>=2` 且未摘要的分组汇总成一条 Webhook 摘要；`agg_window=0` 关闭聚合 |
| 接口 | 页面新增「预拦截与请求检测」「学习模式与放行」两个页签；CLI 与面板 API 见下 |

## v1.4 可选增强引擎（依赖可缺，缺了自动降级）

设计原则：**有它更好，没它也能装、能跑**。所有第三方库统一收口在 `tg_opt.py`，缺失 / 加载失败 / 调用异常时一律回退标准库实现；`install.sh` 逐个安装到 `<数据目录>/pylib`（该目录会被 `tg_opt` 自动加入 `sys.path` 末尾），不污染宝塔面板的 Python 环境。

| 依赖 | 启用后新增的能力 | 缺失时降级为 | 落点 |
|---|---|---|---|
| `yara-python` | **YARA 规则引擎**：`rules/yara/webshell.yar`（内置 14 条规则，每条带 `meta.weight`），与 `rules/webshell.json` 正则规则**叠加打分**；匹配结果以 `yara:<rule>` 记入 `webshells.rules`；命中项展示为 `yara:php_eval_request_var` 等 | 跳过 YARA，仅用正则权重规则（行为与 v1.3 完全一致） | `tg_core.load_yara_rules / yara_match / yara_status / yara_rules_save / yara_rules_reset`；`analyze_script_ex()` 返回 `{score, hits, regex_hits, yara_hits}`，旧 `analyze_script()` 保持 `(score, hits)` 兼容 |
| `blake3`（次选 `xxhash`） | **快速指纹预筛**：`baseline` 表新增 `fp` 列（blake3 64 位 hex 或 xxh3 16 位 hex，一次读盘同时算 sha256+fp）；`scan()` / `verify_path()` 发现元数据变化时先算 fp，与基线 fp 一致即判定内容未变，跳过 sha256 重算，只更新 mtime/inode | 依次回退 `xxhash` → 直接逐文件 sha256（`fp` 列为空） | `tg_core.sha256_and_fp / fast_hash_file / baseline_unchanged_by_fp / fp_engine`；`tg_opt.fast_hash_file` |
| `psutil` | **系统与守护进程资源**：概览页新增 CPU / 负载 / 内存 / 磁盘卡片；`daemon_res` 给出守护进程 RSS、CPU、线程数、运行时长；`sysinfo` / `get_sysinfo` / `get_deps` 接口 | 回退读 `/proc/meminfo`、`/proc/loadavg`、`/proc/uptime`、`os.statvfs` 与 `/proc/<pid>`；Windows 下缺失字段返回空/None | `tg_opt.system_info / process_info`；`tg_core.system_info / daemon_resource`；`overview().sys / daemon_res` |
| `orjson` | **JSON 编解码加速**：用于 Webhook 请求体、扫描结果摘要与审计 detail 等热路径；`tg_opt.json_dumps/json_loads` 在遇到不支持的类型/非字符串键时自动回退标准库 `json` | 回退标准库 `json` | `tg_opt.json_dumps / json_loads`（**`canonical()` 与所有 HMAC 签名输入不使用 orjson**，签名结果与标准库逐字节一致） |

**YARA 规则管理**

- 规则文件 `rules/yara/webshell.yar` 与 `rules/webshell.json` 同等待遇：保存时先编译校验，通过后原子落盘，再把 `sha256` 与 `HMAC(key, "yara:"+sha)` 写入 `meta.yara_rules_sha / yara_rules_sig`；文件被改动 / 删除后 `yara_status().sig_ok=false`，`security_status()` 会把它列入自保护 `problems`（Admin 面板显示「YARA 规则异常」）。
- 热更新：`current_yara_rules()` 按 `(mtime_ns, size)` 自动重编译；守护进程无需重启，2 秒内生效。新文件编译失败时保留上一次可用规则并记录 `error`，不会因一次错误规则导致检测停摆。
- 管理入口：面板「预拦截与请求检测 → YARA 规则」编辑 / 保存 / 重置；CLI `tg_ctl.py yara [status|test|update|reset|reload]`；面板 API `get_yara / save_yara / reset_yara`。
- 权重与阈值：YARA 每条规则命中取 `meta.weight`（1~100，缺省 6），与正则命中权重累加到同一个 `webshell_threshold`（默认 6）上判定。

**配置项（v1.4 新增）**

| 键 | 默认 | 说明 |
|---|---|---|
| `yara_enabled` | `true` | 是否启用 YARA 引擎（`yara-python` 缺失时即使为 true 也会自动跳过） |
| `fast_hash_enabled` | `true` | 是否启用 blake3/xxhash 快速指纹预筛（依赖缺失时自动回退 sha256） |

**降级验证**：`python -m pytest -q` 中 `test_v14.py` 用 monkeypatch 模拟了 yara 缺失、blake3 缺失、psutil 缺失、orjson 不支持类型、规则编译失败、规则超时/异常、匹配抛异常等全部降级路径；`tg_ctl.py deps` 可随时查看各引擎实时状态。

## 自保护与审计链（v1.1.0 起，v1.2.0 加固，v1.2.1 滚动提速）

| 机制 | 实现 |
|---|---|
| **HMAC 密钥** | 首次初始化生成 32 字节随机密钥，`secret.key`（0600，root）。初始化后**不会**在缺失时自动重建——密钥被删会直接报 `key_lost` 异常，而不是悄悄换新密钥掩盖痕迹。密钥路径优先级：环境变量 `TG_HMAC_KEY_FILE` → `key_location` 文件（`tg_ctl.py key-move /mnt/secure/tg.key` 写入）→ 数据目录默认路径；密钥外置后本机数据目录被整目录删除不会同时删掉密钥 |
| **审计链** | 每条告警与关键操作（配置变更、目录/白名单增删、恢复/接受、加锁/解锁、隔离/删除、基线重建、扫描、自封存、审计校验、密钥迁移、守门启停、任务执行）都追加到 `audit_log`：`mac = HMAC-SHA256(key, "audit:" + canonical([prev, id, ts, event, path, detail, source]))`，`prev` 为前一条 `mac`（首条为 64 个 0），改任一条即整链断裂 |
| **锚点** | 每次追加同时向 `audit.anchor` 写一行 `ts<TAB>id<TAB>mac<TAB>sig`（`sig = HMAC(key, "anchor:<id>:<mac>")`）。链头另存 `meta.audit_head_id/mac`，用于发现链尾截断或清空；`anchor_path` 可配置第二个锚点文件（异盘 / NFS / 对象存储挂载） |
| **锚点外送** | `anchor_sink` 配置 HTTP(S) 采集端后，守护进程按 `anchor_sink_interval`（默认 60 秒）把最新锚点行以 JSON `{host,id,ts,mac,sig,keyfp,sent_at,version}` POST 出去；看门狗同样兜底推送。连续失败或超过 `max(600, interval*10)` 秒未成功会进入安全状态异常并在面板提示 |
| **三层校验** | ① `audit_tail_ok()`：O(1) 链尾 + meta 链头 + 锚点，守护进程每 60 秒；② `audit_rolling_verify()`：守护进程独立线程（`_rv_loop`，不阻塞 inotify 主循环）每 `audit_rolling_interval` 秒（默认 3 秒）逐行重算最多 `audit_rolling_rows` 条（默认 50000 行，实测约 5.5 万行/秒，一轮约 0.9 秒），游标签名存 `meta.audit_verify_state/sig`，循环推进直至回到链头 —— 在线行数 ≤ 50000 时**每轮都重算全表**，中间某条只改内容不重算 mac 在 3~4 秒内即被检出；超过 50000 行时检出延迟 ≈ `ceil(N/50000) × 3` 秒（10 万行约 6 秒）；游标被改写/删除会因签名不符被识别并强制从链起点重算；③ `verify_audit()`：全量校验（归档段 + 在线表 + meta + 锚点），面板「校验审计链」/ `tg_ctl.py verify` / 每日 cron |
| **审计归档** | 在线记录超过 `audit_archive_rows`（默认 100000）时，最早一批（≤ `audit_archive_batch`，默认 40000 行）打包为 `logs/audit/audit-<first>-<last>.jsonl.gz`：首行 header（首尾 id、prev、末 mac、行数）+ 每行完整记录；文件 SHA256 与段签名 `HMAC(key, "seg:" + canonical([...]))` 写入 `audit_segments` 表；随后删除在线表已归档行、把归档前缀 `{id,mac}` 带签名写入 meta、把 `audit.anchor` 压缩为「边界行 + 尾部锚点」。全量校验会把归档段与在线表当作一条连续链重算，段文件被删/被改/前缀被改都会报错。守护进程每 60 秒检查阈值自动归档，看门狗与每日 cron 兜底 |
| **配置签名** | `save_config` 先写 `config.bak.json`、再写 `config.json`、最后写 `config.sig`（对原始配置对象 `HMAC(key, "cfg:" + canonical(cfg))`）。加载时校验：签名不符或缺失（且已有审计记录）→ 回退到签名备份并把恢复结果重新签名落盘，另存 `config.json.tampered` 留证，产生 `config_tamper` 告警；旧版 v1.0.0 升级首次加载自动补签 |
| **自检清单** | `self_seal()` 把插件自身 12 个文件（`tamper_guard_main.py / tg_core.py / tamper_daemon.py / tg_ctl.py / index.html / info.json / icon.png / static/js/main.js / install.sh / uninstall.sh / service / init`）与已安装的系统侧文件（`tamper_guard.service`、`/etc/init.d/tamper_guard`、`/etc/cron.d/tamper_guard`、`tamper_guard_watchdog.timer`、`tamper_guard_watchdog.service`）的 SHA256 封进 `selfcheck.json`，再做 HMAC 签名。守护进程每 60 秒、看门狗每分钟、概览页每次渲染都会重算比对，命中即 `self_tamper` 告警（清单自身被改也会因签名失败被检出） |
| **签名心跳** | 守护进程每 2 秒写 `run/heartbeat.json`（`ts / pid / mode / watches / pending / entries / last_scan / selfcheck / audit_ok / rolling / audit_head`），并附 `sig = HMAC(key, "hb:" + canonical(doc))`；超时（默认 90 秒）或签名不符视为失联 / 伪造 |
| **双路看门狗** | ① `/etc/cron.d/tamper_guard` 每分钟 `watchdog --auto-restart --quiet`，每天 03:17 `verify` + `archive`；② `tamper_guard_watchdog.timer`（systemd，`OnUnitActiveSec=60s`）执行同一命令，cron 被删或 cron 服务停止时仍可巡检。看门狗检查：守护进程存活、心跳新鲜度与签名、密钥、配置签名、**尾校验 + 滚动校验**（不再每分钟全表重算）、自检清单；异常告警（进审计链并触发 Webhook），进程停止或心跳超时自动 `start`/`restart`（SQLite 条件更新原子节流 120 秒，两路并发不会重复拉起）。面板手动「停止实时防护」落 `run/daemon.disabled` 标记，看门狗不拉起 |

> 自检清单封存的是**当前磁盘内容**。升级插件或手工改过插件文件后，需在「安全审计」页点击「重新封存自检清单」或执行 `tg_ctl.py self-seal`，否则会持续报 `self_tamper`。

## 命令行工具 tg_ctl.py

```bash
PY=/www/server/panel/pyenv/bin/python3
CTL=/www/server/panel/plugin/tamper_guard/tg_ctl.py

$PY $CTL init                  # 初始化数据目录/数据库/默认配置
$PY $CTL baseline              # 增量更新基线（当前文件为可信）
$PY $CTL baseline --rebuild    # 清空并重建基线
$PY $CTL scan                  # 全量完整性扫描并处置
$PY $CTL webshell              # 全量 Webshell 扫描（--quarantine 直接隔离命中项）
$PY $CTL restore /path/file    # 从备份库恢复单个文件
$PY $CTL accept /path/file     # 接受当前文件为新基线
$PY $CTL lock /path/file       # chattr +i 加锁（自动补基线）
$PY $CTL unlock /path/file     # 解锁
$PY $CTL dir-add /path         # 添加保护目录
$PY $CTL exclude-add '*.bak'   # 添加白名单
$PY $CTL status                # 输出概览 JSON
$PY $CTL test-notify           # 发送测试 Webhook
$PY $CTL audit --limit 50      # 查看最近 N 条签名审计记录
$PY $CTL verify                # 全量校验审计链（含归档段）+ meta 链头 + 锚点（失败返回码 1）
$PY $CTL verify --quick        # 只做尾校验 + 单窗口滚动校验（高频巡检用）
$PY $CTL archive [--force]     # 把最早一批审计记录归档为带签名的 jsonl.gz 并压缩锚点
$PY $CTL self-seal             # 重新封存自检清单（升级/改代码后执行）
$PY $CTL anchor                # 输出最新锚点行，复制到异地留存
$PY $CTL anchor --push         # 立即把最新锚点推到 anchor_sink
$PY $CTL key-move /mnt/secure/tg.key  # 把 HMAC 密钥迁到数据目录之外（异盘 / 只读挂载）
$PY $CTL key-path              # 查看密钥路径、是否外置、指纹
$PY $CTL watchdog --auto-restart  # 看门狗（cron + systemd timer 每分钟调用）；无异常返回 0，有问题返回 1
$PY $CTL daemon                # 前台运行守护进程（systemd/init 调用）
$PY $CTL fan                   # 查看 fanotify 可用性、内核版本与原因
$PY $CTL defend                # 列出预拦截规则
$PY $CTL defend add '*/uploads/*.php' --kind open --note '上传目录脚本'
$PY $CTL defend del <id> | defend toggle <id>
$PY $CTL rules                 # 规则文件状态（source/version/count/sig_ok/sha256）
$PY $CTL rules update --file r.json   # 导入并签名新规则（格式 {"rules":[{name,pattern,weight,flags}]}）
$PY $CTL rules reset           # 重置为内置规则
$PY $CTL learn start --days 7  # 开启学习模式
$PY $CTL learn stop | learn status | learn candidates
$PY $CTL learn apply --all --mode window --ttl-days 7   # 候选转临时放行窗口
$PY $CTL learn apply --patterns '*/cache/*' --mode exclude   # 转永久白名单
$PY $CTL accesslog detect      # 自动探测访问日志路径
$PY $CTL accesslog scan --apply --lines 20000   # 离线扫最近日志并落库告警
$PY $CTL digest                # 立即推送一次聚合摘要
$PY $CTL yara                  # YARA 规则状态（引擎版本/条数/签名/是否启用/错误）
$PY $CTL yara test --file r.yar    # 只编译校验 YARA 规则，不落盘
$PY $CTL yara update --file r.yar  # 编译校验 + 落盘 + HMAC 签名（2 秒内热生效）
$PY $CTL yara reset            # 重置为内置 14 条 YARA 规则
$PY $CTL deps                  # 可选增强依赖状态（yara/blake3/xxhash/psutil/orjson）
$PY $CTL sysinfo               # 主机资源与守护进程占用（RSS/CPU/线程/运行时长）
```

重任务（scan / baseline / webshell）通过 `run/task.lock` 文件锁串行化，同一时刻只允许一个任务执行，面板异步任务通过 `tasks` 表轮询状态，避免面板请求超时。

## 面板后端 API（tamper_guard_main.py）

调用方式：`POST /plugin?action=a&s=<方法名>&name=tamper_guard`，参数不要使用 `action`、`s`、`name`、`a`。统一返回 `{"status": true|false, "msg": "...", ...}`。

`get_defend` `add_defend(pattern,kind,note)` `del_defend(id)` `toggle_defend(id)` `get_rules` `save_rules(rules,note)` `reset_rules` `get_yara` `save_yara(rules,note)` `reset_yara` `get_learn` `start_learn(days)` `stop_learn` `apply_learn(patterns|all,mode,ttl_days)` `del_window(id)` `get_access(p,rows)` `detect_access_logs(paths)` `overview` `get_sysinfo` `get_deps` `get_alerts(p,rows,filter)` `handle_alert(id)` `handle_all_alerts` `restore_file(path)` `accept_file(path)` `get_dirs` `add_dir(path)` `del_dir(id)` `toggle_dir(id,enabled)` `import_sites` `get_excludes` `add_exclude(pattern)` `del_exclude(id)` `get_baseline(p,rows,kw)` `scan_now` `rebuild_baseline` `update_baseline` `webshell_scan` `get_task(task_id)` `get_tasks` `get_webshells(p,rows,filter)` `quarantine_webshell(id)` `remove_webshell(id)` `ignore_webshell(id)` `get_quarantine` `restore_quarantine(id)` `delete_quarantine(id)` `get_locks` `lock_file(path)` `unlock_file(path)` `get_config` `save_config` `test_notify` `daemon_control(op)` `get_logs(lines)` `get_security` `get_audit(p,rows,kw)` `verify_audit` `archive_audit(force)` `self_seal` `export_anchor`

`get_yara` 返回 `{status: {...yara_status}, text: "<当前规则文本>"}`；`save_yara(rules,note)` 与 `reset_yara` 成功时 `status` 为规则状态对象、失败时 `status=false` 并带 `msg`（与 `get_rules/save_rules` 约定一致）。

`overview` 返回额外包含 `sys`（主机资源快照）、`daemon_res`（守护进程 RSS/CPU/线程/运行时长）、`engine`（yara / fast_hash / orjson / psutil 生效状态）。

`overview` 返回额外包含 `security` 摘要：`{ok, problems, key_ok, selfcheck, config, audit_ok, audit_total, audit_head_id, heartbeat, watchdog}`。

`get_security` 返回：`{ok, problems, key, selfcheck, config, audit{total, head_id, chain_ok, rolling{cursor,cycle,full_at,checked,window,cycle_seconds}, archived_rows, segments, archive_ok}, heartbeat, watchdog, sink{configured,ts,age,ok,id,err}, anchor}`。

## 配置项（config.json）

| 键 | 默认 | 说明 |
|---|---|---|
| `mode` | `restore` | `restore` 自动恢复 / `monitor` 仅告警 |
| `scan_interval` | `1800` | 守护进程定时全量扫描间隔（秒），0 关闭 |
| `debounce` | `0.5` | inotify 事件去抖（秒，0.1 ~ 10） |
| `hash_max_size` | `20971520` | 超过该字节数的文件不纳入完整性基线 |
| `vault_max_size` | `5242880` | 超过该字节数的文件不保存还原副本（仍校验） |
| `max_content_scan` | `262144` | Webshell 检测读取的最大字节数 |
| `webshell_threshold` | `6` | Webshell 判定阈值 |
| `min_alert_interval` | `60` | 同路径同动作告警去重窗口（秒） |
| `auto_remove_new` | `false` | 是否自动隔离保护目录内新增文件（较激进，配合白名单使用） |
| `auto_lock_on_tamper` | `false` | 恢复后自动对文件 `chattr +i` |
| `webshell_auto_quarantine` | `false` | 发现 Webshell 自动隔离 |
| `notify_enabled` / `notify_type` / `notify_url` | 关 / `generic` / 空 | Webhook 通知 |
| `max_watch_dirs` | `20000` | 守护进程最多监听的目录数（超过会记录警告并停止新增） |
| `watchdog_auto_restart` | `true` | 看门狗发现守护进程停止 / 心跳超时时自动拉起 |
| `heartbeat_stale` | `90` | 心跳超过该秒数未更新判定失联（15 ~ 3600） |
| `anchor_path` | `空` | 第二个锚点文件的绝对路径（异盘 / 网络盘），留空只写 `audit.anchor` |
| `anchor_sink` | `空` | 锚点外送 HTTP(S) 地址，留空不推送；推送内容为最新锚点行 JSON |
| `anchor_sink_interval` | `60` | 锚点外送最小间隔（秒，10 ~ 3600） |
| `audit_rolling_rows` | `50000` | 滚动全量校验每轮逐行重算的最大行数（100 ~ 1000000，实测约 5.5 万行/秒）；在线 N 条时全覆盖周期 ≈ `ceil(N/该值) × 间隔` 秒 |
| `audit_rolling_interval` | `3` | 滚动校验间隔（秒，1 ~ 3600），守护进程独立线程执行；在线 N 条时检出延迟 ≈ `ceil(N/每轮行数) × 该值` 秒 |
| `audit_archive_rows` | `100000` | 在线审计记录超过该行数触发自动归档；`0` 关闭（1000 ~ 100000000） |
| `audit_archive_batch` | `40000` | 单次归档打包的最大行数（100 ~ 1000000） |
| `fanotify_enabled` | `true` | 启用 fanotify 预拦截 + 事件 pid 溯源；不可用自动降级 inotify |
| `defend_enabled` | `true` | 命中 `defend_rules` 时返回 `FAN_DENY`（关闭后规则只记录不拦截） |
| `defend_allow_uids` | `0` | 预拦截放行的 uid（逗号分隔；默认放行 root 避免阻塞面板/备份） |
| `defend_allow_pids` | `空` | 预拦截放行的 pid（逗号分隔，应急调试用） |
| `access_log_enabled` | `false` | 启用请求侧 Webshell 检测（解析访问日志） |
| `access_log_paths` | `空` | 访问日志绝对路径，逗号/换行分隔；面板「自动探测日志」可一键填入 |
| `access_log_interval` | `5` | 日志轮询间隔（秒，1 ~ 300） |
| `access_log_threshold` | `6` | 请求侧打分阈值（1 ~ 40） |
| `access_log_auto_quarantine` | `false` | 请求侧命中后联动隔离对应脚本 |
| `agg_window` | `300` | 告警聚合窗口（秒）；同一动作同一目录窗口内只通知一次并累计，`0` 关闭 |
| `agg_digest_interval` | `300` | 聚合摘要推送间隔（秒，10 ~ 86400） |
| `yara_enabled` | `true` | v1.4：启用 YARA 规则引擎（`yara-python` 缺失时自动跳过） |
| `fast_hash_enabled` | `true` | v1.4：启用 blake3/xxhash 快速指纹预筛（依赖缺失时自动回退 sha256） |

## 已知边界（v1.3.0 修订）

v1.2.0 修复了 v1.1.0 列出的三条边界；v1.2.1 把滚动校验从「每 60 秒 2000 行」提速到「每 3 秒 50000 行、独立线程」，中间记录改写的检出延迟从约 50 分钟（10 万行）降到约 6 秒（≤5 万行 3~4 秒）。落地方式与**仍然存在**的残余边界如下：

| 原边界 | 修复方式 | 残余边界 |
|---|---|---|
| 中间记录被改写只能手动全量发现 | 滚动全量校验：守护进程独立线程每 `audit_rolling_interval` 秒（默认 3 秒）逐行重算 `audit_rolling_rows` 条（默认 50000），游标签名并循环推进，全部在线记录在有界周期内被逐行验证；游标被改写/删除会因签名不符被识别并强制从头重算 | 检出延迟上界 = `ceil(在线行数 / window) × interval` 秒（默认 ≤5 万行约 3~4 秒，10 万行约 6 秒，20 万行约 12 秒）；单轮重算 IO/CPU 约 `window / 5.5 万` 秒（默认 0.9 秒），在独立线程执行不阻塞实时监听，但会与主循环争用 SQLite 写锁（WAL + 30 秒 busy_timeout）。尾校验仍即时（O(1)）覆盖截断/清空/替换 |
| 审计表与锚点只增不减 | 自动归档：在线行数超过 `audit_archive_rows` 时打包为带 SHA256 与段签名的 `.jsonl.gz` 段，删除在线已归档行、把归档前缀带签名写入 meta、压缩 `audit.anchor` 为「边界行 + 尾部」；全量校验跨段连续重算 | 归档段只增不减（归档文件本身不会自动删除，需按 `logs/audit/` 自行转储）；归档期间持有写事务，超大 `audit_archive_batch` 会短暂阻塞其他写入，建议保持默认值；`get_audit` 只查在线表，历史记录需直接查 `logs/audit/*.jsonl.gz` |
| 本机证据被整体清除后无外部记录 | ① `anchor_sink` 锚点外送（守护进程 + 看门狗推送最新锚点 JSON 到远端）；② `key-move` 把 HMAC 密钥迁出数据目录；③ systemd timer 作为 cron 之外的第二路看门狗；④ 归档前缀 / 滚动游标 / 自检清单全部签名，删除或回退会留下可检出的断点 | 信任根仍是 HMAC 密钥与至少一条看门狗通道（cron 或 systemd timer 或远端 `anchor_sink` 三者只要留其一即可发现本机证据被清）。拥有 root 且同时清除密钥、数据库、锚点、归档段、`selfcheck.json`、两路看门狗**且已切断 `anchor_sink` 网络**的对手，本机已无法自证——此时唯一的发现途径是远端采集端保存的最后一条锚点（`host / id / mac / sig / keyfp`）与当前链头不一致。密钥外置、`anchor_path` 挂到异盘/NFS、开启 `anchor_sink` 是三条相互独立的加固，建议至少开启两条 |

其余边界不变：

- **v1.4 可选引擎的残余边界**：依赖缺失时静默降级（设计如此）——若需要确定性检测能力，请用 `tg_ctl.py deps` 确认 `yara` 为可用，并在面板「设置 → 可选增强引擎」核对状态；YARA 匹配带 2 秒超时，超时/匹配异常按未命中处理（编译类错误会体现在 `yara_status.error`）；快速指纹（blake3/xxhash）只做「内容未变」的预筛、不替代完整性锚点，`baseline.fp` 列与基线表其他列同信任级别（未单独 HMAC）。

- 守护进程依赖 Linux inotify；本仓库在 Windows 上完成了核心逻辑、面板 API、CLI 与守护进程自检钩子的测试，真实 inotify / `chattr` / systemd / cron / systemd timer 行为需在目标 Linux 服务器上按下方清单验证。
- `chattr +i` 需要 root 与支持不可变属性的本地文件系统；overlay、tmpfs、NFS、FAT 等会失败并在页面给出原因。
- 大于 `hash_max_size` 的文件不纳入完整性基线；大于 `vault_max_size` 的文件只能发现篡改但无法自动还原。
- 日志、缓存、运行目录、上传目录默认不参与完整性校验，仅上传目录的脚本做 Webshell 检测。
- Webshell 检测为启发式规则打分，可能对混淆/加密马漏报，也可能对极少数正常代码误报；命中后不会自动删除，默认仅告警（自动隔离需手动开启），请在面板中人工确认。
- 进程内即时替换（写入后立刻改回）或在校验前恢复原状的攻击，inotify 可能看不到差异，需依赖定时全量扫描；极端高并发写入可导致 inotify 队列溢出，溢出时守护进程会自动触发一次全量扫描。
- 密钥被删后**不会**自动重建（避免掩盖痕迹）：`audit_tail_ok` / `verify` / 面板均报 `key_lost`，恢复方式是找回原 `secret.key`（或 `/mnt/...` 外置密钥 + `key_location`）；换新密钥等于放弃历史审计链，`self-seal` 会因签名不符被拒，需要人工重建数据目录。
- 锚点外送与归档均按本机时间为准，跨机时间线对比前请确认 NTP 同步。

v1.3.0 新增能力对应的残余边界：

- **fanotify 预拦截为路径+事件类型级，读不到 open(2) 的 flags**：FAN_OPEN_PERM 无法区分只读与可写 open，因此默认只对「正常业务不该被访问」的高危路径（上传目录脚本、.user.ini、.htaccess、隔离区、已判定 Webshell）做拒绝对任何 open；对普通业务文件的**写**仍是 inotify 发现 + 秒级还原（或 chattr +i），预拦截不覆盖这条路径。想让某目录「任何 open 都拒」可用 `tg_ctl defend add '<dir>/*' --kind open`，但会连带影响正常读，需自行验证。
- **FAN_OPEN_EXEC_PERM 需要内核 >= 5.0**（4.15~4.19 仅支持基础权限事件）；fanotify_init 失败或容器缺 CAP_SYS_ADMIN 时整体降级 inotify（面板与心跳标注 fan_mode=inotify 与原因），不阻断其他功能。
- **溯源依赖 /proc/<pid> 可读**：进程在事件投递前退出时 uid 取不到（uid=-1），此时告警只保留 pid；读取 /proc 与解析命令行是用户态开销，仅在事件到达时同步执行（毫秒级），高并发写入场景会放大 CPU。
- **请求侧检测只解析 combined 格式日志**：自定义 log_format（JSON、分号分隔等）不识别；只对已写入日志且被轮询到的请求生效（默认 5 秒间隔），且需要日志里保留 query string（nginx 默认 $request 含 query，若改用 $uri 则拿不到参数）；命中是打分不是判决，误报靠阈值与白名单调。
- **学习模式不是自动安全**：学习期只抑制变更类告警（Webshell/预拦截/自保护仍告警），且候选一律需人工勾选确认后才生效；mode=window 的放行期内匹配路径的**任何**变更都会被自动接受为新基线，窗口过期前建议核对 allow_windows 列表。
- **聚合只是通知层面的收敛**：alerts 表仍逐条落库（带 min_alert_interval 去重），摘要按 agg_digest_interval 异步推送，推送失败只记 daemon.log 不重试补发。
- 受保护目录树很大时，fanotify 标记数 = 保护根数量 + 高危目录数（按目录标记覆盖子树），不随文件数增长；inotify 仍按目录数受 max_watch_dirs 限制。

## 上线验收清单

```bash
# 1. 服务状态
systemctl status tamper_guard --no-pager        # 或 /etc/init.d/tamper_guard status
cat /www/server/tamper_guard/run/daemon.pid
tail -n 50 /www/server/tamper_guard/logs/daemon.log
# 2. 防护生效（自动恢复模式）：改一个站点文件后 2 秒内查看内容是否被还原、告警是否产生
echo '<?php                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           ?>"))
EOF
# 期望 hits 同时含 eval_request 与 yara:php_eval_request_var，score >= 9

# 10.3 YARA 热更新与签名：非法规则应被拒绝且不覆盖；合法规则 2 秒生效；篡改文件后 sig_ok=false
$PY $CTL yara test --file /tmp/bad.yar            # 返回码 1（如规则语法错误）
cp /www/server/panel/plugin/tamper_guard/rules/yara/webshell.yar /tmp/w.yar
$PY $CTL yara update --file /tmp/w.yar && $PY $CTL yara status | grep '"sig_ok": true'
printf '\n' >> /www/server/panel/plugin/tamper_guard/rules/yara/webshell.yar
sleep 2; $PY $CTL status | grep -c 'YARA 规则异常'   # >0：自保护 problems 中应出现 YARA 规则异常
$PY $CTL yara reset

# 10.4 快速指纹预筛：基线应写入 fp；仅 touch（内容不变）后扫描不重算 sha256、无 modified 告警
sqlite3 /www/server/tamper_guard/tg.db "select path, length(fp) from baseline limit 3;"   # blake3=64 / xxhash=16
touch /www/wwwroot/<site>/index.php && sleep 2
$PY $CTL scan | grep -E '"modified"|"elapsed"'
ls -l /www/server/tamper_guard/logs/daemon.log | tail -1

# 10.5 资源采集与引擎卡片：面板「概览」应显示 CPU / 内存 / 磁盘 / YARA 引擎 / 快速指纹卡片
$PY $CTL sysinfo | grep -E 'mem_percent|disk_percent|cpu_percent|rss|cpus'

# 10.6 降级演练（模拟缺库）：屏蔽 yara 后检测仍按正则工作、规则保存被拒绝
$PY - <<'EOF'
import sys; sys.path.insert(0, '/www/server/panel/plugin/tamper_guard')
import tg_opt, tg_core as c
tg_opt._LOADED['yara'] = None
c.load_yara_rules(force=True)
print(c.yara_status()['available'], c.analyze_script_ex('x.php', '<?php eval($_POST[1]);')['yara_hits'])
EOF
```
