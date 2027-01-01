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
