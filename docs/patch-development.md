# Tamper Guard 补丁开发文档

> 适用版本：v1.6.0+ · 对应实现：`prehook_upgrade/online_update.py`、`prehook_upgrade/api/online_center_api.py`、`prehook_upgrade/frontend/online.js`

本文定义**如何开发、验证、发布与回滚可被「在线更新与补丁中心」直接消费的补丁**。补丁分两类：

| 类型 | 载体 | 用途 | 入口 |
|---|---|---|---|
| **在线热补丁** | `prehook_upgrade/patches/*.diff` 或 `*.patch` | 小范围改代码、加菜单、加静态资源、修文案，从 GitHub 目录随时拉取并应用 | 面板「在线更新与补丁 → GitHub 补丁中心」 |
| **集成级补丁** | `prehook_upgrade/apply_*_upgrade.py` | 新增一整套能力（新增 Mixin、迁移表、改多文件、需幂等与逐字节回滚） | `install.sh` 或在线更新后的 `_UPGRADE_CHAIN` 重放 |

---

## 1. 在线热补丁的完整生命周期

```
开发者提交 .diff / .patch 到 GitHub 仓库 prehook_upgrade/patches/
        │
        ▼
面板「GitHub 补丁中心」 list_online_patches()
  → GET /repos/<owner>/<repo>/contents/<patch_dir>?ref=<branch>
  → 逐个下载正文，计算 sha256，只展示前 12 行 preview
        │
        ▼
点击「预检」 preview_online_patch()
  → apply_patch_text(content, plugin_dir, dry_run=True)
  → 全文件上下文校验，不写盘
        │
        ▼
点击「应用」 apply_online_patch()
  → 比对 sha256（可选）
  → 全量预检 → 备份到 <插件目录>/../tamper_guard_online_patch_backup_<时间戳>/
  → 逐文件落盘 → tg_ctl.py self-seal → 写 online_patch_logs
        │
        ▼
点击「回滚」 rollback_online_patch(backup_dir)
  → 按备份文件名 rel.replace('/', '__') 还原 → self-seal → 写日志
```

**首次使用门禁**：所有联网接口（`list_online_patches` / `preview_online_patch` / `apply_online_patch` / `check_online_update` / `do_online_update`）都先检查 `privacy_state()['accepted']`，未同意隐私协议返回 `need_privacy: True`；前端 `installPrivacyGate()` 在同意前排队所有 `tg.api()` 业务请求。补丁列表与更新检查还要求 `online_enabled == True`。

---

## 2. 目标路径白名单（硬约束）

补丁中的 `--- a/...` / `+++ b/...` 是**相对宝塔插件目录 `/www/server/panel/plugin/tamper_guard/` 的路径**，不是仓库根目录路径。

`safe_target_path()` 的判定顺序：

1. `validate_rel_path()`：拒绝空路径、以 `/` 开头、路径段含 `..`、含 `\` 或 `:`；
2. 白名单命中：精确文件名 `_ALLOWED_EXACT` 或前缀 `_ALLOWED_PREFIX`；
3. `os.path.abspath()` 归一化后必须仍在 `plugin_dir` 内。

**精确允许（`_ALLOWED_EXACT`）**

```
tg_core.py, tamper_guard_main.py, tamper_daemon.py, index.html, tg_ctl.py,
info.json, install.sh, uninstall.sh,
prehook_panel_api.py, db_guard_panel_api.py, mail_notify_api.py, online_center_api.py,
mail_notify.py, online_update.py
```

**前缀允许（`_ALLOWED_PREFIX`）**

```
static/    prehook_kit/    prehook/    db_guard/    rules/    tests/    docs/
```

| 示例路径 | 结果 | 原因 |
|---|---|---|
| `tg_core.py` | 允许 | 命中 `_ALLOWED_EXACT` |
| `static/js/online_probe.js` | 允许 | 命中 `static/` |
| `prehook_kit/policy/judge.py` | 允许 | 命中 `prehook_kit/` |
| `prehook_upgrade/online_update.py` | **拒绝** | 仓库路径，不是插件内路径；插件内对应 `online_update.py` |
| `../guard.db` | **拒绝** | 含 `..` |
| `/www/server/panel/data/config.json` | **拒绝** | 绝对路径 + 不在白名单 |
| `static/js/../../etc/passwd` | **拒绝** | 含 `..` |
| `config.json` | **拒绝** | 受 HMAC 签名的本地配置，禁止补丁改写 |
| `tamper_guard.service` | **拒绝** | 系统侧文件，不在白名单 |

---

## 3. Unified Diff 格式规范

解析器 `parse_unified_diff()` 是纯标准库实现，只认标准 unified diff 的最小子集。**不支持** `diff --git` / `index` / `new file mode` / `rename from` / `Binary files` 等 Git 扩展头（这些行会被忽略，不报错，但也不产生效果）。

### 3.1 必须遵守的格式

```diff
--- a/<插件内相对路径>
+++ b/<插件内相对路径>
@@ -old_start,old_count +new_start,new_count @@
 上下文行（行首恰好一个空格）
-被删除的行
+新增的行
 上下文行
```

- **编码**：UTF-8，行尾统一 `\n`（解析器会把 `\r\n` / `\r` 归一化为 `\n`；写盘时 `newline=''` 保留 `\n`）。
- **文件头**：`--- a/...` 与 `+++ b/...` 必须相邻；`a/`、`b/` 前缀可选，有则剥离。
- **新建文件**：`--- /dev/null` + `+++ b/<相对路径>` + `@@ -0,0 +1,N @@`，所有 `+` 行组成文件内容。
- **删除文件**：`--- a/<相对路径>` + `+++ /dev/null` + hunk 为空或全 `-`。
- **多文件 / 多 hunk**：一个 `.diff` 可含多个文件段与多个 hunk，顺序不限。
- **上下文行**：以单个空格开头；空行作为上下文时也建议写成一个空格 ` `，避免与补丁段尾分隔符混淆。
- **建议上下文 ≥ 3 行**：解析器定位 hunk 分三级，上下文越少越容易误匹配。

### 3.2 hunk 定位与落盘策略（写补丁时必须知道）

`_find_hunk()` 按以下顺序定位每个 hunk 的 `old_lines`：

1. **exact**：从 `@@ -old_start` 推算的位置精确匹配；
2. **offset**：允许行号漂移，在全文搜索第一个完全匹配的块；
3. **fuzzy**：忽略每行首尾空白后再全文搜索。

`apply_file_patch()` 把命中位置按**倒序**应用，避免多 hunk 行号互相偏移。`apply_patch_text()` 先在内存中对**所有文件全部预检**，任何一处失败就整体返回 `ok: False` 且不写任何文件；全部通过才创建备份并落盘。

### 3.3 不支持的能力

- 二进制文件（含图片、`.pyc`、`.so`）
- 文件重命名 / 复制 / chmod 权限变更
- 行内正则或条件判断（unified diff 是纯文本替换，没有脚本能力）
- 直接修改 SQLite 数据库文件（数据库变更走迁移脚本）

---

## 4. 手把手：生成并应用一个在线补丁

以「给面板新增一个静态探针脚本」为例，目标是在插件目录新增 `static/js/online_probe.js`。

### 4.1 准备两份插件源码

```bash
WORK=/tmp/tg_patch_dev
rm -rf "$WORK" && mkdir -p "$WORK"
cp -r /www/server/panel/plugin/tamper_guard "$WORK/a"
cp -r /www/server/panel/plugin/tamper_guard "$WORK/b"
```

### 4.2 在 `b` 中做修改并生成 diff

```bash
cat > "$WORK/b/static/js/online_probe.js" <<'EOF'
window.tgOnlineProbe = function () {
    return { ok: true, ts: Date.now() };
};
EOF

cd "$WORK"
diff -u a/static/js/online_probe.js b/static/js/online_probe.js \
  | sed '1s|^--- a/|--- /dev/null|; 2s|^+++ b/|+++ b/|' \
  > online_probe.diff
```

生成结果（注意 `--- /dev/null` 与 `@@ -0,0 +1,3 @@`）：

```diff
--- /dev/null
+++ b/static/js/online_probe.js
@@ -0,0 +1,3 @@
+window.tgOnlineProbe = function () {
+    return { ok: true, ts: Date.now() };
+};
```

改已有文件的标准命令（保证头是 `--- a/...` / `+++ b/...`）：

```bash
cd "$WORK" && diff -u a/tg_core.py b/tg_core.py > tg_core_fix.diff
```

### 4.3 本地预检与回滚演练（必须做）

```bash
cd /c/Users/Administrator/WorkBuddy/2027-01-01-18-16-16
python - <<'PY'
import os, shutil, sys, tempfile
sys.path.insert(0, 'prehook_upgrade')
import online_update as ou

tmp = tempfile.mkdtemp(prefix='tg_patch_check_')
plugin = os.path.join(tmp, 'tamper_guard')
shutil.copytree('tamper_guard', plugin)
diff = open('/tmp/tg_patch_dev/online_probe.diff', encoding='utf-8').read()

# 1) dry_run：只校验，不写盘
r = ou.apply_patch_text(diff, plugin, dry_run=True)
assert r['ok'], r['error']
print('dry_run changed:', r['changed'])
assert not os.path.exists(os.path.join(plugin, 'static/js/online_probe.js'))

# 2) 正式应用
r = ou.apply_patch_text(diff, plugin)
assert r['ok'], r['error']
print('applied:', r['changed'], 'backup:', r['backup_dir'])
assert os.path.isfile(os.path.join(plugin, 'static/js/online_probe.js'))

# 3) 回滚并逐字节核对
ok, msg = ou.rollback_patch_backup(r['backup_dir'], plugin)
assert ok, msg
assert not os.path.exists(os.path.join(plugin, 'static/js/online_probe.js'))
print('rollback:', msg)
shutil.rmtree(tmp, ignore_errors=True)
PY
```

### 4.4 提交到补丁仓库

```bash
mkdir -p prehook_upgrade/patches
cp /tmp/tg_patch_dev/online_probe.diff prehook_upgrade/patches/20270102_online_probe.diff
sha256sum prehook_upgrade/patches/20270102_online_probe.diff
```

文件命名建议：`YYYYMMDD_<功能或编号>.diff`，按日期排序便于面板浏览。提交后，面板「GitHub 补丁中心」点击「刷新列表」即可看到；把上面 `sha256sum` 的结果发给使用者，让他在应用时核对 SHA256。

### 4.5 命令行更新指令（SSH / 宝塔终端 / 定时任务）

面板「在线更新与补丁」页底部提供可一键复制的指令；命令行与面板共用 `online_update.py` 引擎、同一份 `config.json` 与隐私协议状态：

```bash
# 远程一键更新（自动定位插件目录；老插件缺模块时自动补齐 update_cli.py / online_update.py）
curl -fsSL https://raw.githubusercontent.com/ikkjz/tamper-guard/main/update.sh | sudo bash

# 子指令：检查 / 列出补丁 / 应用指定补丁 / 回滚 / 隐私协议
... | sudo bash -s -- --check
... | sudo bash -s -- --list-patches
... | sudo bash -s -- --patch prehook_upgrade/patches/20270102_online_probe.diff --sha256 <hex>
... | sudo bash -s -- --rollback

# 已安装插件内的等效入口（参数完全透传 update_cli.py）
python3 /www/server/panel/plugin/tamper_guard/tg_ctl.py update check --json
python3 /www/server/panel/plugin/tamper_guard/tg_ctl.py update patch <path> --sha256 <hex>
python3 /www/server/panel/plugin/tamper_guard/tg_ctl.py update privacy --accept
```

| 参数 | 说明 |
|---|---|
| `--dry-run` / `--no-restart` / `--json` | 预检、不重启守护、JSON 输出 |
| `--repo` / `--branch` / `--patch-dir` / `--token` | 覆盖仓库、分支、补丁目录与临时 Token（不落盘） |
| `--accept-privacy` | 非交互同意隐私协议（写 `privacy_accept` 审计）；未同意时联网指令退出码 `2` |
| `--backup <路径>` / `--patch-backup <目录>` | 回滚指定在线更新备份或单个热补丁备份 |

完整参数见 `update.sh --help` 与 `update_cli.py --help`；退出码：`0` 成功、`1` 失败、`2` 需先同意隐私协议。

---

## 5. 面板 API 契约

所有方法都在 `OnlineCenterApiMixin`（`prehook_upgrade/api/online_center_api.py`），统一返回 `{'status': bool, 'msg': str, ...}`。

| 方法 | 关键入参 | 返回要点 |
|---|---|---|
| `get_privacy_state` | 无 | `privacy: {accepted, need_accept, version, accepted_version, accepted_at, title, text}` |
| `accept_privacy` | `version`（须等于 `PRIVACY_VERSION='1.0'`） | 写 `meta` 表并追加 `privacy_accept` 审计 |
| `get_online_config` | 无 | `config`（不含 `online_token_enc`，含 `has_token`）、`privacy`、`local_version`、`stats` |
| `save_online_config` | `online_enabled`, `online_repo`, `online_branch`, `online_patch_dir`, `online_token`, `clear_token`, `online_auto_check` | 校验 `owner/repo` 与相对路径；Token 机器密钥加密；追加 `config_change` 审计 |
| `list_online_patches` | 无 | `repo`, `patch_dir`, `branch`, `patches[]`（每项含 `name/path/sha/size/sha256/download_url/preview`，**不含 `content`**） |
| `preview_online_patch` | `content` 或 `path` | `changed[]`, `preview`（前 8000 字符） |
| `apply_online_patch` | `name`, `path`, `content`, `sha256`, `dry_run` | `changed[]`, `backup_dir`；`sha256` 不匹配直接拒绝 |
| `rollback_online_patch` | `backup_dir` | 还原 `backup_dir` 内所有文件并 `self-seal` |
| `check_online_update` | 无 | 优先 Release，无 Release 回退分支最新提交；`update_available`、`ref`、`remote_sha` |
| `do_online_update` | `dry_run`, `restart` | `backup_path`, `ref`, `msg` |
| `rollback_online_update` | `backup_path` | 必须在 `DATA_DIR/backups/` 下 |
| `get_online_logs` | `type='patch'\|'update'`, `page`, `size`（≤200） | `total`, `logs[]` |

**默认配置**：`online_enabled=True`、`online_repo='ikkjz/tamper-guard'`、`online_branch='main'`、`online_patch_dir='prehook_upgrade/patches'`、`online_auto_check=False`。

**Token 加密**：`v1:` + Base64(`nonce[16] + tag[16] + ciphertext`)，HMAC-SHA256 域分离 `tg-online-enc-v1` / `tg-online-mac-v1`，密钥来自 `tg_core.read_key()`。换机器密钥会解密失败，面板接口永不回传明文或密文。

**数据库表（只增不删）**

```sql
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS online_patch_logs(
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
    patch_name TEXT NOT NULL DEFAULT '', action TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '',
    backup_dir TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS online_update_logs(
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
    action TEXT NOT NULL DEFAULT '', ref TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '',
    backup_path TEXT NOT NULL DEFAULT '');
```

`meta` 键：`privacy_consent_version`、`privacy_consent_at`、`online_last_known_sha`。`action` 取值：`dry_run` / `apply` / `rollback`（补丁），`update` / `rollback`（更新）。

---

## 6. 安全与兼容性规范

1. **自检封存（self-seal）**：`tg_core.SELF_FILES` 包含 `tamper_guard_main.py`、`tg_core.py`、`tamper_daemon.py`、`tg_ctl.py`、`index.html`、`info.json`、`static/js/main.js` 等。补丁改到这些文件后，`apply_online_patch()` 会自动执行 `tg_ctl.py self-seal` 更新封存哈希；**如果绕过面板手工改文件，必须自己执行 `python3 tg_ctl.py self-seal`**，否则守护会把改动报为篡改并触发恢复。
2. **备份与回滚**：热补丁备份在 `<插件目录>/../tamper_guard_online_patch_backup_<时间戳>/`，文件名是相对路径用 `__` 拼接（如 `static__js__online_probe.js`），并附 `tg_manifest.json` 记录 `backed`（被覆盖的原文件）、`created`（补丁新建的文件）、`deleted`（补丁删除的文件）；回滚时先还原 `backed` / `deleted`，再删除 `created`，老格式备份（无清单）仍按原逻辑还原。在线更新备份在 `DATA_DIR/backups/online_update_<时间戳>.tar.gz`。上线前至少演练一次回滚。
3. **数据库变更只增不删**：新增表/列一律 `CREATE TABLE IF NOT EXISTS` / 检查 `PRAGMA table_info` 后 `ALTER TABLE ADD COLUMN`，挂在 `tg_core.init_db()` 或独立 `migrate_db(con)` 中，异常不得阻断原库初始化。
4. **幂等与版本前置**：unified diff **没有幂等能力**，对已打过补丁的文件再应用会报 `hunk 上下文不匹配`。因此热补丁按「一次性变更」设计：文件名带日期/版本，应用前先 `preview_online_patch` 确认上下文；跨版本、需重复执行或需分支判断的逻辑必须写成集成脚本。
5. **不改签名配置与数据文件**：`config.json` 受本机 HMAC 签名保护，`guard.db` 是运行时数据，均不在白名单；配置变更走面板 API，数据变更走迁移脚本。
6. **凭证与敏感信息**：补丁正文会被 GitHub API 下载并缓存在 `online_patch_logs.detail`、`preview` 中，禁止把密码、Token、私钥、客户数据写进补丁。
7. **静态资源路径**：面板真实映射是 `/tamper_guard/static/js/<file>` 与 `/tamper_guard/static/css/<file>`，不是 `/tamper_guard/prehook_upgrade/...`。
8. **Python / JS 语法**：补丁含 `.py` 时用 `ast.parse()` 校验；含 `.js` 时用 `node --check` 校验；含 `.html` 时检查标签闭合与菜单锚点。

---

## 7. 集成级补丁（`apply_*_upgrade.py`）开发规范

当变更涉及新增 Mixin、守护进程挂钩、多文件协同或复杂迁移时，不要塞进热补丁，写独立集成脚本：

- 文件名：`prehook_upgrade/apply_<feature>_upgrade.py`，放 `prehook_upgrade/` 根目录。
- **必须支持三个参数**：`--target <插件目录>`、`--dry-run`（内存预检不写盘）、`--rollback <备份目录>`。
- 修改文件前备份到 `<插件目录>/../tamper_guard_<feature>_backup_<时间戳>/`，文件名加 `.orig` 后缀；回滚按 `.orig` 逐字节还原。
- 引入面板 API 时写 `XxxApiMixin`，用**锚点替换**追加到 `tamper_guard_main` 继承链**末尾**（避免与已有 Mixin 冲突），并在 `ast.parse()` 通过后才落盘；参考 `apply_online_upgrade.py:transform_main()`。
- 新增前端菜单时找 `data-tab="mail"` / `data-tab="dbg"` / `data-tab="prehook"` 等锚点插入 `<p data-tab="<new>" onclick="tg.tab('<new>')">`，并在 `main.js` 引用处插入 `/tamper_guard/static/css/<new>.css` 与 `/tamper_guard/static/js/<new>.js`。
- 所有补丁集成完成后统一执行 `tg_ctl.py self-seal`。
- 接入 `install.sh`：新增 `WITH_<FEATURE>` 开关、`<feature>-only` / `no-<feature>` / `rollback-<feature>` 参数，并按逆序回滚。
- 接入在线更新链：把脚本名追加到 `online_update._UPGRADE_CHAIN`（当前顺序：`apply_upgrade.py` → `apply_dbg_upgrade.py` → `apply_mail_upgrade.py` → `apply_online_upgrade.py`）。在线更新会用 `python3 <script> --target <plugin_dir>` 依次重放，**顺序不能颠倒**。

---

## 8. 测试与验收清单

```bash
# 全套单元测试（67 项，含在线补丁解析/应用/回滚/新建与删除文件回滚/路径穿越/模拟 GitHub API 与面板更新指令 CLI）
python -m pytest prehook_upgrade/tests -q
python -m unittest discover -s prehook_upgrade/tests -q

# 安装脚本语法
bash -n install.sh

# 集成脚本预检（示例）
python3 prehook_upgrade/apply_online_upgrade.py --target /www/server/panel/plugin/tamper_guard --dry-run
```

发布前逐项核对：

- [ ] 补丁只含 `.diff` / `.patch`，放在 `prehook_upgrade/patches/`，UTF-8 + `\n` 行尾
- [ ] `--- a/...` / `+++ b/...` 全部落在第 2 节白名单内，无 `..`、绝对路径
- [ ] `preview_online_patch` 通过，`changed[]` 与预期文件列表一致
- [ ] `apply_online_patch` 成功，生成 `backup_dir`，`online_patch_logs` 有 `apply` 记录
- [ ] `rollback_online_patch` 逐字节还原，`self-seal` 返回 OK
- [ ] 含 `.py` 已通过 `ast.parse()`，含 `.js` 已通过 `node --check`
- [ ] 公示补丁 SHA256，使用者应用时填入校验
- [ ] 若动了 `SELF_FILES`，确认 `self-seal` 已更新且守护未误报
- [ ] 若含数据库变更，确认只增表/字段且重复执行不报错
- [ ] 在线更新链 `_UPGRADE_CHAIN` 与 `install.sh` 同步（仅集成级补丁）

---

## 9. 常见错误对照表

| 报错 | 原因 | 处理 |
|---|---|---|
| `补丁中没有可识别的 unified diff 内容` | 缺少 `--- ` / `+++ ` 文件头，或只放了 `diff --git` | 用 `diff -u` 重新生成，保留 `--- a/...` 与 `+++ b/...` 相邻两行 |
| `补丁目标不在允许修改的白名单内: xxx` | 路径写成仓库路径或改了配置/数据文件 | 改为插件目录相对路径；受保护文件改走集成脚本或面板 API |
| `非法路径（禁止目录穿越或绝对路径）` | 含 `..`、以 `/` 开头、含 `\` 或 `:` | 用正斜杠相对路径 |
| `hunk 上下文不匹配（起始行 N）` | 目标文件版本与生成补丁时不一致，上下文行被改过 | 用目标服务器当前文件重新 `diff -u` 生成；增加上下文行数 |
| `目标文件不存在: xxx` | 新建文件少了 `--- /dev/null` | 文件头改为 `--- /dev/null` + `+++ b/<path>` |
| `补丁 SHA256 校验不通过` | 远端内容已更新或传错哈希 | 刷新补丁列表取最新 `sha256` 后再应用 |
| `请先阅读并同意隐私协议` / `need_privacy: True` | 首次使用未同意协议 | 在面板弹窗点击「我已阅读并同意」 |
| `补丁目录不存在或不是目录` | `online_patch_dir` 配错或分支不存在 | 核对默认 `prehook_upgrade/patches` 与 `main` 分支 |
| `GitHub 请求失败 HTTP 403` | 匿名请求触发限流，或私有仓库缺 Token | 在「在线中心配置」填入只读 Token（加密保存） |
| `self-seal` 后守护仍报篡改 | 补丁改了 `SELF_FILES` 但未重封存，或系统侧文件被改 | 执行 `python3 tg_ctl.py self-seal` 并重启守护 |

---

## 10. 相关文件索引

| 文件 | 作用 |
|---|---|
| `prehook_upgrade/online_update.py` | 白名单、diff 解析/应用/回滚、GitHub 客户端、在线更新、隐私协议、Token 加密 |
| `prehook_upgrade/api/online_center_api.py` | 面板 12 个 API 方法与隐私门禁 |
| `prehook_upgrade/frontend/online.js` | 隐私弹窗、补丁中心、在线更新、操作日志与命令行更新指令 UI |
| `update.sh` / `prehook_upgrade/update_cli.py` / `tamper_guard/tg_ctl.py` | 面板更新指令（远程一键更新、CLI 子命令与参数透传） |
| `prehook_upgrade/tests/test_online_center.py` | 在线中心单元测试与模拟 GitHub API |
| `prehook_upgrade/tests/test_update_cli.py` | 面板更新指令、门禁、子命令与脚本语法测试 |
| `prehook_upgrade/patches/*.diff` | 仓库内已有补丁样例（含多 hunk、菜单插入、守护挂钩） |
| `prehook_upgrade/apply_online_upgrade.py` | 集成脚本标准写法参考 |
| `prehook_upgrade/README.md` | 前置拦截设计方案与真机验收清单 |
