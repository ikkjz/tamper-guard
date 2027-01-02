<div align="center">

# 🛡️ Tamper Guard

### 在文件与数据落地之前，拒绝篡改。

**Linux 服务器防篡改插件 · eBPF / AppArmor 前置拦截 + 事后自动恢复 + MySQL / PostgreSQL 数据库防篡改 + 篡改邮件提醒 + GitHub 在线更新与补丁中心**

[![Version](https://img.shields.io/badge/version-1.6.0-20a53a?style=flat-square&logo=github)](https://github.com/ikkjz/tamper-guard)
[![Python](https://img.shields.io/badge/python-3.7%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/platform-Linux-000000?style=flat-square&logo=linux&logoColor=white)](https://github.com/ikkjz/tamper-guard)
[![eBPF](https://img.shields.io/badge/prehook-eBPF%20BPF%20LSM-fb8c00?style=flat-square&logo=ebpf)](prehook_upgrade/ebpf/tg_prehook.bpf.c)
[![MySQL / PostgreSQL](https://img.shields.io/badge/database-MySQL%20%2F%20PostgreSQL-336791?style=flat-square&logo=postgresql&logoColor=white)](#dbguard)
[![Mail Alert](https://img.shields.io/badge/alert-SMTP%20Mail-2563eb?style=flat-square&logo=gmail&logoColor=white)](#mail)
[![Online Center](https://img.shields.io/badge/online-GitHub%20Patch%20%2F%20Update-7c3aed?style=flat-square&logo=githubactions&logoColor=white)](#online)
[![Website](https://img.shields.io/badge/website-tamperguard.ikkjz.com-111827?style=flat-square&logo=cloudflare&logoColor=white)](https://tamperguard.ikkjz.com/)
[![Tests](https://img.shields.io/badge/tests-67%20passed-brightgreen?style=flat-square&logo=pytest&logoColor=white)](prehook_upgrade/tests/)

[功能特性](#features) · [数据库防护](#dbguard) · [邮件提醒](#mail) · [在线更新与补丁](#online) · [架构原理](#architecture) · [快速安装](#quickstart) · [效果预览](#screenshots) · [前置拦截手册](prehook_upgrade/README.md) · [补丁开发文档](docs/patch-development.md)

</div>

---

> [!NOTE]
> **防护边界**：文件系统层负责非法写入/删除/改权防护；数据库层负责 **SQL 注入型篡改事中阻断**（SQL 防火墙代理）与 **数据行/账号权限/表结构的事后基线恢复**；HTTP 入口拦截仍建议配合 WAF 使用。

## ✨ 为什么需要前置拦截？

传统防篡改是「先看门、后扫地」——事件触发后再用基线恢复，中间存在一个**可被读取或执行的篡改窗口**。Tamper Guard 在保留原有事后恢复兜底的同时，把防线推进到系统调用返回之前：

| 对比维度 | 传统事后恢复模式（保留作兜底） | 🆕 前置拦截模式（eBPF BPF LSM） | AppArmor 次选模式 |
| --- | --- | --- | --- |
| **生效时机** | 写入/删除完成后恢复 | **系统调用落地前同步返回 `-EPERM`** | 内核 LSM 访问检查时拒绝 |
| **篡改窗口** | 存在短暂窗口 | **零窗口，非法写入根本落不了盘** | 零窗口（限受 profile 约束进程） |
| **未授权进程** | 先写后还原，触发告警 | 直接失败并实时收到内核事件 | 直接失败，解析 audit 日志入库 |
| **精细度** | 目录 + 哈希 | 9 类操作独立开关、后缀、5 类白名单 | 按可执行程序 profile 授予权限 |
| **异常降级** | — | loader 退出内核自动卸载 → 自动回退恢复模式 | 不可用时回退恢复模式 |

<a id="features"></a>

## 🚀 核心特性

<table>
  <tr>
    <td width="50%">
      <h4>⚡ 真前置拦截，而非事后补偿</h4>
      采用 <b>eBPF BPF LSM</b> 而非只能观测的 tracepoint/kprobe，9 个 LSM 钩子覆盖 9 类文件操作，在内核态 Map 同步完成判定，不依赖用户态回包，杜绝自死锁。
    </td>
    <td width="50%">
      <h4>🧭 智能检测与无感回退</h4>
      启动与运行期自动检测 BTF、内核配置并执行 <code>loader check</code> 真加载自检；eBPF 不可用时降级 AppArmor，均不可用自动禁用拦截并切回原有恢复模式，面板横幅明确提示。
    </td>
  </tr>
  <tr>
    <td width="50%">
      <h4>🎛️ 企业级细粒度规则</h4>
      多条保护目录独立配置（优先级高于全局）；9 类动作单独开关；后缀过滤（重命名双查源/目标）；进程名/绝对路径、用户、用户组、排除目录、单文件 <b>5 类白名单</b>均支持通配符。
    </td>
    <td width="50%">
      <h4>⏱️ 临时放行与到期自动关闭</h4>
      代码发布无需手动关防护：设置放行时长 + 备注，秒级倒计时展示，到期按内核<b>单调时钟</b>自动失效（不怕系统时间被篡改），全程留痕。
    </td>
  </tr>
  <tr>
    <td width="50%">
      <h4>🔐 防自锁与崩溃自愈</h4>
      钩子 link fd 由常驻守护的子进程持有（不 pin），进程崩溃内核自动回收钩子；<code>PR_SET_PDEATHSIG</code> 防孤儿；守护/面板 PID 自动豁免；异常退出自动 Webhook 告警并锁存回退。
    </td>
    <td width="50%">
      <h4>🗄️ 零破坏数据迁移</h4>
      只新增 <b>3 张表 + 1 个统一日志视图</b>，<code>allow_windows</code> 仅幂等补列；不改动原哈希基线与历史告警；面板清晰区分【前置拦截日志】与【旧模式恢复日志】。
    </td>
  </tr>
  <tr>
    <td width="50%">
      <h4>🦠 Webshell 与完整性纵深防御</h4>
      原插件能力全量保留：SHA256 基线、inotify/fanotify、自动恢复、<code>chattr +i</code> 文件锁、YARA + 正则双引擎查杀、HMAC 审计链与锚点外送、守护心跳与双路看门狗。
    </td>
    <td width="50%">
      <h4>📊 原生统一风格面板</h4>
      保持宝塔 <code>.tg-*</code> 组件与 <code>#20a53a</code> 主色，零前端框架依赖：SVG 趋势与占比看板、规则弹窗、白名单管理、秒级放行计时、CSV 导出、模拟攻击 5 阶段链路回放。
    </td>
  </tr>
  <tr>
    <td width="50%">
      <h4>📧 篡改即时邮件提醒</h4>
      纯标准库 SMTP（SSL / STARTTLS / 本机 MTA），内置 QQ / 163 / 腾讯企业邮 / Gmail 一键预设；文件篡改、前置拦截、SQL 拦截、数据库基线恢复统一触发，支持级别过滤与最小间隔防刷屏，一键测试发送并留存发送日志。
    </td>
    <td width="50%">
      <h4>🔐 零密码泄露与双通道告警</h4>
      SMTP 密码与本机的机器密钥 Encrypt-then-MAC 加密后存 <code>config.json</code>（受 HMAC 签名保护），面板接口绝不回传明文或密文；与原 Webhook（企业微信/钉钉/飞书/通用 JSON）并行工作，互不干扰。
    </td>
  </tr>
  <tr>
    <td width="50%">
      <h4>🚀 GitHub 在线更新与补丁中心</h4>
      随时从 GitHub 仓库指定目录拉取 <code>.diff / .patch</code>，纯标准库 unified diff 预检、SHA256 校验、自动备份、应用与逐文件回滚；在线更新检查 Release / 最新提交、备份整个插件目录、同步源码并按增量补丁链重放，最后 <code>self-seal</code> 与可选重启守护，支持一键回滚到更新前备份。
    </td>
    <td width="50%">
      <h4>📄 首次使用隐私协议门禁</h4>
      首次进入面板强制展示隐私协议并排队所有业务请求，同意前不发起任何联网检查；同意版本与时间写本机 <code>meta</code> 表并记审计，协议升级后重新提示；仅向 GitHub 发送仓库地址、分支与补丁目录，绝不上传源码、网站文件或数据库内容。
    </td>
  </tr>
</table>

<a id="dbguard"></a>

## 🛡️ MySQL / PostgreSQL 数据库防篡改（新增）

把「存在数据库里的网页内容」也纳入防护，采用**事中 SQL 防火墙 + 事后行级基线恢复**双层架构，只增表、不改原插件基线表：

| 层级 | 机制 | 解决什么问题 | 关键特性 |
| --- | --- | --- | --- |
| **第一层 · 事中阻断** | **SQL 防火墙透明协议代理**（纯 Python 标准库实现 MySQL / PG 线协议） | SQL 注入写 Webshell（`INTO OUTFILE`）、`xp_cmdshell`/`COPY PROGRAM`、无 `WHERE` 删改全表、`DROP TABLE`、`TRUNCATE`、改权限加账号 | 默认只监听 `127.0.0.1`（MySQL `:13306`、PG `:15432`）；**认证握手透传，代理零密码接触**；被拦截语句**不向后端数据库发送一个字节**，直接回原厂 `ERR 1142` / SQLSTATE `42501`；支持 `COM_STMT_PREPARE` 与 PG 扩展协议 Parse 拦截；分词器防 `/*!...*/` 可执行注释与大小写绕过，不误杀字符串里的正常文本 |
| **第二层 · 事后兜底** | **基线快照巡检 + 自动恢复**（支持直接连 3306/5432 的流量兜底） | 绕过代理直连原端口改库、篡改核心配置行、删除核心数据、越权加账号、改触发器/存储过程 | 3 种粒度：`table` 行级（**主键白名单 + 受限 WHERE 过滤**，新订单/新业务行绝不误报不误删）、`account` 账号权限（只恢复权限差异，**绝不自动 DROP USER**）、`object` 结构/触发器摘要；模式可选 `monitor`（只告警不改库，同差异 10 分钟去重）/ `restore`（参数化 UPSERT 恢复篡改与被删行）/ `strict_rows`（默认仍不开自动删新增行）；快照 gzip 落盘 + HMAC 验签，防快照本身被篡改；内容挂马暗链采用**相对基线差量扫描**，不误报原有代码文本 |

> [!TIP]
> **零风险接入与秒级逃生**：业务只需把数据库连接地址从 `127.0.0.1:3306`（或 `5432`）改为 `127.0.0.1:13306`（或 `:15432`）即可享受事中零窗口阻断；代理进程异常或想临时排查时，**把端口改回原端口立即回退直连**，无需停库、无需改表结构。也可直接从宝塔已建数据库列表一键导入连接信息（密码在服务端用机器密钥加密存储，接口绝不回传明文）。

```bash
# 只给已有防篡改插件加数据库防篡改（不打 eBPF / 前置补丁）
sudo bash install.sh --dbg-only

# 一键回滚数据库防篡改（恢复被改的 3 个原文件、清理新增文件并重新自检封存）
sudo bash install.sh --rollback-dbg
```

<a id="mail"></a>

## 📧 篡改即时邮件提醒（新增）

网站文件被挂马/替换、前置拦截拒绝非法写入、数据库高危 SQL 被拦截、核心数据行被恢复——全部通过统一入口 `tg_core.notify_alert` 自动发邮件到你指定的邮箱，不用再一直盯着面板。

| 项目 | 实现 |
| --- | --- |
| **协议与依赖** | 纯 Python 标准库 `smtplib` + `email`，零新增第三方依赖；支持 SSL(465) / STARTTLS(587) / 无加密(本机 25) |
| **一键预设** | QQ 邮箱、163/126、腾讯企业邮、Gmail、本地 Postfix；QQ/163 填 16 位授权码即可 |
| **密码安全** | 机器密钥 Encrypt-then-MAC 加密存 `mail_pass_enc`（配置受 HMAC 签名保护），接口只返回 `has_password`，绝不回传明文或密文 |
| **防轰炸** | 最低告警级别（low/medium/high）+ 全局最小发送间隔（默认 300 秒）+ 复用原插件告警聚合 |
| **可观测** | `mail_notify_logs` 增量表记录每次发送的时间、级别、动作、路径、收件人、成功/失败及错误原因，面板可筛选、分页、清空 |
| **逃生** | 关闭「启用邮件提醒」即停发，不影响面板告警与 Webhook；`--rollback-mail` 一键回滚 |

```bash
# 已有插件只想加邮件提醒（跳过 eBPF 编译与前置/数据库补丁）
sudo bash install.sh --mail-only

# 回滚邮件提醒补丁
sudo bash install.sh --rollback-mail
```

<a id="online"></a>

## 🚀 GitHub 在线更新与补丁中心（新增）

不用再手工登录服务器传文件：在面板「在线更新与补丁」页即可直连 GitHub 拉补丁、查更新、一键升级与回滚。**首次使用会先弹隐私协议，未同意前所有联网请求被门禁拦截**。

| 功能 | 实现 |
| --- | --- |
| **隐私协议门禁** | `PRIVACY_VERSION = '1.0'`；同意状态写本机 `meta` 表（`privacy_consent_version` / `privacy_consent_at`）并写 `privacy_accept` 审计；前端 `installPrivacyGate()` 在同意前排队所有 `tg.api()` 业务请求并强制弹窗，协议版本更新后自动重新提示 |
| **GitHub 补丁中心** | 默认仓库 `ikkjz/tamper-guard`、分支 `main`、补丁目录 `prehook_upgrade/patches`（均可在面板配置）；只读列出 `.diff / .patch`，计算 SHA256，支持预览、预检、应用、按备份逐文件回滚；支持可选 GitHub Token（私密仓库） |
| **补丁安全** | 纯标准库 unified diff 解析器，自动容错行号偏移；目标路径严格白名单（只允许插件目录内核心文件与 `static/`、`prehook_kit/`、`prehook/`、`db_guard/`、`rules/`、`tests/`、`docs/`），禁止 `..` 与绝对路径；应用前全文件预检，任何一处失败整体不落盘；自动备份到插件目录外，回滚按原相对路径逐文件恢复 |
| **在线更新** | 优先检查 GitHub Release（无 Release 回退 main 最新提交），下载 `codeload.github.com/<repo>/tar.gz/refs/heads/<branch>`；安全解包拒绝绝对路径、`..`、软/硬链接；**先备份整个插件目录到数据目录 `backups/online_update_*.tar.gz`**，只同步 `tamper_guard/` 原源码避免覆盖数据目录，再按 `apply_upgrade.py → apply_dbg_upgrade.py → apply_mail_upgrade.py → apply_online_upgrade.py` 顺序重放增量补丁链，最后 `self-seal` 与可选重启守护 |
| **一键回滚与可观测** | 支持从任意在线更新备份整目录回滚；`online_patch_logs` / `online_update_logs` 两张增量表记录补丁应用、预检、更新、回滚的时间、状态、详情与备份路径，面板可筛选分页 |

```bash
# 已有插件只想加在线更新与补丁中心（含首次隐私协议弹窗）
sudo bash install.sh --online-only

# 回滚在线中心补丁（隐私同意记录与日志保留）
sudo bash install.sh --rollback-online

# 全量安装时跳过在线模块
sudo bash install.sh --no-online
```

### ⌨️ 面板更新指令（SSH / 宝塔终端 / 定时任务）

一条命令即可更新面板，与面板「在线更新与补丁」共用同一套引擎、加密配置与数据库（面板内也可直接复制这些指令）：

```bash
# 远程一键更新（自动定位插件目录；老插件缺模块时自动补齐）
curl -fsSL https://raw.githubusercontent.com/ikkjz/tamper-guard/main/update.sh | sudo bash

# 常用子指令
curl -fsSL https://raw.githubusercontent.com/ikkjz/tamper-guard/main/update.sh | sudo bash -s -- --check
curl -fsSL https://raw.githubusercontent.com/ikkjz/tamper-guard/main/update.sh | sudo bash -s -- --list-patches
curl -fsSL https://raw.githubusercontent.com/ikkjz/tamper-guard/main/update.sh | sudo bash -s -- --patch prehook_upgrade/patches/xxx.diff --sha256 <hex>
curl -fsSL https://raw.githubusercontent.com/ikkjz/tamper-guard/main/update.sh | sudo bash -s -- --rollback

# 已安装插件内的等效指令（无需联网下载脚本）
python3 /www/server/panel/plugin/tamper_guard/tg_ctl.py update
python3 /www/server/panel/plugin/tamper_guard/tg_ctl.py update check --json
python3 /www/server/panel/plugin/tamper_guard/tg_ctl.py update privacy --accept
```

| 操作 | 说明 |
| --- | --- |
| `check` / `--check` | 检查 GitHub Release 或最新提交，输出远端版本与更新可用状态 |
| `update` / 默认 | 整目录备份 → 同步源码 → 重放增量补丁链 → `self-seal` → 重启守护 |
| `list-patches` / `--list-patches` | 列出指定补丁目录的 `.diff / .patch` 与 SHA256 |
| `patch <path>` / `--patch <path>` | 拉取指定补丁，支持 `--sha256` 校验、`--dry-run` 预检、自动备份与回滚 |
| `rollback` / `--rollback` | 回滚最近一次（或 `--backup` 指定）更新前备份；`--patch-backup <目录>` 回滚单个热补丁 |
| `privacy [--accept]` | 查看或显式同意首次隐私协议；自动化脚本可加 `--accept-privacy`，同样写审计 |

命令行同样受隐私协议门禁约束，未同意时退出码 `2`；支持 `--json` 结构化输出、`--no-restart`、`--token`（本次临时使用不落盘）、`--repo` / `--branch` / `--patch-dir` 覆盖，完整参数见 `update.sh --help`。

> [!TIP]
> **离线使用完全不受影响**：在线中心只读访问 GitHub，可随时在面板关闭「启用在线功能」；即使不装在线模块，前置拦截、数据库防篡改与邮件提醒照常运行。GitHub Token 使用本机机器密钥 Encrypt-then-MAC 加密存 `online_token_enc`（随 `config.json` 受 HMAC 签名保护），接口只返回 `has_token`，绝不回传明文或密文。
>
> **想自己写补丁？** 见 [补丁开发文档](docs/patch-development.md)（[在线阅读版](https://tamperguard.ikkjz.com/developers.html)）：包含路径白名单、unified diff 格式规范、生成与预检命令、面板 API 契约、集成级补丁规范与错误排查表。

<a id="architecture"></a>

## 🏗️ 架构与拦截判定链路

```mermaid
flowchart LR
    subgraph USER["业务与攻击者进程"]
        P1["Nginx / PHP / 脚本"]
        P2["临时放行窗口<br/>到期单调时钟自动失效"]
    end

    subgraph KERNEL["Linux Kernel"]
        LSM["BPF LSM 钩子<br/>9 类操作同步拦截"]
        MAPS[("内核策略 Maps<br/>目录 LPM / 白名单 / UID / GID / PID")]
        RB[("Ringbuf<br/>拦截事件推送")]
    end

    subgraph USERCTL["常驻守护进程 tamper_daemon"]
        SUP["PrehookSupervisor<br/>启停钩子 / 同步策略 / 崩溃检测"]
        LD["tg_prehook_loader<br/>link fd 持有者 · 不 pin"]
        JUDGE["判定引擎 judge.py<br/>路径 → 后缀 → 白名单 → 操作类型"]
        STORE[("SQLite WAL<br/>前置拦截日志 / 恢复日志")]
        HOOK["Webhook 告警<br/>复用现有通知通道"]
        MAIL["邮件通知 mail_notify.py<br/>SMTP SSL/STARTTLS · 密码加密"]
    end

    subgraph PANEL["宝塔面板 UI（原生 ES5）"]
        API["PrehookApiMixin / DbGuardApiMixin<br/>MailNotifyApiMixin / OnlineCenterApiMixin"]
        UI["看板 / 规则 / 白名单 / 放行任务<br/>数据库防篡改 / 邮件通知 / 在线更新与补丁"]
        GATE["首次隐私协议门禁<br/>未同意排队全部业务请求"]
    end
    GH[("GitHub<br/>Release / .diff 补丁目录")] -.->|"只读 HTTPS"| API

    P1 -->|"write / unlink / rename ..."| LSM
    MAPS --> LSM
    LSM -->|"同步拒绝 -EPERM"| P1
    LSM -->|"已拦截事件"| RB
    LD -->|"读取 policy.txt"| MAPS
    LD -->|"持有 link fd · PR_SET_PDEATHSIG"| LSM
    RB --> SUP
    SUP --> JUDGE
    JUDGE --> STORE
    JUDGE --> HOOK
    JUDGE --> MAIL
    SUP -.->|"异常退出：告警 + 回退事后恢复"| STORE
    GATE --> UI
    UI --> API
    API -->|"写配置与策略文件"| LD
```

**严格判定顺序**（与内核快速拒绝路径一致）：

```text
路径匹配  ──►  后缀过滤  ──►  白名单校验 (进程 / UID / GID)  ──►  操作类型校验  ──►  放行 / 拒绝 (-EPERM)
```

<a id="quickstart"></a>

## ⚡ 快速安装

**环境要求**：宝塔面板 Linux 服务器、Python 3.7+（内核建议 ≥ 5.7 且开启 `CONFIG_BPF_LSM=y` 以使用 eBPF 前置拦截）。

### 方式一：一行命令远程一键安装（推荐）

在服务器上以 root 权限直接执行：

```bash
curl -fsSL https://raw.githubusercontent.com/ikkjz/tamper-guard/main/install.sh | sudo bash
```

这一条命令会自动完成：

1. 检测宝塔面板路径与 Python 解释器，下载源码包；**未装插件则全新安装，已装则自动备份并增量升级**（不覆盖数据目录的基线、数据库与 `config.json`）。
2. 集成前置拦截补丁、数据库防篡改、邮件提醒与在线更新/补丁中心模块及增量数据库迁移（幂等识别，已打过补丁不重复打 diff），并把 `prehook.js/css`、`dbg.js/css`、`mail.js/css`、`online.js/css` 放入宝塔真实静态目录 `static/js` 与 `static/css`。
3. 通过 `apt-get` / `dnf` / `yum` 安装缺失的 eBPF 编译依赖并编译 `tg_prehook.bpf.o` 与 loader，**再跑 `loader check` 内核真加载自检**；尽力安装 MySQL 巡检驱动 `pymysql`（PG 驱动 `psycopg2`/`psycopg` 也可在面板一键安装）。
4. 正确执行 `self-seal` 自检封存（在所有补丁之后封存，避免误报篡改），启动或重启 `tamper_guard` 守护进程。
5. 编译或内核挂载自检失败时**不会中断安装**——自动降级到 AppArmor 或原事后恢复模式，并在面板横幅提示原因。

**常用参数与回滚**（管道执行时用 `sudo bash -s -- <参数>` 传递）：

| 参数 | 作用 |
| --- | --- |
| 默认（无参数） | 全量安装：原插件 + 前置拦截 + **MySQL/PG 数据库防篡改** + **邮件提醒** + **在线更新/补丁中心与隐私协议** |
| `--prehook-only` | 只打文件前置拦截补丁（不含数据库防篡改、邮件提醒与在线中心） |
| `--dbg-only` | 只打 **MySQL/PG 数据库防篡改**（跳过 eBPF 编译与前置补丁，适合内核 < 5.7 的服务器） |
| `--mail-only` | 只打 **篡改邮件提醒**（纯标准库 SMTP，不动前置与数据库补丁） |
| `--online-only` | 只打 **在线更新/补丁中心 + 首次隐私协议门禁** |
| `--no-dbg` / `--no-mail` / `--no-online` | 全量安装时分别跳过数据库防篡改 / 邮件提醒 / 在线中心 |
| `--rollback-prehook` / `--rollback-dbg` / `--rollback-mail` / `--rollback-online` | 分别**一键回滚**对应补丁（恢复原文件、重新自检封存并重启守护；多层同时存在时按 online → mail → dbg → prehook 逆序回滚） |
| `--no-ebpf` / `--no-deps` | 跳过 eBPF 编译 / 不自动安装编译依赖（快速安装，稍后可补编译） |
| `--no-pip` | 不安装 yara/blake3/psutil 等可选加速库（纯标准库运行） |
| `--panel-dir <路径>` / `--data-dir <路径>` | 自定义宝塔根目录或数据目录（默认 `/www/server/panel` 与 `/www/server/tamper_guard`） |
| `--restart-panel` | 安装完成后自动重启宝塔面板刷新菜单缓存（否则浏览器 Ctrl+F5 即可） |
| `--dry-run` | 只做环境与补丁预检，不修改任何文件 |

```bash
# 示例：先预检，再仅打前置补丁，完成后一键回滚
curl -fsSL https://raw.githubusercontent.com/ikkjz/tamper-guard/main/install.sh | sudo bash -s -- --dry-run
curl -fsSL https://raw.githubusercontent.com/ikkjz/tamper-guard/main/install.sh | sudo bash -s -- --prehook-only
curl -fsSL https://raw.githubusercontent.com/ikkjz/tamper-guard/main/install.sh | sudo bash -s -- --rollback-prehook
```

### 方式二：克隆仓库后本地一键安装

```bash
git clone https://github.com/ikkjz/tamper-guard.git
cd tamper-guard
sudo bash install.sh
```

安装完成后进入宝塔面板 → **服务器防篡改**：
- **前置拦截模式**：顶部状态条显示当前生效后端（`eBPF BPF LSM` / `AppArmor` / `已回退事后恢复`）及原因。
- **数据库防篡改**：先在「实例与 SQL 代理」添加或一键导入 MySQL / PG 数据库（可在线安装驱动、测试连接、开启代理），再在「基线策略与恢复」对核心表建立行级快照。
- **邮件通知**：选 SMTP 预设（或填自建服务器）、填授权码与收件人，点「发送测试邮件」验证收信，之后篡改即自动发邮件。
- **在线更新与补丁**：首次进入先阅读并同意隐私协议，然后在「在线更新与补丁」页检查更新、从 GitHub 补丁目录拉取并预检/应用补丁，或一键更新与回滚；页面底部可直接复制命令行更新指令，也能在 SSH 执行 `update.sh` 或 `tg_ctl.py update`。

如需单独给已有插件集成数据库防篡改（同样支持 `--dry-run` 与 `--rollback`）：

```bash
python3 prehook_upgrade/apply_dbg_upgrade.py --target /www/server/panel/plugin/tamper_guard --dry-run
python3 prehook_upgrade/apply_dbg_upgrade.py --target /www/server/panel/plugin/tamper_guard
```

<details>
<summary><b>🔧 展开查看：方式三 apply_upgrade.py 分步集成 / git apply / 离线验证</b></summary>

<br>

```bash
git clone https://github.com/ikkjz/tamper-guard.git
cd tamper-guard

# 1. 预检（不写入文件）
python3 prehook_upgrade/apply_upgrade.py --target /www/server/panel/plugin/tamper_guard --dry-run

# 2. 正式集成（自动备份到 tamper_guard_prehook_backup_<时间戳>/，可选 --build-ebpf）
python3 prehook_upgrade/apply_upgrade.py --target /www/server/panel/plugin/tamper_guard

# 3. 重新封存自检清单并重启守护（关键：补丁修改了清单内的核心文件）
TG_DATA_DIR=/www/server/tamper_guard python3 /www/server/panel/plugin/tamper_guard/tg_ctl.py self-seal
systemctl restart tamper_guard
```

**回滚**：

```bash
# 使用根目录脚本自动找最近备份回滚（最简单）：
sudo bash install.sh --rollback-prehook

# 或指定备份目录：
python3 prehook_upgrade/apply_upgrade.py \
  --rollback /www/server/panel/plugin/tamper_guard_prehook_backup_<时间戳> \
  --target /www/server/panel/plugin/tamper_guard
```

**本地离线验证**（无需 Linux 内核即可跑判定、API 与回退逻辑测试）：

```bash
python3 -m pytest prehook_upgrade/tests -v
python3 prehook_upgrade/tests/check_c_syntax.py
```

</details>

> [!NOTE]
> **当前验证状态**：**67 项 pytest/unittest 测试全绿**（含用真实 socket 假 MySQL / PG 服务端验证「被拦截 SQL 后端零字节收到、同连接后续正常 SQL 不受影响、PG 扩展协议 skip-until-Sync 状态对齐」的协议级穿透测试、真实本地 SMTP 假服务器收信验证，以及在线补丁解析/应用/回滚/路径白名单/GitHub 客户端模拟/隐私协议与全栈四层集成回滚测试）、C 源码语法检查、前置/数据库/邮件/在线四层补丁安装/幂等/逐字节回滚验证、Playwright 浏览器各模块零报错均已通过。BPF 字节码编译与真实内核 EPERM 拦截、真实 MySQL/PG 实例联调、真实 SMTP 发信与私有仓库 Token 请求需在目标 Linux 上完成真机验收。

<a id="screenshots"></a>

## 🖼️ 效果预览

<table>
  <tr>
    <td width="50%" align="center"><b>📈 拦截统计看板</b><br><img src="prehook_upgrade/screenshots/ph_board.png" alt="拦截统计看板"></td>
    <td width="50%" align="center"><b>🧪 模拟攻击测试与判定链路</b><br><img src="prehook_upgrade/screenshots/ph_sim.png" alt="模拟攻击测试"></td>
  </tr>
  <tr>
    <td width="50%" align="center"><b>🎛️ 全局配置与目录规则</b><br><img src="prehook_upgrade/screenshots/ph_config.png" alt="目录规则配置"></td>
    <td width="50%" align="center"><b>🛡️ 五类白名单管理</b><br><img src="prehook_upgrade/screenshots/ph_whitelist.png" alt="白名单管理"></td>
  </tr>
  <tr>
    <td width="50%" align="center"><b>⏱️ 临时放行任务倒计时</b><br><img src="prehook_upgrade/screenshots/ph_windows.png" alt="临时放行任务"></td>
    <td width="50%" align="center"><b>📜 拦截日志与恢复日志分离</b><br><img src="prehook_upgrade/screenshots/ph_logs.png" alt="拦截日志"></td>
  </tr>
  <tr>
    <td width="50%" align="center"><b>🗄️ 数据库防护统计看板</b><br><img src="prehook_upgrade/screenshots/dbg_board.png" alt="数据库防护看板"></td>
    <td width="50%" align="center"><b>🔌 数据库实例与 SQL 代理接入</b><br><img src="prehook_upgrade/screenshots/dbg_sources.png" alt="数据库实例与代理"></td>
  </tr>
  <tr>
    <td width="50%" align="center"><b>🧬 行级基线策略与白名单保护</b><br><img src="prehook_upgrade/screenshots/dbg_policies.png" alt="数据库基线策略"></td>
    <td width="50%" align="center"><b>🧪 SQL 攻击矩阵与单条语句测试</b><br><img src="prehook_upgrade/screenshots/dbg_sim.png" alt="SQL 模拟攻击测试"></td>
  </tr>
  <tr>
    <td width="50%" align="center"><b>📧 篡改邮件提醒与 SMTP 预设</b><br><img src="prehook_upgrade/screenshots/mail_config.png" alt="邮件通知配置"></td>
    <td width="50%" align="center"><b>📜 邮件发送记录与失败原因</b><br><img src="prehook_upgrade/screenshots/dbg_logs.png" alt="发送与防护日志"></td>
  </tr>
  <tr>
    <td width="50%" align="center"><b>🚀 在线更新与 GitHub 补丁中心</b><br><img src="prehook_upgrade/screenshots/online_center.png" alt="在线更新与补丁中心"></td>
    <td width="50%" align="center"><b>📄 首次使用隐私协议门禁</b><br><img src="prehook_upgrade/screenshots/privacy_gate.png" alt="隐私协议弹窗"></td>
  </tr>
</table>

<details>
<summary><b>📦 展开查看：仓库目录结构</b></summary>

```text
tamper-guard/
├── install.sh                    # 🆕 一键安装入口（远程 curl | bash / 增量升级 / 一键回滚）
├── update.sh                     # 🆕 面板更新指令（远程一键更新 / 检查 / 拉补丁 / 回滚）
├── tamper_guard/                 # 原防篡改插件 v1.4.0 完整源码
│   ├── tg_core.py                # 核心逻辑：基线 / 监听 / 恢复 / 审计链 / YARA
│   ├── tamper_daemon.py          # 常驻守护进程
│   ├── tamper_guard_main.py      # 面板插件入口
│   └── README.md                 # 原插件详细文档
├── prehook_upgrade/              # 🆕 可集成升级片段包（前置拦截 + 数据库防篡改 + 邮件 + 在线中心）
│   ├── db_guard/                 # 🆕 SQL 防火墙分词判定、MySQL/PG 协议代理、基线快照恢复引擎、守护桥接
│   ├── db/                       # 前置拦截增量 SQL 与幂等迁移脚本
│   ├── policy/judge.py           # 五阶段判定引擎
│   ├── ebpf/                     # BPF LSM C 源码、loader.c、编译脚本
│   ├── backend/                  # 环境检测、AppArmor 生成、守护桥接
│   ├── api/                      # 前置 20 接口 + db_guard_panel_api.py + mail_notify_api.py + online_center_api.py
│   ├── frontend/                 # prehook/dbg/mail/online 的 js/css 与 4 个离线可打开的预览页
│   ├── patches/                  # 最小集成 unified diff（已修正为 static/js、static/css 真实路径）
│   ├── apply_upgrade.py          # 前置拦截安装 / 预检 / 回滚脚本
│   ├── apply_dbg_upgrade.py      # 🆕 数据库防篡改独立安装 / 预检 / 回滚脚本
│   ├── mail_notify.py            # 🆕 纯标准库 SMTP 邮件通知核心（加密密码 / 节流 / 日志）
│   ├── apply_mail_upgrade.py     # 🆕 邮件提醒独立安装 / 预检 / 回滚脚本
│   ├── online_update.py          # 🆕 隐私协议 / GitHub 补丁中心 / 在线更新与回滚核心
│   ├── update_cli.py             # 🆕 面板更新指令 CLI（check/update/patch/rollback/privacy，--json）
│   ├── apply_online_upgrade.py   # 🆕 在线中心独立安装 / 预检 / 回滚脚本
│   └── README.md                 # 完整设计、边界与真机验收清单
├── website/                      # 🆕 OpenAI 风格产品官网静态源码（与 GitHub Pages docs/ 同步）
├── docs/
│   └── prehook-upgrade-delivery.md  # 按交付优先级编排的全量合并文档（附 SHA256）
└── README.md
```

</details>

<a id="testing"></a>

## ✅ 测试

```bash
python3 -m pytest tamper_guard/tests prehook_upgrade/tests
```

前端可离线预览（内嵌模拟数据，无需宝塔环境即可体验全部子页与交互）：
- 前置拦截：[prehook_upgrade/frontend/preview.html](prehook_upgrade/frontend/preview.html)
- 数据库防篡改：[prehook_upgrade/frontend/preview_db_guard.html](prehook_upgrade/frontend/preview_db_guard.html)
- 邮件提醒：[prehook_upgrade/frontend/preview_mail.html](prehook_upgrade/frontend/preview_mail.html)
- 在线更新与补丁中心（含首次隐私协议门禁）：[prehook_upgrade/frontend/preview_online.html](prehook_upgrade/frontend/preview_online.html)

## 🗺️ Roadmap

- [x] 事后恢复模式 + 哈希基线 + Webshell 双引擎查杀 + HMAC 审计链（v1.4.0）
- [x] 前置拦截模式：eBPF BPF LSM 9 钩子 + AppArmor 次选 + 自动检测回退
- [x] 目录独立规则 / 9 类动作 / 后缀过滤 / 5 类通配符白名单 / 单调时钟临时放行
- [x] 一键安装脚本 `install.sh`（远程 curl 安装 / 增量升级 / 一键回滚 / eBPF 自动编译自检）
- [x] MySQL / PostgreSQL 数据库防篡改：SQL 防火墙透明协议代理 + 行级/账号/结构基线快照恢复
- [x] 篡改即时邮件提醒：SMTP SSL/STARTTLS、密码加密、级别过滤与节流、发送日志
- [x] GitHub 在线更新与补丁中心：目录拉补丁、SHA256 校验、白名单预检与回滚、整目录备份更新
- [x] 首次使用隐私协议门禁：版本确认、审计留痕、未同意前排队全部业务请求
- [ ] 多发行版内核 CI 编译矩阵（Ubuntu / Debian / CentOS Stream）
- [ ] 真机压测基准报告（BPF LSM 对高并发 I/O 的性能开销）

---

<div align="center">

如果觉得有用，欢迎点个 ⭐ Star 或提交 Issue 反馈问题

**Tamper Guard** · 守护每一份核心文件

</div>
