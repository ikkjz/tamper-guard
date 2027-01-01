<div align="center">

# 🛡️ Tamper Guard

### 在文件落地之前，拒绝篡改。

**Linux 服务器防篡改插件 · 事后自动恢复 + eBPF / AppArmor 前置拦截双引擎**

[![Version](https://img.shields.io/badge/version-1.4.0-20a53a?style=flat-square&logo=github)](https://github.com/ikkjz/tamper-guard)
[![Python](https://img.shields.io/badge/python-3.7%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/platform-Linux-000000?style=flat-square&logo=linux&logoColor=white)](https://github.com/ikkjz/tamper-guard)
[![eBPF](https://img.shields.io/badge/prehook-eBPF%20BPF%20LSM-fb8c00?style=flat-square&logo=ebpf)](prehook_upgrade/ebpf/tg_prehook.bpf.c)
[![AppArmor](https://img.shields.io/badge/fallback-AppArmor-7b1fa2?style=flat-square)](prehook_upgrade/backend/apparmor_gen.py)
[![Tests](https://img.shields.io/badge/prehook_tests-28%20passed-brightgreen?style=flat-square&logo=pytest&logoColor=white)](prehook_upgrade/tests/test_prehook.py)

[功能特性](#features) · [架构原理](#architecture) · [快速集成](#quickstart) · [效果预览](#screenshots) · [测试](#testing) · [前置拦截详细手册](prehook_upgrade/README.md)

</div>

---

> [!IMPORTANT]
> **职责边界**：本模块专注 **文件系统层面** 的非法修改防护，不处理存储在数据库内部的网页内容篡改，也不替代 WAF 对 HTTP 攻击入口的拦截。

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
</table>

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
    end

    subgraph PANEL["宝塔面板 UI（原生 ES5）"]
        API["PrehookApiMixin<br/>20 个接口"]
        UI["看板 / 规则 / 白名单<br/>放行任务 / 日志 / 模拟测试"]
    end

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
    SUP -.->|"异常退出：告警 + 回退事后恢复"| STORE
    UI --> API
    API -->|"写配置与策略文件"| LD
```

**严格判定顺序**（与内核快速拒绝路径一致）：

```text
路径匹配  ──►  后缀过滤  ──►  白名单校验 (进程 / UID / GID)  ──►  操作类型校验  ──►  放行 / 拒绝 (-EPERM)
```

<a id="quickstart"></a>

## ⚡ 快速集成

> [!TIP]
> 前置拦截以**可集成片段包**交付，不重写原插件。脚本自动备份被修改的 4 个文件并执行幂等数据库迁移，支持一键回滚。

**环境要求**：Linux（内核建议 ≥ 5.7 且开启 `CONFIG_BPF_LSM=y`）、Python 3.7+、宝塔面板插件目录权限。

```bash
# 1️⃣ 克隆仓库
git clone https://github.com/ikkjz/tamper-guard.git
cd tamper-guard

# 2️⃣ 预检（只检查兼容性，不写入任何文件）
python3 prehook_upgrade/apply_upgrade.py --target /www/server/panel/plugin/tamper_guard --dry-run

# 3️⃣ 正式集成（自动备份到 tamper_guard_prehook_backup_<时间戳>/）
python3 prehook_upgrade/apply_upgrade.py --target /www/server/panel/plugin/tamper_guard

# 4️⃣ 在目标 Linux 编译 BPF 字节码与 loader
#    依赖：clang / llvm / libbpf-devel / bpftool（内核需导出 /sys/kernel/btf/vmlinux）
bash prehook_upgrade/ebpf/build.sh
```

集成完成后，进入宝塔面板 → **防篡改 → 前置拦截模式**，顶部状态条会显示当前生效后端（`eBPF BPF LSM` / `AppArmor` / `已回退事后恢复`）及原因。

<details>
<summary><b>🔧 展开查看：方式 B 手工 git apply 集成 / 回滚命令 / 离线验证</b></summary>

<br>

**手工应用 4 个最小补丁**（每个补丁仅数行上下文改动）：

```bash
cd /www/server/panel/plugin/tamper_guard
git apply /path/to/prehook_upgrade/patches/tg_core.py.diff
git apply /path/to/prehook_upgrade/patches/tamper_guard_main.py.diff
git apply /path/to/prehook_upgrade/patches/tamper_daemon.py.diff
git apply /path/to/prehook_upgrade/patches/index.html.diff

# 复制片段目录（按 README 手工集成章节映射到插件目录）
cp -r /path/to/prehook_upgrade/api/panel_api_snippet.py ./prehook_panel_api.py
```

**一键回滚**（恢复原文件并反向清理安装时写入的增量内容）：

```bash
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
> **当前验证状态**：28 项 pytest/unittest 测试、C 源码语法检查、4 个补丁在真实插件副本试打、`apply_upgrade.py` 安装/回滚逐字节还原、Playwright 浏览器 6 子页零报错均已通过。BPF 字节码编译与真实内核 EPERM 拦截需在目标 Linux 上按 [README 10.1~10.10](prehook_upgrade/README.md) 完成真机验收。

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
</table>

<details>
<summary><b>📦 展开查看：仓库目录结构</b></summary>

```text
tamper-guard/
├── tamper_guard/                 # 原防篡改插件 v1.4.0 完整源码
│   ├── tg_core.py                # 核心逻辑：基线 / 监听 / 恢复 / 审计链 / YARA
│   ├── tamper_daemon.py          # 常驻守护进程
│   ├── tamper_guard_main.py      # 面板插件入口
│   └── README.md                 # 原插件详细文档
├── prehook_upgrade/              # 🆕 前置拦截可集成片段包
│   ├── db/                       # 增量 SQL 与幂等迁移脚本
│   ├── policy/judge.py           # 五阶段判定引擎
│   ├── ebpf/                     # BPF LSM C 源码、loader.c、编译脚本
│   ├── backend/                  # 环境检测、AppArmor 生成、守护桥接
│   ├── api/                      # API.md 与 20 接口 Mixin 片段
│   ├── frontend/                 # prehook.js / prehook.css / 可离线打开的 preview.html
│   ├── patches/                  # 4 个最小集成 unified diff
│   ├── apply_upgrade.py          # 一键安装 / 预检 / 回滚脚本
│   └── README.md                 # 完整设计、边界与真机验收清单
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

前端可离线预览：直接用浏览器打开 [`prehook_upgrade/frontend/preview.html`](prehook_upgrade/frontend/preview.html)（内嵌模拟数据，无需宝塔环境即可体验全部子页与交互）。

## 🗺️ Roadmap

- [x] 事后恢复模式 + 哈希基线 + Webshell 双引擎查杀 + HMAC 审计链（v1.4.0）
- [x] 前置拦截模式：eBPF BPF LSM 9 钩子 + AppArmor 次选 + 自动检测回退
- [x] 目录独立规则 / 9 类动作 / 后缀过滤 / 5 类通配符白名单 / 单调时钟临时放行
- [x] 面板新页面（看板、白名单、放行、日志导出、模拟攻击测试）与一键集成脚本
- [ ] 多发行版内核 CI 编译矩阵（Ubuntu / Debian / CentOS Stream）
- [ ] 真机压测基准报告（BPF LSM 对高并发 I/O 的性能开销）

---

<div align="center">

如果觉得有用，欢迎点个 ⭐ Star 或提交 Issue 反馈问题

**Tamper Guard** · 守护每一份核心文件

</div>
