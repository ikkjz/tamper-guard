# Tamper Guard 服务器防篡改（含前置拦截升级包）

面向宝塔 Linux 面板的文件防篡改插件。在原有 **文件事件监听 + 哈希基线比对 + 篡改后自动恢复（事后恢复）** 的基础上，新增 **前置拦截模式（Prehook）**：通过 **eBPF BPF LSM**（首选）或 **AppArmor**（次选）在文件写入、删除、重命名等系统调用**落地之前**同步拒绝，消除篡改窗口；原有事后恢复机制完整保留作为兜底，两种模式可切换、异常自动回退。

## 目录结构

| 目录 | 说明 |
| --- | --- |
| `tamper_guard/` | 现有防篡改插件完整源码（v1.4.0）：SHA256 基线、inotify/fanotify 监听、自动恢复、`chattr +i` 文件锁、Webshell 正则 + YARA 双引擎查杀、HMAC 审计链、守护心跳与看门狗、可选加速库降级适配等 |
| `prehook_upgrade/` | 本次【前置拦截模式】可集成片段包：增量 SQL 迁移、判定引擎、BPF LSM 程序与 loader、AppArmor 策略生成、后台服务与守护桥接、20 个面板接口 Mixin、前端页面、4 个最小集成补丁与一键安装/回滚脚本 |
| `docs/prehook-upgrade-delivery.md` | 前置拦截升级合并交付文档（按数据库结构 → 接口定义 → eBPF 最小示例 → 前端代码顺序全文收录，附 SHA256 清单） |

## 前置拦截核心能力

- **方案优先级**：eBPF BPF LSM（内核态同步返回 `-EPERM`）→ AppArmor → 环境不支持时自动禁用前置拦截并回退原有事后恢复模式，面板横幅提示原因。
- **细粒度规则**：多保护目录独立规则（优先级高于全局）、9 类文件操作单独开关、后缀筛选、5 类白名单（进程名/绝对路径、用户、用户组、排除目录、单文件，支持通配符）、临时放行任务（秒级倒计时、到期按单调时钟自动失效）。
- **数据零破坏**：只新增 3 张表 + 1 个统一日志视图，`allow_windows` 仅幂等补列；日志明确区分【前置拦截日志】与【旧模式恢复日志】。
- **可靠性与防自锁**：钩子由常驻守护的子进程持有（不 pin，进程退出内核自动卸载），`PR_SET_PDEATHSIG` 防孤儿，守护/面板 PID 自动豁免；拦截服务异常退出自动 Webhook 告警并锁存回退旧模式。
- **面板 UI**：保持原宝塔 `.tg-*` 风格与 `#20a53a` 主色，提供统计看板（趋势图 + 类型占比）、规则与白名单管理、临时放行、日志筛选/分页/CSV 导出、模拟攻击测试。

| 统计看板 | 模拟攻击测试 |
| --- | --- |
| ![统计看板](prehook_upgrade/screenshots/ph_board.png) | ![模拟攻击测试](prehook_upgrade/screenshots/ph_sim.png) |

## 一键集成（在目标 Linux 服务器上执行）

```bash
# 1. 克隆仓库
git clone https://github.com/ikkjz/tamper-guard.git
cd tamper-guard

# 2. 预检（不写入文件）
python3 prehook_upgrade/apply_upgrade.py --target /www/server/panel/plugin/tamper_guard --dry-run

# 3. 正式集成（自动备份原文件与数据库；如已编译好 eBPF 产物可直接挂载）
python3 prehook_upgrade/apply_upgrade.py --target /www/server/panel/plugin/tamper_guard

# 4. 编译 eBPF 字节码与 loader（需要 clang / llvm / libbpf-devel / 内核开启 CONFIG_BPF_LSM）
bash prehook_upgrade/ebpf/build.sh
```

详细环境检测、AppArmor 能力边界、真机验收清单（10.1~10.10）见 [`prehook_upgrade/README.md`](prehook_upgrade/README.md)；原插件安装与功能说明见 [`tamper_guard/README.md`](tamper_guard/README.md)。

## 测试

```bash
python3 -m pytest tamper_guard/tests prehook_upgrade/tests
```

## 边界声明

- 本模块只处理**文件系统层面**的非法修改，不处理存储在数据库内部的网页内容篡改，也不替代 WAF 对 HTTP 攻击入口的拦截。
- BPF 字节码编译与真实内核 LSM 拦截需在开启 `CONFIG_BPF_LSM` 的 Linux 内核上完成验收。
