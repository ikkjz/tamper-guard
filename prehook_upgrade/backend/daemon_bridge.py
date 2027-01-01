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
