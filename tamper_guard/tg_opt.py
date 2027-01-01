# -*- coding: utf-8 -*-
"""
tamper_guard 可选增强依赖适配层（v1.4.0）
==========================================
把第三方库统一收口在这里，主链路不依赖任何第三方包：

    yara-python  -> Webshell YARA 规则引擎（缺失时只用内置正则+权重规则）
    blake3       -> 快速指纹（变更预筛，缺失时回退 xxhash，再回退只用 sha256）
    xxhash       -> 快速指纹备选（xxh3-64）
    psutil       -> 系统/进程资源采集（缺失时回退 /proc 与 os.statvfs）
    orjson       -> JSON 编解码加速（缺失时回退标准库 json）

约定：
  * 所有探测结果都缓存；`reset_cache()` 供测试模拟「库不可用」场景。
  * 任何调用失败都返回降级结果，绝不因可选依赖缺失/异常而中断主流程。
  * 兼容 Python 3.7+；不 import 任何面板私有模块。
"""
import os
import sys
import time
import json
import socket
import platform

# 可选依赖清单：(import 名, pip 包名, 用途, 缺失时的降级行为)
MODULES = [
    ('yara', 'yara-python', 'Webshell YARA 规则引擎（结构化规则 + 权重）',
     '仅使用内置正则规则打分'),
    ('blake3', 'blake3', '快速哈希指纹（blake3，变更预筛）',
     '回退 xxhash，再回退逐文件 sha256'),
    ('xxhash', 'xxhash', '快速哈希指纹备选（xxh3-64）', '回退逐文件 sha256'),
    ('psutil', 'psutil', '系统 / 守护进程资源采集',
     '回退 /proc 与 os.statvfs 采样'),
    ('orjson', 'orjson', 'JSON 编解码加速', '回退标准库 json'),
]


def _bootstrap_lib_path():
    """可选依赖由 install.sh 安装到 <TG_DATA_DIR>/pylib，避免污染宝塔 Python 环境。
    放在 sys.path 末尾，防止遮蔽面板自带模块。"""
    data_dir = os.environ.get('TG_DATA_DIR') or '/www/server/tamper_guard'
    try:
        p = os.path.join(data_dir, 'pylib')
        if os.path.isdir(p) and p not in sys.path:
            sys.path.append(p)
    except Exception:
        pass


_bootstrap_lib_path()

_LOADED = {}
_WARNED = set()


def _load(name):
    if name in _LOADED:
        return _LOADED[name]
    mod = None
    try:
        mod = __import__(name)
    except Exception:
        mod = None
    _LOADED[name] = mod
    return mod


def reset_cache():
    """清空探测缓存（测试用来模拟依赖缺失/恢复）。"""
    _LOADED.clear()
    _WARNED.clear()


def avail(name):
    return _load(name) is not None


def _version(name, pip_name, mod):
    for attr in ('__version__', 'version', 'YARA_VERSION'):
        v = getattr(mod, attr, None)
        if isinstance(v, str) and v:
            return v
    try:
        import importlib.metadata as md  # py3.8+；py3.7 无则走包名探测失败
        for cand in (pip_name, name):
            try:
                return str(md.version(cand))
            except Exception:
                continue
    except Exception:
        pass
    try:
        import pkg_resources  # py3.7 兜底
        for cand in (pip_name, name):
            try:
                return str(pkg_resources.get_distribution(cand).version)
            except Exception:
                continue
    except Exception:
        pass
    return ''


def info(name):
    """单个依赖的探测结果。"""
    pip_name = ''
    purpose = ''
    fallback = ''
    for item in MODULES:
        if item[0] == name:
            pip_name, purpose, fallback = item[1], item[2], item[3]
            break
    mod = _load(name)
    d = {
        'name': name, 'pip': pip_name, 'purpose': purpose, 'fallback': fallback,
        'available': mod is not None, 'version': _version(name, pip_name, mod) if mod is not None else '',
    }
    if name == 'yara' and mod is not None:
        try:
            d['version'] = str(getattr(mod, 'YARA_VERSION', '')) or d['version']
        except Exception:
            pass
    return d


def status():
    """所有可选依赖状态汇总（面板 / CLI / 概览展示）。"""
    mods = {}
    for item in MODULES:
        mods[item[0]] = info(item[0])
    return {
        'python': platform.python_version(),
        'lib_path': os.path.join(os.environ.get('TG_DATA_DIR') or '/www/server/tamper_guard', 'pylib'),
        'modules': mods,
        'engines': {
            'yara': mods['yara']['available'],
            'fast_hash': fast_hash_engine(),
            'psutil': mods['psutil']['available'],
            'orjson': mods['orjson']['available'],
        },
    }


def pip_install_hint():
    """面板/日志里展示的一键安装命令。"""
    pkgs = ' '.join(item[1] for item in MODULES)
    return 'python3 -m pip install --only-binary=:all: -r requirements-runtime.txt  # 或逐个：pip install %s' % pkgs


# ---------------------------------------------------------------------------
# orjson 包装：输出与标准库语义一致的文本；任何不支持的情况自动回退
# ---------------------------------------------------------------------------

def json_dumps(obj, ensure_ascii=False, indent=None):
    mod = _load('orjson')
    if mod is not None and indent is None and not ensure_ascii:
        try:
            return mod.dumps(obj).decode('utf-8')
        except Exception:
            pass
    return json.dumps(obj, ensure_ascii=ensure_ascii, indent=indent)


def json_loads(s):
    mod = _load('orjson')
    if mod is not None:
        try:
            if isinstance(s, (bytes, bytearray, memoryview)):
                return mod.loads(bytes(s))
            return mod.loads(s)
        except Exception:
            pass
    return json.loads(s)


# ---------------------------------------------------------------------------
# 快速哈希指纹（blake3 优先，其次 xxhash xxh3-64，都缺失返回空）
# ---------------------------------------------------------------------------

def fast_hash_engine():
    if _load('blake3') is not None:
        return 'blake3'
    if _load('xxhash') is not None:
        return 'xxhash'
    return ''


def fast_hasher():
    mod = _load('blake3')
    if mod is not None:
        try:
            return 'blake3', mod.blake3()
        except Exception:
            pass
    mod = _load('xxhash')
    if mod is not None:
        try:
            return 'xxhash', mod.xxh3_64()
        except Exception:
            pass
    return '', None


def fast_hash_file(path, hasher=None):
    """返回 (engine, hexdigest)；依赖不可用或读取失败返回 ('', '')。"""
    try:
        if hasher is None:
            engine, h = fast_hasher()
            if not h:
                return '', ''
        else:
            engine, h = hasher
        with open(path, 'rb') as f:
            while True:
                chunk = f.read(1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
        return engine, h.hexdigest()
    except Exception:
        return '', ''


# ---------------------------------------------------------------------------
# YARA 包装
# ---------------------------------------------------------------------------

def yara_version():
    mod = _load('yara')
    if mod is None:
        return ''
    return str(getattr(mod, 'YARA_VERSION', '') or getattr(mod, '__version__', '') or '')


def yara_compile_source(src):
    """编译 YARA 规则源码；yara 不可用时抛 RuntimeError，规则语法错误抛 ValueError。"""
    mod = _load('yara')
    if mod is None:
        raise RuntimeError('未安装 yara-python，无法编译 YARA 规则')
    try:
        return mod.compile(source=src)
    except Exception as e:
        raise ValueError('%s' % e)


def yara_compile_file(path):
    mod = _load('yara')
    if mod is None:
        raise RuntimeError('未安装 yara-python，无法加载 YARA 规则')
    try:
        return mod.compile(filepath=path)
    except Exception as e:
        raise ValueError('%s' % e)


# ---------------------------------------------------------------------------
# 系统 / 进程资源采集（psutil 缺失时回退 /proc、os.statvfs）
# ---------------------------------------------------------------------------

def _read_text(path, limit=4096):
    try:
        with open(path, 'r', encoding='utf-8', errors='ignore') as f:
            return f.read(limit)
    except Exception:
        return ''


def _proc_meminfo():
    out = {}
    try:
        with open('/proc/meminfo', 'r', encoding='ascii', errors='ignore') as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2 and parts[0].endswith(':'):
                    out[parts[0][:-1]] = int(parts[1]) * 1024
    except Exception:
        pass
    return out


def _proc_loadavg():
    try:
        la = os.getloadavg()
        return [round(la[0], 2), round(la[1], 2), round(la[2], 2)]
    except Exception:
        pass
    txt = _read_text('/proc/loadavg').split()
    try:
        return [float(txt[0]), float(txt[1]), float(txt[2])]
    except Exception:
        return []


def _proc_uptime():
    txt = _read_text('/proc/uptime').split()
    try:
        return int(float(txt[0]))
    except Exception:
        return 0


def system_info():
    """返回主机资源快照。fs 字段在 psutil 不可用时可能缺省（不抛异常）。"""
    now = int(time.time())
    out = {
        'source': 'proc',
        'host': socket.gethostname(),
        'kernel': platform.release(),
        'python': platform.python_version(),
        'cpus': os.cpu_count() or 0,
        'ts': now,
        'cpu_percent': None,
        'loadavg': _proc_loadavg(),
        'mem_total': 0, 'mem_used': 0, 'mem_percent': None,
        'disk_total': 0, 'disk_used': 0, 'disk_percent': None,
        'disk_path': '/',
        'boot_time': 0, 'uptime': _proc_uptime(),
        'proc_count': 0,
    }
    mod = _load('psutil')
    if mod is not None:
        out['source'] = 'psutil'
        try:
            out['cpu_percent'] = round(float(mod.cpu_percent(interval=None)), 1)
        except Exception:
            pass
        try:
            vm = mod.virtual_memory()
            out['mem_total'] = int(vm.total)
            out['mem_used'] = int(vm.used)
            out['mem_percent'] = round(float(vm.percent), 1)
        except Exception:
            pass
        try:
            du = mod.disk_usage('/')
            out['disk_total'] = int(du.total)
            out['disk_used'] = int(du.used)
            out['disk_percent'] = round(float(du.percent), 1)
        except Exception:
            pass
        try:
            bt = float(mod.boot_time())
            out['boot_time'] = int(bt)
            out['uptime'] = max(0, now - int(bt))
        except Exception:
            pass
        try:
            out['proc_count'] = len(mod.pids())
        except Exception:
            pass
        try:
            la = mod.getloadavg()
            out['loadavg'] = [round(la[0], 2), round(la[1], 2), round(la[2], 2)]
        except Exception:
            pass
    if not out['mem_total']:
        mi = _proc_meminfo()
        total = mi.get('MemTotal', 0)
        avail = mi.get('MemAvailable', mi.get('MemFree', 0))
        if total:
            out['mem_total'] = total
            out['mem_used'] = max(0, total - avail)
            out['mem_percent'] = round(out['mem_used'] * 100.0 / total, 1)
    if not out['disk_total']:
        try:
            st = os.statvfs('/')
            total = st.f_blocks * st.f_frsize
            free = st.f_bavail * st.f_frsize
            out['disk_total'] = total
            out['disk_used'] = total - free
            out['disk_percent'] = round(out['disk_used'] * 100.0 / total, 1) if total else None
        except Exception:
            pass
    return out


def process_info(pid):
    """单个进程的资源快照（守护进程用）。psutil 缺失时读 /proc/<pid>。"""
    try:
        pid = int(pid)
    except Exception:
        return {'available': False, 'pid': 0}
    if pid <= 0:
        return {'available': False, 'pid': 0}
    mod = _load('psutil')
    if mod is not None:
        try:
            p = mod.Process(pid)
            with p.oneshot():
                rss = int(p.memory_info().rss)
                mem_pct = round(float(p.memory_percent()), 2)
                cpu = round(float(p.cpu_percent(interval=None)), 1)
                threads = int(p.num_threads())
                create = int(p.create_time())
                try:
                    cmdline = ' '.join(p.cmdline())[:300]
                except Exception:
                    cmdline = ''
            return {
                'available': True, 'source': 'psutil', 'pid': pid, 'rss': rss,
                'mem_percent': mem_pct, 'cpu_percent': cpu, 'threads': threads,
                'create_time': create, 'uptime': max(0, int(time.time()) - create),
                'cmdline': cmdline,
            }
        except Exception:
            return {'available': False, 'pid': pid}
    # /proc 回退（Linux）
    stat = _read_text('/proc/%d/stat' % pid)
    status = _read_text('/proc/%d/status' % pid)
    if not stat and not status:
        return {'available': False, 'pid': pid, 'source': 'proc'}
    out = {'available': True, 'source': 'proc', 'pid': pid, 'rss': 0, 'cpu_percent': None,
           'threads': 0, 'create_time': 0, 'uptime': 0, 'cmdline': ''}
    for line in status.splitlines():
        if line.startswith('VmRSS:'):
            try:
                out['rss'] = int(line.split()[1]) * 1024
            except Exception:
                pass
        elif line.startswith('Threads:'):
            try:
                out['threads'] = int(line.split()[1])
            except Exception:
                pass
    try:
        with open('/proc/%d/cmdline' % pid, 'rb') as f:
            out['cmdline'] = (f.read(400) or b'').replace(b'\x00', b' ').decode('utf-8', 'ignore').strip()[:300]
    except Exception:
        pass
    try:
        if stat:
            fields = stat.rsplit(')', 1)[-1].split()
            start_ticks = float(fields[19])
            clk = os.sysconf('SC_CLK_TCK') if hasattr(os, 'sysconf') else 100
            up = _proc_uptime()
            if up:
                create = int(time.time() - max(0.0, up - start_ticks / float(clk or 100)))
                out['create_time'] = create
                out['uptime'] = max(0, int(time.time()) - create)
    except Exception:
        pass
    return out
