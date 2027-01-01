# -*- coding: utf-8 -*-
"""
tamper_guard 核心库
==================
- SHA256 文件完整性基线（SQLite 持久化）
- 内容寻址备份库（vault），支持篡改/删除后的自动还原
- 篡改处置：monitor（仅告警）/ restore（自动恢复）
- chattr +i 文件不可变锁与失锁自愈
- Webshell 启发式检测（正则 + YARA 双引擎）与隔离区
- 告警去重与 Webhook 通知（企业微信 / 钉钉 / 飞书 / 通用 JSON）

核心链路仅依赖 Python 标准库，兼容 Python 3.7+，不依赖宝塔面板 public 模块，
可独立在命令行运行（见 tg_ctl.py）。v1.4.0 起可选增强依赖统一收口在 tg_opt.py：
yara-python（YARA 规则引擎）/ blake3 / xxhash（快速指纹）/ psutil（资源采集）/
orjson（JSON 加速），缺失时自动降级，主链路照常工作。
"""
import os
import re
import sys
import gzip
import json
import time
import stat
import shutil
import socket
import sqlite3
import hashlib
import hmac
import fnmatch
import binascii
import threading
import subprocess
import urllib.request
import urllib.parse

import tg_opt

VERSION = '1.4.0'

PLUGIN_DIR = os.path.dirname(os.path.abspath(__file__))
RULES_DIR = os.path.join(PLUGIN_DIR, 'rules')
WS_RULES_FILE = os.path.join(RULES_DIR, 'webshell.json')
YARA_DIR = os.path.join(RULES_DIR, 'yara')
YARA_RULES_FILE = os.path.join(YARA_DIR, 'webshell.yar')
DATA_DIR = os.environ.get('TG_DATA_DIR', '/www/server/tamper_guard')
DB_PATH = os.path.join(DATA_DIR, 'tg.db')
VAULT_DIR = os.path.join(DATA_DIR, 'vault')
QUARANTINE_DIR = os.path.join(DATA_DIR, 'quarantine')
LOG_DIR = os.path.join(DATA_DIR, 'logs')
RUN_DIR = os.path.join(DATA_DIR, 'run')
CONFIG_PATH = os.path.join(DATA_DIR, 'config.json')
CONFIG_SIG_PATH = os.path.join(DATA_DIR, 'config.sig')
CONFIG_BAK_PATH = os.path.join(DATA_DIR, 'config.bak.json')
KEY_PATH = os.path.join(DATA_DIR, 'secret.key')
KEY_LOCATION_PATH = os.path.join(DATA_DIR, 'key_location')
MANIFEST_PATH = os.path.join(DATA_DIR, 'selfcheck.json')
ANCHOR_PATH = os.path.join(DATA_DIR, 'audit.anchor')
AUDIT_ARCHIVE_DIR = os.path.join(LOG_DIR, 'audit')
HEARTBEAT_PATH = os.path.join(RUN_DIR, 'heartbeat.json')
STOP_FLAG = os.path.join(RUN_DIR, 'daemon.disabled')
DAEMON_LOG = os.path.join(LOG_DIR, 'daemon.log')
SERVICE_LOG = os.path.join(LOG_DIR, 'service.log')
TASK_LOG = os.path.join(LOG_DIR, 'task.log')
PID_PATH = os.path.join(RUN_DIR, 'daemon.pid')
TASK_LOCK = os.path.join(RUN_DIR, 'task.lock')

AUDIT_GENESIS = '0' * 64
AUDIT_MAX_DETAIL = 2000
ANCHOR_MAX_BYTES = 64 * 1024 * 1024
ANCHOR_SIG_MAX_BYTES = 512
# meta 键：滚动校验状态（带签名）、归档前缀（带签名）
VSTATE_KEY = 'audit_verify_state'
VSTATE_SIG_KEY = 'audit_verify_sig'
APREFIX_KEY = 'audit_archive_prefix'
APREFIX_SIG_KEY = 'audit_archive_sig'
ARCHIVED_ROWS_KEY = 'audit_archived_rows'

# 需要自检封存的插件自身文件（相对 PLUGIN_DIR）与系统侧安装产物
SELF_FILES = [
    'tamper_guard_main.py', 'tg_core.py', 'tamper_daemon.py', 'tg_ctl.py', 'tg_fan.py', 'tg_opt.py',
    'index.html', 'info.json', 'icon.png', 'static/js/main.js',
    'install.sh', 'uninstall.sh', 'tamper_guard.service', 'tamper_guard.init',
]
SYSTEM_FILES = [
    '/etc/systemd/system/tamper_guard.service',
    '/etc/init.d/tamper_guard',
    '/etc/cron.d/tamper_guard',
    '/etc/systemd/system/tamper_guard_watchdog.timer',
    '/etc/systemd/system/tamper_guard_watchdog.service',
]

# load_config 最近一次的完整性结论：{'state': ..., 'msg': ...}
LAST_CONFIG_STATE = {'state': 'no_config', 'msg': ''}

# 默认保护路径：站点根目录、Web 服务配置、计划任务、SSH 与系统账户文件
DEFAULT_DIRS = [
    '/www/wwwroot',
    '/www/server/nginx/conf',
    '/www/server/apache/conf',
    '/www/server/cron',
    '/etc/nginx',
    '/etc/apache2',
    '/etc/httpd',
    '/etc/cron.d',
    '/etc/crontab',
    '/var/spool/cron',
    '/etc/ssh/sshd_config',
    '/etc/passwd',
    '/etc/shadow',
    '/etc/group',
    '/etc/sudoers',
    '/etc/rc.local',
    '/root/.ssh/authorized_keys',
]

# 默认白名单：程序运行时必然变化的缓存/日志/上传目录与临时文件
DEFAULT_EXCLUDES = [
    '*.log', '*.log.*', '*.tmp', '*.temp', '*.swp', '*.swo', '*~', '.DS_Store',
    '*/runtime/*', '*/cache/*', '*/logs/*', '*/log/*', '*/tmp/*', '*/temp/*',
    '*/sessions/*', '*/session/*',
    '*/uploads/*', '*/upload/*', '*/attachment/*', '*/attachments/*',
    '.git/*', '*/node_modules/*',
]

# Webshell 扫描时始终跳过的目录（上传目录不跳过，仍做内容检测）
WEBSHELL_HARD_SKIP = [
    '*/runtime/*', '*/cache/*', '*/sessions/*', '*/session/*',
    '.git/*', '*/node_modules/*', '/proc/*', '/sys/*', '/dev/*',
]

SCRIPT_EXTS = (
    '.php', '.php3', '.php4', '.php5', '.php7', '.phtml', '.pht', '.phar', '.inc',
    '.jsp', '.jspx', '.jspf', '.asp', '.aspx', '.ashx', '.asmx', '.cer', '.cgi', '.pl',
)

# Webshell 启发式规则：(规则名, 正则, 权重)。阈值默认 6，命中权重累加。
_WS_RULE_DEFS = [
    ('eval_request', r'\beval\s*\(\s*\$_(?:POST|GET|REQUEST|COOKIE|SERVER)\b', 8),
    ('eval_decode_chain', r'\beval\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|convert_uudecode|hex2bin|strrev|urldecode|rawurldecode|stripslashes|pack)\s*\(', 7),
    ('assert_request', r'\bassert\s*\(\s*\$_(?:POST|GET|REQUEST|COOKIE)', 8),
    ('assert_decode', r'\bassert\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13|convert_uudecode)\s*\(', 7),
    ('create_function', r'\bcreate_function\s*\(', 4),
    ('preg_replace_e', r'\bpreg_replace\s*\(\s*[\'"].{0,200}/[a-z]*e[a-z]*[\'"]\s*,', 8),
    ('call_user_func_request', r'\bcall_user_func(?:_array)?\s*\(\s*\$_(?:POST|GET|REQUEST|COOKIE)', 8),
    ('var_func_request', r'\$[a-zA-Z_]\w*\s*\(\s*\$_(?:POST|GET|REQUEST|COOKIE)\b', 7),
    ('post_to_script', r'\$_(?:POST|GET|REQUEST|COOKIE)\s*\[[^\]]{1,60}\]\s*\(', 7),
    ('include_request', r'\b(?:include|require)(?:_once)?\s*\(?\s*\$_(?:POST|GET|REQUEST|COOKIE)', 7),
    ('remote_file_include', r'\b(?:include|require)(?:_once)?\s*\(?\s*[\'"](?:https?|ftp|php://input|data://|php://filter)', 7),
    ('file_put_contents_request', r'\bfile_put_contents\s*\([^;]{0,160}\$_(?:POST|GET|REQUEST|COOKIE)', 7),
    ('fwrite_request', r'\bfwrite\s*\([^;]{0,160}\$_(?:POST|GET|REQUEST|COOKIE)', 5),
    ('exec_decode', r'\b(?:system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(\s*(?:@\s*)?(?:base64_decode|gzinflate|gzuncompress|str_rot13|convert_uudecode|hex2bin)\s*\(', 8),
    ('exec_request', r'\b(?:system|shell_exec|passthru|exec)\s*\(\s*\$_(?:POST|GET|REQUEST|COOKIE)', 9),
    ('backtick_request', r'`[^`]{0,200}\$_(?:POST|GET|REQUEST|COOKIE)[^`]{0,200}`', 7),
    ('globals_eval', r'\$GLOBALS\s*\[[^\]]+\][^;]{0,80}eval\s*\(', 6),
    ('base64_eval', r'base64_decode\s*\([^)]{0,200}\)[^;]{0,120}\beval\s*\(', 6),
    ('move_uploaded', r'\bmove_uploaded_file\s*\(\s*\$_(?:FILES|POST|GET)', 4),
    ('long_hex_assign', r'\$[a-zA-Z_]\w*\s*=\s*[\'"][A-Za-z0-9+/=]{120,}[\'"]', 3),
    ('long_comment_blob', r'/\*[A-Za-z0-9+/=\s]{300,}\*/', 3),
    ('chr_chain', r'(?:chr\s*\(\s*\d+\s*\)\s*\.\s*){8,}', 4),
    ('gzinflate', r'\bgzinflate\s*\(', 2),
    ('str_rot13', r'\bstr_rot13\s*\(', 2),
    ('convert_uudecode', r'\bconvert_uudecode\s*\(', 3),
    ('hex2bin', r'\bhex2bin\s*\(', 2),
    ('php_input', r'php://input', 3),
    ('jsp_runtime_exec', r'Runtime\.getRuntime\(\)\.exec\s*\(\s*request\.getParameter', 9),
    ('jsp_defineclass', r'\bdefineClass\s*\(', 4),
    ('jsp_classloader', r'new\s+ClassLoader|ClassLoader\.getSystemClassLoader', 3),
    ('asp_eval_request', r'\beval\s*\(\s*request\s*\(', 9),
    ('asp_execute_request', r'\bExecute\s*\(\s*request\s*\(', 9),
    ('asp_execute', r'\bExecute(?:Global)?\s*\(', 3),
]
WS_RULES = [(n, re.compile(p, re.I | re.S), w) for (n, p, w) in _WS_RULE_DEFS]

# ---------------------------------------------------------------------------
# 规则外置：rules/webshell.json 可独立更新，不随插件发版；内置列表作为兜底
# ---------------------------------------------------------------------------

_WS_CACHE = {'sig': None, 'rules': None, 'meta': {}, 'error': ''}


def builtin_ws_defs():
    return [(n, p, w) for (n, p, w) in _WS_RULE_DEFS]


def _compile_ws_defs(defs):
    out = []
    for i, item in enumerate(defs):
        if isinstance(item, dict):
            name = str(item.get('name') or '').strip()
            pat = item.get('pattern')
            weight = item.get('weight', 0)
            flags = str(item.get('flags') or 'is')
        else:
            name, pat, weight = item[0], item[1], item[2]
            flags = 'is'
        if not name or not isinstance(pat, str) or not pat:
            raise ValueError('第 %d 条规则缺少 name/pattern' % (i + 1))
        try:
            weight = int(weight)
        except Exception:
            raise ValueError('规则 %s 的 weight 非法' % name)
        if weight <= 0 or weight > 100:
            raise ValueError('规则 %s 的 weight 需在 1~100' % name)
        fl = 0
        for ch in flags.lower():
            if ch == 'i':
                fl |= re.I
            elif ch == 's':
                fl |= re.S
            elif ch == 'm':
                fl |= re.M
        try:
            rx = re.compile(pat, fl)
        except re.error as e:
            raise ValueError('规则 %s 正则错误: %s' % (name, e))
        out.append((name, rx, weight))
    if not out:
        raise ValueError('规则列表为空')
    return out


def _ws_rules_sig(meta):
    return (str(meta.get('version') or ''), meta.get('updated') or '', str(meta.get('count') or ''))


def load_ws_rules(force=False):
    """加载外置规则文件。文件缺失或非法时回退到内置规则，并记录状态供审计/面板展示。"""
    try:
        st = os.stat(WS_RULES_FILE)
        sig = (st.st_mtime_ns, st.st_size)
    except OSError:
        sig = None
    if not force and _WS_CACHE['sig'] == sig and _WS_CACHE['rules'] is not None:
        return _WS_CACHE['rules']
    if sig is None:
        _WS_CACHE.update({'sig': None, 'rules': _compile_ws_defs(builtin_ws_defs()),
                          'meta': {'source': 'builtin', 'version': 'builtin', 'count': len(_WS_RULE_DEFS)},
                          'error': '外置规则文件不存在，使用内置规则'})
        return _WS_CACHE['rules']
    try:
        with open(WS_RULES_FILE, 'r', encoding='utf-8') as f:
            data = json.load(f)
        defs = data.get('rules') if isinstance(data, dict) else None
        if not isinstance(defs, list) or not defs:
            raise ValueError('rules 字段缺失或为空')
        compiled = _compile_ws_defs(defs)
        _WS_CACHE.update({'sig': sig, 'rules': compiled,
                          'meta': {'source': 'file', 'version': str(data.get('version') or '1'),
                                   'updated': str(data.get('updated') or ''),
                                   'count': len(compiled), 'note': str(data.get('note') or '')},
                          'error': ''})
    except Exception as e:
        _WS_CACHE.update({'sig': sig, 'rules': _compile_ws_defs(builtin_ws_defs()),
                          'meta': {'source': 'builtin', 'version': 'builtin', 'count': len(_WS_RULE_DEFS)},
                          'error': '外置规则加载失败，已回退内置规则: %s' % e})
    return _WS_CACHE['rules']


def current_ws_rules():
    if _WS_CACHE['rules'] is None:
        return load_ws_rules()
    return _WS_CACHE['rules']


def _rules_file_sha():
    try:
        with open(WS_RULES_FILE, 'rb') as f:
            return hashlib.sha256(f.read()).hexdigest()
    except Exception:
        return ''


def rules_status(con=None):
    """规则状态：来源 / 版本 / 条数 / 文件 HMAC 校验结果。"""
    own = con is None
    if own:
        con = get_db()
    try:
        load_ws_rules(force=False)
        meta = dict(_WS_CACHE['meta'] or {})
        sha = _rules_file_sha()
        saved_sha = get_meta(con, 'ws_rules_sha', '')
        saved_sig = get_meta(con, 'ws_rules_sig', '')
        key = read_key()
        file_ok = True
        msg = ''
        if _WS_CACHE['meta'].get('source') == 'file':
            if not saved_sig:
                file_ok = None
                msg = '规则文件尚未纳入签名管理，执行一次规则保存或导入即可'
            elif not key:
                file_ok = None
                msg = 'HMAC 密钥缺失，无法校验规则文件'
            else:
                want = hmac_sign(key, 'rules:' + sha)
                file_ok = hmac.compare_digest(saved_sig, want) and hmac.compare_digest(saved_sha, sha)
                if not file_ok:
                    msg = '规则文件与签名不符，可能被篡改，已回退内置规则前请先核实'
        return {
            'source': meta.get('source', 'builtin'), 'version': meta.get('version', 'builtin'),
            'updated': meta.get('updated', ''), 'count': len(current_ws_rules()),
            'note': meta.get('note', ''), 'file': WS_RULES_FILE, 'error': _WS_CACHE['error'],
            'sig_ok': file_ok, 'sig_msg': msg, 'sha256': sha, 'file_exists': os.path.isfile(WS_RULES_FILE),
        }
    finally:
        if own:
            con.close()


def rules_save(rules, version=None, note='', source='panel'):
    """校验、编译并落盘规则文件，同时把文件 SHA256 与 HMAC 写入 meta。返回规则状态。"""
    compiled = _compile_ws_defs(rules)
    payload = {
        'version': str(version or time.strftime('%Y%m%d%H%M%S')),
        'updated': time.strftime('%Y-%m-%d %H:%M:%S'),
        'note': note or '',
        'rules': [{'name': n, 'pattern': rx.pattern, 'weight': w, 'flags': 'is'} for n, rx, w in compiled],
    }
    text = json.dumps(payload, ensure_ascii=False, indent=2) + '\n'
    os.makedirs(RULES_DIR, exist_ok=True)
    tmp = WS_RULES_FILE + '.tmp.%d' % os.getpid()
    with open(tmp, 'w', encoding='utf-8') as f:
        f.write(text)
    os.replace(tmp, WS_RULES_FILE)
    load_ws_rules(force=True)
    con = get_db()
    try:
        sha = _rules_file_sha()
        key = read_key()
        set_meta(con, 'ws_rules_sha', sha)
        set_meta(con, 'ws_rules_sig', hmac_sign(key, 'rules:' + sha) if key else '')
        set_meta(con, 'ws_rules_version', payload['version'])
        audit_append(con, 'rules_update', WS_RULES_FILE,
                     'count=%d version=%s sha=%s' % (len(compiled), payload['version'], sha[:12]), source)
    finally:
        con.close()
    return rules_status()


def rules_reset_default(source='panel'):
    """用内置规则重置外置规则文件。"""
    defs = [{'name': n, 'pattern': p, 'weight': w, 'flags': 'is'} for (n, p, w) in builtin_ws_defs()]
    return rules_save(defs, version='builtin', note='内置默认规则', source=source)


# ---------------------------------------------------------------------------
# YARA 规则引擎（v1.4.0 可选增强）
# 与正则/权重规则叠加打分：每条命中规则取 meta.weight（1~100）累加。
# 未安装 yara-python 或规则编译失败时完全跳过，不影响主链路。
# ---------------------------------------------------------------------------

BUILTIN_YARA_RULES = r"""/*
 * tamper_guard YARA rules: webshell detection (v1.4.0)
 *
 * Each rule carries a `weight` meta (1..100); hits are summed together with the
 * regex/weight rules in rules/webshell.json and compared against
 * `webshell_threshold` (default 6).
 *
 * The file is hot-reloadable from the panel or `tg_ctl.py yara update`, and is
 * HMAC-signed (sha256 + hmac meta) like rules/webshell.json.
 *
 * Keep rules ASCII-only and compatible with YARA 4.x.
 */

rule php_eval_request_var
{
    meta:
        weight = 9
        desc = "eval() executes a superglobal request variable directly"
    strings:
        $r = /eval\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)/ nocase
    condition:
        $r
}

rule php_eval_decode_chain
{
    meta:
        weight = 8
        desc = "eval() wraps a decode function (one-liner obfuscated webshell)"
    strings:
        $r = /eval\s*\(\s*@?\s*(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|convert_uudecode|hex2bin|strrev|urldecode|rawurldecode|stripslashes|pack)\s*\(/ nocase
    condition:
        $r
}

rule php_assert_request
{
    meta:
        weight = 8
        desc = "assert() executes a superglobal request variable"
    strings:
        $r = /assert\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)/ nocase
    condition:
        $r
}

rule php_callable_from_request
{
    meta:
        weight = 8
        desc = "dynamic callable built from request parameter"
    strings:
        $r = /\$_(POST|GET|REQUEST|COOKIE)\s*\[[^\]]{0,60}\]\s*\(/ nocase
    condition:
        $r
}

rule php_system_request
{
    meta:
        weight = 9
        desc = "system/exec family executes a request variable"
    strings:
        $r = /(system|shell_exec|passthru|exec)\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)/ nocase
    condition:
        $r
}

rule php_preg_replace_e
{
    meta:
        weight = 8
        desc = "preg_replace with /e modifier"
    strings:
        $r = /preg_replace\s*\(\s*[\'"].{0,200}\/[a-z]*e[a-z]*[\'"]\s*,/ nocase
    condition:
        $r
}

rule php_dynamic_include_request
{
    meta:
        weight = 7
        desc = "include/require of a request variable or remote URL"
    strings:
        $r = /(include|require)(_once)?\s*\(?\s*(\$_(POST|GET|REQUEST|COOKIE)|[\'"](https?|ftp|php:\/\/input|data:\/\/|php:\/\/filter))/ nocase
    condition:
        $r
}

rule php_obfuscated_eval_split
{
    meta:
        weight = 7
        desc = "long base64 blob decoded then eval()'d (split payload form)"
    strings:
        $ev = /\beval\s*\(/ nocase
        $dec = /(base64_decode|gzinflate|gzuncompress|str_rot13|convert_uudecode|hex2bin)\s*\(/ nocase
        $blob = /[\'"][A-Za-z0-9+\/]{150,}={0,2}[\'"]/ nocase
    condition:
        $ev and $dec and $blob
}

rule php_webshell_known_tool
{
    meta:
        weight = 10
        desc = "markers of well-known webshell toolkits"
    strings:
        $a = "c99shell" nocase
        $b = "r57shell" nocase
        $c = "b374k" nocase
        $d = "WSOsetcookie" nocase
        $e = "Marshal::load" nocase
        $f = "PHPSPY" nocase
        $g = "weevely" nocase
        $h = "p0wny" nocase
        $i = "AntSword" nocase
    condition:
        any of them
}

rule php_webshell_uploader
{
    meta:
        weight = 5
        desc = "upload handler writing directly from $_FILES"
    strings:
        $a = /\bmove_uploaded_file\s*\(\s*\$_FILES/i
        $b = /\bfile_put_contents\s*\([^;]{0,160}\$_(POST|GET|REQUEST|COOKIE)/i
    condition:
        $a or $b
}

rule php_weak_eval
{
    meta:
        weight = 2
        desc = "weak signal: eval() present"
    strings:
        $a = /\beval\s*\(/ nocase
    condition:
        $a
}

rule jsp_runtime_exec
{
    meta:
        weight = 9
        desc = "JSP Runtime.exec with request parameter"
    strings:
        $r = /Runtime\.getRuntime\(\)\.exec\s*\(\s*request\.getParameter/ nocase
    condition:
        $r
}

rule jsp_defineclass_loader
{
    meta:
        weight = 5
        desc = "JSP dynamic class loading"
    strings:
        $a = /\bdefineClass\s*\(/ nocase
        $b = /ClassLoader/i
    condition:
        $a and $b
}

rule asp_eval_request
{
    meta:
        weight = 9
        desc = "ASP eval/execute with request variable"
    strings:
        $r = /\b(eval|execute(global)?)\s*\(\s*request\s*\(/ nocase
    condition:
        $r
}
"""

_YARA_CACHE = {'sig': None, 'compiled': None, 'meta': {}, 'error': '', 'loaded': False}
_YARA_SWITCH = {'ts': 0.0, 'v': True}


def _yara_file_sig():
    try:
        st = os.stat(YARA_RULES_FILE)
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return None


def _yara_file_sha():
    try:
        with open(YARA_RULES_FILE, 'rb') as f:
            return hashlib.sha256(f.read()).hexdigest()
    except Exception:
        return ''


def _yara_rule_names(src):
    try:
        return re.findall(r'(?m)^\s*(?:private\s+|global\s+)*rule\s+([A-Za-z_]\w*)', src or '')
    except Exception:
        return []


def yara_available():
    return tg_opt.avail('yara')


def load_yara_rules(force=False):
    """编译并缓存 YARA 规则；库缺失或规则编译失败返回 None（不抛异常）。"""
    sig = _yara_file_sig()
    if not force and _YARA_CACHE.get('loaded') and _YARA_CACHE.get('sig') == sig:
        return _YARA_CACHE.get('compiled')
    _YARA_CACHE['loaded'] = True
    _YARA_CACHE['sig'] = sig
    if not yara_available():
        _YARA_CACHE.update({'compiled': None, 'meta': {'source': 'none', 'count': 0, 'names': []},
                            'error': '未安装 yara-python，已跳过 YARA 规则'})
        return None
    src = ''
    source = 'builtin'
    err = ''
    if sig is not None:
        try:
            with open(YARA_RULES_FILE, 'r', encoding='utf-8') as f:
                src = f.read()
            source = 'file'
        except Exception as e:
            src = ''
            err = 'YARA 规则文件读取失败: %s' % e
    if not (src or '').strip():
        src = BUILTIN_YARA_RULES
        if source == 'file':
            err = err or 'YARA 规则文件为空，已回退内置规则'
        source = 'builtin'
    try:
        compiled = tg_opt.yara_compile_source(src)
    except Exception as e:
        _YARA_CACHE.update({'compiled': None, 'meta': {'source': 'none', 'count': 0, 'names': []},
                            'error': 'YARA 规则编译失败: %s' % e})
        return None
    names = _yara_rule_names(src)
    _YARA_CACHE.update({'compiled': compiled,
                        'meta': {'source': source, 'count': len(names), 'names': names},
                        'error': err})
    return compiled


def current_yara_rules():
    """返回当前编译好的 YARA 规则；文件变化时自动热重载（reload 失败返回上次可用结果）。"""
    if not _YARA_CACHE.get('loaded'):
        return load_yara_rules()
    if _YARA_CACHE.get('sig') != _yara_file_sig():
        prev = _YARA_CACHE.get('compiled')
        new = load_yara_rules(force=True)
        if new is None and prev is not None:
            # 新文件编译失败：继续沿用上一次可用规则，错误信息已写入 _YARA_CACHE['error']
            _YARA_CACHE['compiled'] = prev
            return prev
        return new
    return _YARA_CACHE.get('compiled')


def yara_engine_enabled():
    """配置开关 yara_enabled（2 秒短缓存，避免每次检测都读取配置）。"""
    now = time.time()
    if _YARA_SWITCH['ts'] > 0 and now - _YARA_SWITCH['ts'] < 2.0:
        return _YARA_SWITCH['v']
    v = True
    try:
        v = bool(load_config().get('yara_enabled', True))
    except Exception:
        v = True
    _YARA_SWITCH['ts'] = now
    _YARA_SWITCH['v'] = v
    return v


def yara_match(text):
    """对脚本文本做 YARA 匹配，返回 [(rule_name, weight), ...]；任何异常返回 []。"""
    if not text or not yara_engine_enabled():
        return []
    compiled = current_yara_rules()
    if compiled is None:
        return []
    try:
        data = text.encode('utf-8', 'ignore') if isinstance(text, str) else text
        try:
            matches = compiled.match(data=data, timeout=2)
        except TypeError:
            matches = compiled.match(data=data)
    except Exception:
        return []
    out = []
    for m in matches or []:
        try:
            meta = m.meta or {}
            w = meta.get('weight', 6)
            try:
                w = int(w)
            except Exception:
                w = 6
            out.append((str(m.rule), max(1, min(100, w))))
        except Exception:
            continue
    return out


def yara_status(con=None):
    """YARA 引擎与规则文件状态（含签名校验）。"""
    own = con is None
    if own:
        try:
            con = get_db()
        except Exception:
            con = None
    try:
        compiled = load_yara_rules(force=False)
        meta = dict(_YARA_CACHE.get('meta') or {})
        sha = _yara_file_sha()
        exists = os.path.isfile(YARA_RULES_FILE)
        sig_ok = True
        sig_msg = ''
        if not exists:
            sig_ok = True
            sig_msg = '外置 YARA 规则文件不存在，当前使用内置规则' if compiled is not None else ''
        elif con is not None:
            saved_sha = get_meta(con, 'yara_rules_sha', '')
            saved_sig = get_meta(con, 'yara_rules_sig', '')
            key = read_key()
            if not saved_sig:
                sig_ok = None
                sig_msg = 'YARA 规则文件尚未纳入签名管理，执行一次规则保存或重置即可'
            elif not key:
                sig_ok = None
                sig_msg = 'HMAC 密钥缺失，无法校验 YARA 规则文件'
            else:
                want = hmac_sign(key, 'yara:' + sha)
                sig_ok = bool(hmac.compare_digest(saved_sig, want) and hmac.compare_digest(saved_sha, sha))
                if not sig_ok:
                    sig_msg = 'YARA 规则文件与签名不符，可能被篡改'
        return {
            'available': yara_available(),
            'engine_version': tg_opt.yara_version(),
            'compiled': compiled is not None,
            'enabled': yara_engine_enabled(),
            'source': meta.get('source', 'none'),
            'count': int(meta.get('count') or 0),
            'names': list(meta.get('names') or []),
            'rules_file': YARA_RULES_FILE,
            'exists': exists,
            'sig_ok': sig_ok,
            'sig_msg': sig_msg,
            'sha256': sha,
            'error': _YARA_CACHE.get('error', ''),
            'updated': get_meta(con, 'yara_rules_updated', '') if con is not None else '',
        }
    finally:
        if own and con is not None:
            try:
                con.close()
            except Exception:
                pass


def yara_rules_text():
    """当前 YARA 规则文本（外置文件优先，缺失则内置默认）。"""
    try:
        if os.path.isfile(YARA_RULES_FILE):
            with open(YARA_RULES_FILE, 'r', encoding='utf-8') as f:
                return f.read()
    except Exception:
        pass
    return BUILTIN_YARA_RULES


def yara_rules_save(text, note='', source='panel'):
    """校验、编译并落盘 YARA 规则，写入 HMAC 签名锚点。失败抛 ValueError。"""
    if not isinstance(text, str) or not text.strip():
        raise ValueError('YARA 规则内容不能为空')
    if len(text.encode('utf-8', 'ignore')) > 512 * 1024:
        raise ValueError('YARA 规则文件过大（上限 512KB）')
    if not yara_available():
        raise ValueError('当前环境未安装 yara-python，无法校验 YARA 规则（pip install yara-python）')
    if not _yara_rule_names(text):
        raise ValueError('规则中未找到任何 rule 定义')
    tg_opt.yara_compile_source(text)
    os.makedirs(YARA_DIR, exist_ok=True)
    tmp = YARA_RULES_FILE + '.tmp.%d' % os.getpid()
    try:
        with open(tmp, 'w', encoding='utf-8', newline='\n') as f:
            f.write(text if text.endswith('\n') else text + '\n')
        os.replace(tmp, YARA_RULES_FILE)
    except Exception:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass
        raise
    load_yara_rules(force=True)
    con = get_db()
    try:
        sha = _yara_file_sha()
        key = read_key()
        set_meta(con, 'yara_rules_sha', sha)
        set_meta(con, 'yara_rules_sig', hmac_sign(key, 'yara:' + sha) if key else '')
        set_meta(con, 'yara_rules_updated', time.strftime('%Y-%m-%d %H:%M:%S'))
        audit_append(con, 'yara_rules_update', YARA_RULES_FILE,
                     'rules=%d sha=%s %s' % (len(_yara_rule_names(text)), sha[:12], (note or '')[:120]), source)
    finally:
        con.close()
    return yara_status()


def yara_rules_reset(source='panel'):
    """用内置默认 YARA 规则覆盖外置规则文件。"""
    return yara_rules_save(BUILTIN_YARA_RULES, note='内置默认 YARA 规则', source=source)


# ---------------------------------------------------------------------------
# 请求侧 Webshell 检测：解析访问日志
# ---------------------------------------------------------------------------

# (规则名, 正则, 权重)。target 为 URL 解码后的「方法 + 路径 + 参数」
ACCESS_RULES = [
    ('req_eval', r'\beval\s*\(', 9),
    ('req_assert', r'\bassert\s*\(', 7),
    ('req_system', r'\b(?:system|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(', 9),
    ('req_exec', r'\bexec\s*\(', 6),
    ('req_base64_decode', r'\bbase64_decode\s*\(', 6),
    ('req_create_function', r'\bcreate_function\s*\(', 6),
    ('req_call_user_func', r'\bcall_user_func(?:_array)?\s*\(', 6),
    ('req_preg_replace_e', r'\bpreg_replace\s*\(\s*[\'"].{0,120}/[a-z]*e[a-z]*[\'"]', 8),
    ('req_file_write', r'\b(?:file_put_contents|fwrite|move_uploaded_file)\s*\(', 6),
    ('req_include', r'\b(?:include|require)(?:_once)?\s*\(?', 4),
    ('req_superglobal', r'\$_(?:POST|GET|REQUEST|COOKIE)\s*\[', 7),
    ('req_php_wrapper', r'php://(?:input|filter|fd)|data://|expect://|zip://|phar://', 8),
    ('req_callback_var', r'\$[a-zA-Z_]\w*\s*\(', 3),
    ('req_backtick', r'`[^`]{2,}`', 5),
    ('req_assert_var', r'\bassert\s*\(\s*\$', 7),
    ('req_gzinflate', r'\bgzinflate\s*\(|\bstr_rot13\s*\(|\bhex2bin\s*\(', 4),
]
ACCESS_COMPILED = [(n, re.compile(p, re.I), w) for (n, p, w) in ACCESS_RULES]

_ACCESS_LINE_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<target>.*?)(?:\s+HTTP/[\d.]+)?"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\S+)(?:\s+"(?P<ref>[^"]*)"\s+"(?P<ua>[^"]*)")?')

_SUSPICIOUS_SUFFIX = ('.php', '.php5', '.php7', '.phtml', '.pht', '.phar', '.asp', '.aspx', '.jsp', '.jspx', '.cgi')


def parse_access_line(line):
    """解析 nginx/apache 默认 combined 日志行，失败返回 None。"""
    if not line:
        return None
    m = _ACCESS_LINE_RE.match(line.strip())
    if not m:
        return None
    d = m.groupdict()
    target = d.get('target') or ''
    # HTTP/1.0 请求行里 target 可能带尾随空格
    target = target.strip()
    if ' ' in target:
        target = target.split(' ')[0]
    path, _, query = target.partition('?')
    return {
        'ip': d.get('ip') or '', 'method': (d.get('method') or '').upper(),
        'path': path, 'query': query, 'target': target,
        'status': int(d.get('status') or 0), 'ua': d.get('ua') or '',
    }


def _url_decode_deep(text, rounds=2):
    """多轮 URL 解码，覆盖 %25xx 双重编码绕过。"""
    out = text
    for _ in range(rounds):
        try:
            nxt = urllib.parse.unquote_plus(out)
        except Exception:
            break
        if nxt == out:
            break
        out = nxt
    return out


def analyze_access_line(line):
    """对一行访问日志做请求侧 Webshell 打分。命中返回 dict（含 score/hits），否则返回 None。"""
    rec = parse_access_line(line)
    if not rec:
        return None
    raw = rec['target']
    if len(raw) > 8192:
        raw = raw[:8192]
    decoded = _url_decode_deep(raw, 2)
    probe = decoded.replace('+', ' ')
    score = 0
    hits = []
    for name, rx, w in ACCESS_COMPILED:
        if rx.search(probe):
            score += w
            hits.append(name)
    # 上传/附件目录里的脚本被访问，本身就是强信号（正常不会有人直接访问）
    low = rec['path'].lower()
    seg = low.rsplit('/', 1)[0].rstrip('/').rsplit('/', 1)[-1] if '/' in low else ''
    if seg in ('uploads', 'upload', 'attachment', 'attachments', 'files', 'public/uploads') or '/uploads/' in low or '/upload/' in low:
        if low.endswith(_SUSPICIOUS_SUFFIX):
            score += 4
            hits.append('req_upload_script_access')
    # 参数名/值里出现常见一句话特征（长 base64 值）
    if rec['query'] and re.search(r'(?:^|&)[^=&]{1,20}=[A-Za-z0-9+/=]{80,}', rec['query']):
        score += 3
        hits.append('req_long_param')
    if any(h in ('req_eval', 'req_system', 'req_shell_exec', 'req_php_wrapper', 'req_superglobal') for h in hits) and rec['method'] == 'POST':
        score += 2
        hits.append('req_post_combo')
    if score <= 0:
        return None
    rec['score'] = score
    rec['hits'] = hits
    return rec


def detect_access_logs(explicit=None):
    """自动探测常见访问日志位置；explicit 为逗号/换行分隔的路径时优先采用。"""
    out = []
    if explicit:
        for p in re.split(r'[\s,;]+', str(explicit).strip()):
            if p and os.path.isfile(p) and p not in out:
                out.append(p)
        if out:
            return out
    cands = []
    for root in ('/www/wwwlogs', '/var/log/nginx', '/var/log/httpd', '/www/server/apache/logs',
                 '/www/server/nginx/logs'):
        if not os.path.isdir(root):
            continue
        try:
            for fn in sorted(os.listdir(root)):
                if fn.endswith('.log'):
                    cands.append(os.path.join(root, fn))
        except OSError:
            continue
    for p in cands:
        if p not in out:
            out.append(p)
    return out


def review_access_hit(con, hit, _path_sha=None):
    """把一条请求侧命中落库，返回新增后的 access_hits.id（重复行也返回 None）。"""
    key = (hit.get('ip'), hit.get('path'), hit.get('score'))
    row = con.execute('select id from access_hits where ip=? and path=? and score=? and ts>=?',
                      (key[0], key[1], key[2], int(time.time()) - 60)).fetchone()
    if row is not None:
        return None
    cur = con.execute('insert into access_hits(ts, ip, method, path, score, rules, line) values(?,?,?,?,?,?,?)',
                      (int(time.time()), hit.get('ip') or '', hit.get('method') or '', hit.get('path') or '',
                       int(hit.get('score') or 0), ','.join(hit.get('hits') or [])[:500],
                       (hit.get('target') or '')[:500]))
    con.commit()
    return cur.lastrowid


# ---------------------------------------------------------------------------
# 目录 / 配置 / 数据库初始化
# ---------------------------------------------------------------------------

def _ensure_dirs():
    for d in (DATA_DIR, VAULT_DIR, QUARANTINE_DIR, LOG_DIR, RUN_DIR):
        if not os.path.isdir(d):
            os.makedirs(d, exist_ok=True)


def default_config():
    return {
        'mode': 'restore',              # monitor=仅告警  restore=自动从备份恢复
        'scan_interval': 1800,          # 守护进程定时全量扫描间隔（秒）
        'debounce': 0.5,                # inotify 事件去抖（秒）
        'hash_max_size': 20 * 1024 * 1024,   # 超过该大小的文件不做完整性基线
        'vault_max_size': 5 * 1024 * 1024,   # 超过该大小的文件不保存还原副本
        'max_content_scan': 256 * 1024,      # Webshell 检测读取的最大字节数
        'webshell_threshold': 6,             # Webshell 命中权重阈值
        'min_alert_interval': 60,            # 同一路径同一动作的告警去重窗口（秒）
        'auto_remove_new': False,            # 是否自动隔离新增文件
        'auto_lock_on_tamper': False,        # 恢复后是否自动 chattr +i 锁定
        'webshell_auto_quarantine': False,   # 发现 Webshell 是否自动隔离
        'notify_enabled': False,
        'notify_type': 'generic',            # generic | wecom | dingtalk | feishu
        'notify_url': '',
        'max_watch_dirs': 20000,
        'watchdog_auto_restart': True,       # 看门狗发现守护进程停止/失联时自动拉起
        'heartbeat_stale': 90,               # 心跳超过该秒数未更新判定为失联
        'anchor_path': '',                   # 外部锚点文件（异盘/网络盘），留空只写数据目录内锚点
        'anchor_sink': '',                   # 锚点外送 HTTP(S) 地址（远端日志平台，抵御本机证据被清）
        'anchor_sink_interval': 60,          # 锚点外送最小间隔（秒）
        'audit_rolling_rows': 50000,         # 滚动全量校验每轮重算的最大行数（默认一轮覆盖 5 万条）
        'audit_rolling_interval': 3,         # 滚动校验间隔（秒）；在线行数 <= 行数时每轮全表重算，检出延迟约等于该值
        'audit_archive_rows': 100000,        # 在线审计记录超过该行数时自动归档，0 关闭
        'audit_archive_batch': 40000,        # 单次归档最多打包的行数
        # --- v1.3 三级能力 ---
        'fanotify_enabled': True,            # 启用 fanotify 预拦截 + 事件自带 pid 溯源（不可用时自动降级 inotify）
        'defend_enabled': True,              # 启用预拦截（权限事件返回 DENY）
        'defend_allow_uids': '0',            # 预拦截放行的 uid 列表（逗号分隔，默认放行 root 避免自锁）
        'defend_allow_pids': '',             # 预拦截放行的 pid 列表（逗号分隔，调试/应急用）
        'access_log_enabled': False,         # 启用请求侧 Webshell 检测（解析访问日志）
        'access_log_paths': '',              # 访问日志路径（逗号或换行分隔），留空时不解析；可一键自动探测
        'access_log_interval': 5,            # 访问日志轮询间隔（秒）
        'access_log_threshold': 6,           # 请求侧打分阈值
        'access_log_auto_quarantine': False,  # 请求侧命中后联动隔离对应脚本
        'agg_window': 300,                   # 告警聚合窗口（秒），同一动作同一目录在该窗口内合并通知；0 关闭聚合
        'agg_digest_interval': 300,          # 聚合摘要推送间隔（秒）
        # --- v1.4 可选增强引擎（缺库自动降级，不影响主链路） ---
        'yara_enabled': True,                # 启用 YARA 规则引擎（需 yara-python，未安装时自动跳过）
        'fast_hash_enabled': True,           # 启用 blake3/xxhash 快速指纹（未安装时自动回退 sha256）
    }


def _read_json_file(path):
    try:
        with open(path, 'r', encoding='utf-8') as f:
            v = json.load(f)
        return v if isinstance(v, dict) else None
    except Exception:
        return None


def _audit_table_rows():
    """快速读取审计表行数（表不存在 / 库不存在都返回 0），用于判断旧版本升级迁移。"""
    if not os.path.exists(DB_PATH):
        return 0
    try:
        c = sqlite3.connect('file:%s?mode=ro' % DB_PATH, uri=True, timeout=5)
        try:
            row = c.execute('select count(*) from audit_log').fetchone()
            return int(row[0]) if row else 0
        finally:
            c.close()
    except Exception:
        return 0


def _config_mac_for(key, data):
    return hmac_sign(key, 'cfg:' + canonical(data))


def _check_sig_for(key, data):
    sig = _read_json_file(CONFIG_SIG_PATH)
    if sig is None:
        return False
    try:
        return hmac.compare_digest(str(sig.get('mac') or ''), _config_mac_for(key, data))
    except Exception:
        return False


def config_sig_state():
    """校验当前 config.json 与 config.sig 是否匹配（只读，不加载）。"""
    key = read_key()
    data = _read_json_file(CONFIG_PATH)
    if data is None:
        return {'ok': False, 'state': 'no_config', 'msg': '配置文件不存在或不是合法 JSON'}
    if key is None:
        return {'ok': False, 'state': 'key_missing', 'msg': 'HMAC 密钥缺失，无法校验配置签名'}
    sig = _read_json_file(CONFIG_SIG_PATH)
    if sig is None:
        # 审计链为空说明是从旧版本升级，尚未签名；否则视为签名文件被删除
        if _audit_table_rows() == 0:
            return {'ok': False, 'state': 'legacy', 'msg': '配置尚未签名（旧版本升级，将在加载时自动签名）'}
        return {'ok': False, 'state': 'bad', 'msg': '配置签名文件缺失（可能被删除）'}
    if _check_sig_for(key, data):
        return {'ok': True, 'state': 'ok', 'msg': '配置签名校验通过'}
    return {'ok': False, 'state': 'bad', 'msg': '配置签名不匹配（config.json 被修改）'}


def load_config():
    """加载配置并校验签名。签名不符时回退到签名备份/默认值，并记录 LAST_CONFIG_STATE 供告警。"""
    global LAST_CONFIG_STATE
    cfg = default_config()
    if not os.path.exists(CONFIG_PATH):
        save_config(cfg)
        LAST_CONFIG_STATE = {'state': 'no_config', 'msg': '初始化默认配置'}
        return cfg
    data = _read_json_file(CONFIG_PATH)
    key = read_key()
    sig = _read_json_file(CONFIG_SIG_PATH)
    if data is None:
        LAST_CONFIG_STATE = {'state': 'unreadable', 'msg': '配置文件损坏或非合法 JSON'}
        return _apply_config_backup_or_defaults(cfg, key)
    if key is None:
        LAST_CONFIG_STATE = {'state': 'key_missing', 'msg': 'HMAC 密钥缺失，配置无法验签，已回退到备份'}
        return _apply_config_backup_or_defaults(default_config(), None, old_data=data)
    if sig is None:
        if _audit_table_rows() == 0:
            # 旧版本升级：补签名并落备份
            for k, v in data.items():
                cfg[k] = v
            save_config(cfg)
            LAST_CONFIG_STATE = {'state': 'legacy', 'msg': '旧版本配置已自动补签名'}
            return cfg
        LAST_CONFIG_STATE = {'state': 'bad', 'msg': '配置签名文件缺失（可能被删除）'}
        return _apply_config_backup_or_defaults(cfg, key, old_data=data)
    if _check_sig_for(key, data):
        for k, v in data.items():
            cfg[k] = v
        LAST_CONFIG_STATE = {'state': 'ok', 'msg': ''}
        return cfg
    LAST_CONFIG_STATE = {'state': 'bad', 'msg': 'config.json 与签名不匹配（配置被篡改）'}
    return _apply_config_backup_or_defaults(cfg, key, old_data=data)


def _apply_config_backup_or_defaults(cfg, key, old_data=None):
    """从签名备份恢复配置；备份也不可用时用默认值。已损坏的配置文件另存 .tampered 留证。"""
    global LAST_CONFIG_STATE
    # 先把被改动的配置文件另存留证（覆盖旧证据为最新一次）
    try:
        if os.path.exists(CONFIG_PATH):
            shutil.copyfile(CONFIG_PATH, CONFIG_PATH + '.tampered')
            os.chmod(CONFIG_PATH + '.tampered', 0o600)
    except Exception:
        pass
    bak = _read_json_file(CONFIG_BAK_PATH)
    if bak is not None and key is not None and _check_sig_for(key, bak):
        for k, v in bak.items():
            cfg[k] = v
        msg = LAST_CONFIG_STATE.get('msg', '') + '；已从签名备份恢复'
        # 把恢复结果写回磁盘并重新签名，避免每次加载都重复告警 / 恢复
        try:
            save_config(cfg)
        except Exception:
            pass
        LAST_CONFIG_STATE = {'state': 'recovered', 'msg': msg}
        return cfg
    if old_data is not None and key is None:
        # 密钥都丢了，无法验签；不信任磁盘配置，直接用默认值
        pass
    return cfg


def save_config(cfg):
    global LAST_CONFIG_STATE
    _ensure_dirs()
    key = ensure_key(True)
    if key is None:
        key = read_key()
    for path in (CONFIG_BAK_PATH,):
        tmp_bak = path + '.tmp.%d' % os.getpid()
        with open(tmp_bak, 'w', encoding='utf-8') as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
        os.replace(tmp_bak, path)
    tmp = CONFIG_PATH + '.tmp.%d' % os.getpid()
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    os.replace(tmp, CONFIG_PATH)
    if key:
        sig = {'v': 1, 'mac': _config_mac_for(key, cfg), 'ts': int(time.time())}
        tmp_sig = CONFIG_SIG_PATH + '.tmp.%d' % os.getpid()
        with open(tmp_sig, 'w', encoding='utf-8') as f:
            json.dump(sig, f)
        os.replace(tmp_sig, CONFIG_SIG_PATH)
        try:
            os.chmod(CONFIG_SIG_PATH, 0o600)
        except OSError:
            pass
    LAST_CONFIG_STATE = {'state': 'ok', 'msg': ''}


def get_db():
    _ensure_dirs()
    con = sqlite3.connect(DB_PATH, timeout=30)
    con.row_factory = sqlite3.Row
    con.execute('PRAGMA journal_mode=WAL')
    con.execute('PRAGMA synchronous=NORMAL')
    con.execute('PRAGMA busy_timeout=30000')
    return con


SCHEMA = """
CREATE TABLE IF NOT EXISTS baseline(
  path TEXT PRIMARY KEY,
  sha256 TEXT NOT NULL,
  size INTEGER NOT NULL DEFAULT 0,
  mode INTEGER NOT NULL DEFAULT 0,
  mtime_ns INTEGER NOT NULL DEFAULT 0,
  uid INTEGER NOT NULL DEFAULT 0,
  gid INTEGER NOT NULL DEFAULT 0,
  inode INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS dirs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  path TEXT UNIQUE NOT NULL,
  recursive INTEGER NOT NULL DEFAULT 1,
  enabled INTEGER NOT NULL DEFAULT 1,
  added_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS excludes(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  pattern TEXT UNIQUE NOT NULL,
  note TEXT DEFAULT '',
  added_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS alerts(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL DEFAULT 0,
  path TEXT NOT NULL,
  action TEXT NOT NULL,
  level TEXT NOT NULL DEFAULT 'high',
  detail TEXT DEFAULT '',
  source TEXT DEFAULT 'scan',
  handled INTEGER NOT NULL DEFAULT 0,
  handled_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_alerts_path ON alerts(path);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
CREATE TABLE IF NOT EXISTS locks(
  path TEXT PRIMARY KEY,
  locked_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS webshells(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL DEFAULT 0,
  path TEXT NOT NULL,
  sha256 TEXT DEFAULT '',
  score INTEGER NOT NULL DEFAULT 0,
  rules TEXT DEFAULT '',
  handled INTEGER NOT NULL DEFAULT 0,
  quarantined INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS quarantine(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL DEFAULT 0,
  orig_path TEXT NOT NULL,
  qpath TEXT NOT NULL,
  sha256 TEXT DEFAULT '',
  size INTEGER NOT NULL DEFAULT 0,
  reason TEXT DEFAULT '',
  restored INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS tasks(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT DEFAULT '',
  status TEXT DEFAULT 'queued',
  started_at INTEGER NOT NULL DEFAULT 0,
  finished_at INTEGER NOT NULL DEFAULT 0,
  result TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS meta(
  k TEXT PRIMARY KEY,
  v TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL DEFAULT 0,
  event TEXT NOT NULL DEFAULT '',
  path TEXT DEFAULT '',
  detail TEXT DEFAULT '',
  source TEXT DEFAULT '',
  prev TEXT NOT NULL DEFAULT '',
  mac TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);
CREATE INDEX IF NOT EXISTS idx_audit_event ON audit_log(event);
CREATE TABLE IF NOT EXISTS audit_segments(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  first_id INTEGER NOT NULL DEFAULT 0,
  last_id INTEGER NOT NULL DEFAULT 0,
  rows INTEGER NOT NULL DEFAULT 0,
  first_prev TEXT NOT NULL DEFAULT '',
  last_mac TEXT NOT NULL DEFAULT '',
  file TEXT NOT NULL DEFAULT '',
  sha256 TEXT NOT NULL DEFAULT '',
  sig TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS defend_rules(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  pattern TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'open',
  enabled INTEGER NOT NULL DEFAULT 1,
  note TEXT DEFAULT '',
  source TEXT DEFAULT 'manual',
  created_at INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_defend_uniq ON defend_rules(pattern, kind);
CREATE TABLE IF NOT EXISTS allow_windows(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  pattern TEXT NOT NULL,
  note TEXT DEFAULT '',
  created_at INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER NOT NULL DEFAULT 0,
  hits INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_allow_win ON allow_windows(pattern);
CREATE TABLE IF NOT EXISTS learn_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL DEFAULT 0,
  path TEXT NOT NULL,
  action TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_learn_ts ON learn_events(ts);
CREATE TABLE IF NOT EXISTS alert_agg(
  k TEXT PRIMARY KEY,
  action TEXT NOT NULL DEFAULT '',
  sample TEXT NOT NULL DEFAULT '',
  count INTEGER NOT NULL DEFAULT 0,
  first_ts INTEGER NOT NULL DEFAULT 0,
  last_ts INTEGER NOT NULL DEFAULT 0,
  notified_at INTEGER NOT NULL DEFAULT 0,
  digested_count INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS access_hits(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL DEFAULT 0,
  ip TEXT DEFAULT '',
  method TEXT DEFAULT '',
  path TEXT DEFAULT '',
  score INTEGER NOT NULL DEFAULT 0,
  rules TEXT DEFAULT '',
  line TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_access_ts ON access_hits(ts);
"""


def init_db():
    con = get_db()
    con.executescript(SCHEMA)
    con.commit()
    con.close()


def _ensure_columns(con, table, cols):
    """幂等补列：旧库升级时新增列，已存在则跳过。"""
    try:
        have = {r['name'] for r in con.execute('pragma table_info(%s)' % table).fetchall()}
    except Exception:
        return
    for name, decl in cols.items():
        if name in have:
            continue
        try:
            con.execute('alter table %s add column %s %s' % (table, name, decl))
        except Exception:
            pass
    try:
        con.commit()
    except Exception:
        pass


def _rules_sign_file(con=None):
    """把当前规则文件的 SHA256 与 HMAC 落 meta，作为规则文件的完整性锚点。"""
    own = con is None
    if own:
        con = get_db()
    try:
        sha = _rules_file_sha()
        key = read_key()
        set_meta(con, 'ws_rules_sha', sha)
        set_meta(con, 'ws_rules_sig', hmac_sign(key, 'rules:' + sha) if key else '')
        return sha
    finally:
        if own:
            con.close()


def _yara_sign_file(con=None):
    """把当前 YARA 规则文件 SHA256 与 HMAC 落 meta（坏文件不签名，留待人工处理）。"""
    own = con is None
    if own:
        con = get_db()
    try:
        sha = _yara_file_sha()
        if not sha:
            return ''
        key = read_key()
        set_meta(con, 'yara_rules_sha', sha)
        set_meta(con, 'yara_rules_sig', hmac_sign(key, 'yara:' + sha) if key else '')
        set_meta(con, 'yara_rules_updated', time.strftime('%Y-%m-%d %H:%M:%S'))
        return sha
    finally:
        if own:
            con.close()


def get_meta(con, key, default=''):
    try:
        row = con.execute('select v from meta where k=?', (key,)).fetchone()
        if row is not None and row['v'] is not None:
            return row['v']
    except Exception:
        pass
    return default


def set_meta(con, key, value):
    con.execute('insert or replace into meta(k, v) values(?, ?)', (key, str(value)))
    con.commit()


def ensure_env():
    """创建数据目录、数据库、默认配置、默认保护目录与白名单（只播种一次）。"""
    _ensure_dirs()
    init_db()
    cfg = load_config()  # noqa: F841  确保首次写入默认配置
    con = get_db()
    try:
        seeded = con.execute("select v from meta where k='seeded'").fetchone()
        if not seeded:
            now = int(time.time())
            for p in DEFAULT_DIRS:
                con.execute('insert or ignore into dirs(path, recursive, enabled, added_at) values(?, 1, 1, ?)', (p, now))
            for pat in DEFAULT_EXCLUDES:
                con.execute('insert or ignore into excludes(pattern, note, added_at) values(?, ?, ?)', (pat, 'default', now))
            con.execute("insert or replace into meta(k, v) values('seeded', ?)", (str(now),))
            con.execute("insert or replace into meta(k, v) values('baseline_at', '0')")
            con.commit()
        # 只在没有任何审计记录时补齐密钥，避免密钥被删后被自动重新生成而掩盖篡改
        if read_key() is None:
            rows = con.execute('select count(*) c from audit_log').fetchone()['c']
            if rows == 0:
                ensure_key(True)
        # 老库升级：为 audit_log 初始化链头 meta
        head = con.execute('select id, mac from audit_log order by id desc limit 1').fetchone()
        if head is not None and not get_meta(con, 'audit_head_id', ''):
            con.execute("insert or replace into meta(k, v) values('audit_head_id', ?)", (str(head['id']),))
            con.execute("insert or replace into meta(k, v) values('audit_head_mac', ?)", (head['mac'] or '',))
            con.commit()
        # v1.2 滚动校验提速：仍为旧默认值 2000 行的安装一次性迁移到 50000 行 / 3 秒一轮
        if not get_meta(con, 'rolling_default_v2', ''):
            cur_cfg = load_config()
            changed = False
            try:
                old_rows = int(cur_cfg.get('audit_rolling_rows', 0) or 0)
            except Exception:
                old_rows = 0
            if old_rows == 2000 or old_rows <= 0:
                cur_cfg['audit_rolling_rows'] = 50000
                changed = True
            if not cur_cfg.get('audit_rolling_interval'):
                cur_cfg['audit_rolling_interval'] = 3
                changed = True
            if changed:
                try:
                    save_config(cur_cfg)
                except Exception:
                    pass
            con.execute("insert or replace into meta(k, v) values('rolling_default_v2', ?)", (str(int(time.time())),))
            con.commit()
        # v1.3：告警表补进程溯源列（旧库 ALTER，新增库直接建好）
        _ensure_columns(con, 'alerts', {
            'pid': 'INTEGER NOT NULL DEFAULT 0',
            'uid': 'INTEGER NOT NULL DEFAULT -1',
            'exe': "TEXT NOT NULL DEFAULT ''",
            'cmd': "TEXT NOT NULL DEFAULT ''",
        })
        # v1.3：播种默认预拦截规则、落盘默认外置 Webshell 规则文件
        try:
            seed_defend_rules(con)
        except Exception:
            pass
        if not os.path.isfile(WS_RULES_FILE):
            try:
                os.makedirs(RULES_DIR, exist_ok=True)
                defs = [{'name': n, 'pattern': p, 'weight': w, 'flags': 'is'} for (n, p, w) in builtin_ws_defs()]
                payload = {'version': 'builtin', 'updated': time.strftime('%Y-%m-%d %H:%M:%S'),
                           'note': '内置默认 Webshell 规则，可通过面板规则管理或 tg_ctl rules-update 热更新',
                           'rules': defs}
                with open(WS_RULES_FILE, 'w', encoding='utf-8') as f:
                    f.write(json.dumps(payload, ensure_ascii=False, indent=2) + '\n')
                _rules_sign_file(con)
            except Exception:
                pass
        elif not get_meta(con, 'ws_rules_sig', ''):
            # 已有规则文件但缺签名锚点（升级或手工放入）：补签一次
            try:
                _rules_sign_file(con)
            except Exception:
                pass
        # v1.4：基线表补快速指纹列（blake3/xxhash 预筛，缺失依赖时保持为空）
        _ensure_columns(con, 'baseline', {'fp': "TEXT NOT NULL DEFAULT ''"})
        # v1.4：落盘默认 YARA 规则文件并补签
        try:
            if not os.path.isfile(YARA_RULES_FILE):
                os.makedirs(YARA_DIR, exist_ok=True)
                with open(YARA_RULES_FILE, 'w', encoding='utf-8', newline='\n') as f:
                    f.write(BUILTIN_YARA_RULES)
                _yara_sign_file(con)
            elif not get_meta(con, 'yara_rules_sig', ''):
                _yara_sign_file(con)
        except Exception:
            pass
    finally:
        con.close()
    try:
        os.chmod(DATA_DIR, 0o700)
    except OSError:
        pass


# ---------------------------------------------------------------------------
# 自保护：HMAC 密钥 / 配置签名 / 审计链 / 锚点 / 自检清单 / 心跳
# ---------------------------------------------------------------------------

def key_path():
    """密钥路径优先级：环境变量 TG_HMAC_KEY_FILE → key_location 指向的外部路径 → 数据目录默认路径。"""
    p = os.environ.get('TG_HMAC_KEY_FILE')
    if p:
        return p
    try:
        if os.path.isfile(KEY_LOCATION_PATH):
            with open(KEY_LOCATION_PATH, 'r', encoding='utf-8') as f:
                q = (f.read() or '').strip()
            if q and os.path.isabs(q):
                return q
    except Exception:
        pass
    return KEY_PATH


def key_fingerprint(key=None):
    """密钥指纹（不可逆，用于锚点/状态展示与识别密钥是否被更换）。"""
    key = key or read_key()
    if not key:
        return ''
    return hashlib.sha256(key.encode('utf-8')).hexdigest()[:16]


def key_external():
    """密钥是否已迁出数据目录（异盘 / 独立分区 / 只读挂载）。"""
    try:
        return os.path.normpath(key_path()) != os.path.normpath(KEY_PATH)
    except Exception:
        return False


def move_key(new_path):
    """把 HMAC 密钥迁移到数据目录之外的路径：复制 → 回读校验 → 写 key_location → 删除旧文件。"""
    new_path = os.path.normpath(str(new_path or '').strip())
    if not new_path or not os.path.isabs(new_path):
        return False, '新密钥路径必须为绝对路径'
    old = key_path()
    if os.path.normpath(old) == new_path:
        return False, '密钥已在该路径，无需迁移'
    k = read_key()
    if not k:
        return False, '当前密钥不存在或格式异常，无法迁移'
    if os.path.exists(new_path):
        try:
            with open(new_path, 'r', encoding='utf-8') as f:
                cur = (f.read() or '').strip()
        except Exception as e:
            return False, '目标路径不可读: %s' % e
        if cur != k:
            return False, '目标路径已存在内容不同的密钥，拒绝覆盖'
    try:
        d = os.path.dirname(new_path)
        if d and not os.path.isdir(d):
            os.makedirs(d, exist_ok=True)
        _atomic_write(new_path, k + '\n', 0o600)
        with open(new_path, 'r', encoding='utf-8') as f:
            if (f.read() or '').strip() != k:
                return False, '写入目标路径后回读校验不一致，已中止（原密钥保留）'
    except Exception as e:
        return False, '写入目标密钥失败: %s' % e
    try:
        _atomic_write(KEY_LOCATION_PATH, new_path + '\n', 0o600)
    except Exception as e:
        return False, '写入 key_location 失败: %s' % e
    try:
        if os.path.exists(old):
            os.unlink(old)
    except Exception:
        pass
    return True, {'old': old, 'new': new_path, 'keyfp': key_fingerprint(k)}


def _atomic_write(path, text, mode=0o600):
    d = os.path.dirname(path)
    if d and not os.path.isdir(d):
        os.makedirs(d, exist_ok=True)
    tmp = '%s.tmp.%d.%d' % (path, os.getpid(), threading.get_ident())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.write(fd, text.encode('utf-8'))
    finally:
        os.close(fd)
    os.replace(tmp, path)
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def ensure_key(create=True):
    """读取 HMAC 密钥；不存在时仅在 create=True 且调用方确认安全的前提下生成。"""
    p = key_path()
    if os.path.exists(p):
        try:
            with open(p, 'r', encoding='utf-8') as f:
                k = (f.read() or '').strip()
            if len(k) >= 32:
                return k
        except Exception:
            pass
        if not create:
            return None
    if not create:
        return None
    _ensure_dirs()
    k = binascii.hexlify(os.urandom(32)).decode('ascii')
    _atomic_write(p, k + '\n', 0o600)
    return k


def read_key():
    """只读密钥，不存在时返回 None（绝不自动重建，避免掩盖密钥被删）。"""
    return ensure_key(False)


def key_status():
    p = key_path()
    out = {'ok': False, 'path': p, 'msg': '', 'perm_ok': True, 'external': key_external(), 'fingerprint': ''}
    if not os.path.exists(p):
        out['msg'] = '密钥文件缺失（审计链无法校验）'
        return out
    try:
        with open(p, 'r', encoding='utf-8') as f:
            k = (f.read() or '').strip()
    except Exception as e:
        out['msg'] = '密钥读取失败: %s' % e
        return out
    if len(k) != 64 or any(c not in '0123456789abcdef' for c in k.lower()):
        out['msg'] = '密钥文件格式异常（长度或字符集不符）'
        return out
    out['fingerprint'] = key_fingerprint(k)
    if os.name == 'posix':
        try:
            st = os.stat(p)
            mode = stat.S_IMODE(st.st_mode)
            perm_ok = (mode & 0o077) == 0
            if hasattr(os, 'geteuid') and os.geteuid() == 0 and st.st_uid != 0:
                perm_ok = False
            out['perm_ok'] = perm_ok
            if not perm_ok:
                out['msg'] = '密钥文件权限过宽（应为 0600 且属主 root）'
                return out
        except OSError as e:
            out['msg'] = '密钥文件 stat 失败: %s' % e
            return out
    out['ok'] = True
    out['msg'] = '正常'
    return out


def canonical(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(',', ':'))


def hmac_sign(key, text):
    return hmac.new(key.encode('utf-8'), text.encode('utf-8'), hashlib.sha256).hexdigest()


def audit_append(con, event, path='', detail='', source='', ts=None, key=None):
    """向 HMAC 审计链追加一条记录，返回 (ok, id, mac)。链尾同时写入锚点文件。"""
    own = con is None
    if own:
        try:
            con = get_db()
        except Exception:
            return False, 0, ''
    try:
        if key is None:
            key = read_key()
        if not key:
            return False, 0, ''
        now = int(ts if ts is not None else time.time())
        event = event or ''
        path = path or ''
        detail = (detail or '')[:AUDIT_MAX_DETAIL]
        source = source or ''
        try:
            if not con.in_transaction:
                con.execute('BEGIN IMMEDIATE')
        except Exception:
            pass
        row = con.execute('select id, mac from audit_log order by id desc limit 1').fetchone()
        prev = ((row['mac'] if row is not None else '') or AUDIT_GENESIS)
        cur = con.execute(
            'insert into audit_log(ts, event, path, detail, source, prev, mac) values(?,?,?,?,?,?,?)',
            (now, event, path, detail, source, prev, ''))
        rid = cur.lastrowid
        payload = canonical([prev, rid, now, event, path, detail, source])
        mac = hmac_sign(key, 'audit:' + payload)
        con.execute('update audit_log set mac=? where id=?', (mac, rid))
        con.execute("insert or replace into meta(k, v) values('audit_head_id', ?)", (str(rid),))
        con.execute("insert or replace into meta(k, v) values('audit_head_mac', ?)", (mac,))
        con.commit()
    except Exception:
        try:
            con.rollback()
        except Exception:
            pass
        return False, 0, ''
    finally:
        if own:
            try:
                con.close()
            except Exception:
                pass
    _anchor_append(now, rid, mac, key)
    return True, rid, mac


def _anchor_ext_path():
    """外部锚点路径：从原始 config.json 读取，避免触发 load_config 造成递归。"""
    try:
        data = _read_json_file(CONFIG_PATH) or {}
        p = str(data.get('anchor_path') or '').strip()
    except Exception:
        p = ''
    if not p or not p.startswith('/'):
        return ''
    if os.path.normpath(p) == os.path.normpath(ANCHOR_PATH):
        return ''
    return p


def _anchor_append(ts, rid, mac, key):
    line = '%d\t%d\t%s\t%s\n' % (ts, rid, mac, hmac_sign(key, 'anchor:%d:%s' % (rid, mac)))
    data = line.encode('utf-8')
    paths = [ANCHOR_PATH]
    ext = _anchor_ext_path()
    if ext:
        paths.append(ext)
    for p in paths:
        try:
            if p == ANCHOR_PATH and os.path.exists(p) and os.path.getsize(p) > ANCHOR_MAX_BYTES:
                continue
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, data)
            finally:
                os.close(fd)
        except Exception:
            pass


def read_anchor(key=None):
    out = {'present': False, 'ok': None, 'id': 0, 'mac': '', 'reason': ''}
    if not os.path.exists(ANCHOR_PATH):
        return out
    key = key or read_key()
    try:
        with open(ANCHOR_PATH, 'rb') as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - 4096))
            raw = f.read().decode('utf-8', 'ignore')
        lines = [ln for ln in raw.splitlines() if ln.strip()]
        if not lines:
            out.update(present=True, ok=False, reason='锚点文件为空')
            return out
        parts = lines[-1].split('\t')
        if len(parts) != 4:
            out.update(present=True, ok=False, reason='锚点文件末行格式异常')
            return out
        out['present'] = True
        out['id'] = int(parts[1])
        out['mac'] = parts[2]
        if not key:
            out.update(ok=False, reason='密钥缺失，无法校验锚点')
            return out
        exp = hmac_sign(key, 'anchor:%d:%s' % (out['id'], out['mac']))
        if not hmac.compare_digest(exp, parts[3]):
            out.update(ok=False, reason='锚点文件签名校验失败（锚点被篡改）')
        else:
            out['ok'] = True
        return out
    except Exception as e:
        out.update(present=True, ok=False, reason='锚点文件读取失败: %s' % e)
        return out


def _set_metas(con, d):
    for k, v in d.items():
        con.execute('insert or replace into meta(k, v) values(?, ?)', (k, str(v)))
    con.commit()


# ---- 滚动全量校验（修复「中间记录改写只有手动全量才能发现」） -----------------

def _vstate_default():
    return {'cursor': 0, 'cycle': 0, 'full_at': 0, 'checked': 0}


def _vstate_sig(key, st):
    return hmac_sign(key, 'vstate:' + canonical(st))


def _vstate_read(con, key):
    """读取滚动校验状态并验签。返回 (state, ok, msg)；ok=False 表示状态被改或被删。"""
    raw = get_meta(con, VSTATE_KEY, '')
    if not raw:
        return _vstate_default(), True, ''
    try:
        st = json.loads(raw)
        if not isinstance(st, dict):
            raise ValueError('not dict')
        st = {'cursor': int(st.get('cursor') or 0), 'cycle': int(st.get('cycle') or 0),
              'full_at': int(st.get('full_at') or 0), 'checked': int(st.get('checked') or 0)}
    except Exception:
        return _vstate_default(), False, '滚动校验状态损坏'
    if not key:
        return _vstate_default(), False, 'HMAC 密钥缺失，无法校验滚动校验状态'
    sig = get_meta(con, VSTATE_SIG_KEY, '')
    if not hmac.compare_digest(_vstate_sig(key, st), sig or ''):
        return _vstate_default(), False, '滚动校验状态签名不符（游标被改写或密钥不一致）'
    return st, True, ''


def _vstate_save(con, key, st):
    _set_metas(con, {VSTATE_KEY: canonical(st), VSTATE_SIG_KEY: _vstate_sig(key, st)})


def _archive_prefix(con, key=None):
    """已归档前缀（最后一个归档段的 id 与 mac）及其签名。返回 (id, mac, ok, msg)。"""
    raw = get_meta(con, APREFIX_KEY, '')
    if not raw:
        return 0, '', True, ''
    try:
        doc = json.loads(raw)
        rid = int(doc.get('id') or 0)
        mac = str(doc.get('mac') or '')
    except Exception:
        return 0, '', False, '归档前缀元数据损坏'
    if not key:
        return rid, mac, False, 'HMAC 密钥缺失，无法校验归档前缀'
    sig = get_meta(con, APREFIX_SIG_KEY, '')
    if not hmac.compare_digest(hmac_sign(key, 'aprefix:%d:%s' % (rid, mac)), sig or ''):
        return rid, mac, False, '归档前缀签名不符（归档信息被篡改）'
    return rid, mac, True, ''


def audit_rolling_verify(con=None, key=None, window=None, cfg=None):
    """滚动全量校验：每轮最多逐行重算 window 条，游标循环推进。

    与只查尾部的 audit_tail_ok 互补：尾校验只能发现尾部断裂，中间某条「只改内容不重算 mac」
    必须逐行重算才能发现。滚动校验保证每条在线记录在有界周期（行数 / window 轮）内被重算一次，
    游标状态带 HMAC 签名，改写游标跳过行会被识别并强制从头重算。
    """
    own = con is None
    if own:
        try:
            con = get_db()
        except Exception as e:
            return {'ok': False, 'reason': '数据库不可用: %s' % e, 'bad_id': 0, 'checked': 0,
                    'cursor': 0, 'head_id': 0, 'cycle': 0, 'full_at': 0}
    try:
        key = key or read_key()
        if not key:
            return {'ok': False, 'reason': 'HMAC 密钥缺失', 'bad_id': 0, 'checked': 0,
                    'cursor': 0, 'head_id': 0, 'cycle': 0, 'full_at': 0}
        if window is None:
            try:
                window = int((cfg or {}).get('audit_rolling_rows', 50000) or 50000)
            except Exception:
                window = 50000
        window = max(1, min(int(window), 1000000))
        st, state_ok, state_msg = _vstate_read(con, key)
        state_tampered = not state_ok
        if state_tampered:
            st = _vstate_default()
        last = con.execute('select id from audit_log order by id desc limit 1').fetchone()
        head_id = int(last['id']) if last is not None else 0
        out = {'ok': True, 'reason': '', 'bad_id': 0, 'checked': 0, 'cursor': 0, 'head_id': head_id,
               'cycle': int(st.get('cycle') or 0), 'full_at': int(st.get('full_at') or 0),
               'state_tampered': state_tampered}
        if head_id == 0:
            st['cursor'] = 0
            _vstate_save(con, key, st)
            if state_tampered:
                out.update(ok=False, reason='滚动校验状态异常：%s' % state_msg)
            return out
        cur = int(st.get('cursor') or 0)
        if cur >= head_id:
            cur = 0
        prev_mac = None
        if cur > 0:
            pr = con.execute('select mac from audit_log where id=?', (cur,)).fetchone()
            if pr is None:
                cur = 0
                prev_mac = None
            else:
                prev_mac = pr['mac'] or ''
        if cur == 0:
            _pid, pmac, pok, pmsg = _archive_prefix(con, key)
            if not pok:
                out.update(ok=False, bad_id=_pid, reason=pmsg)
                return out
            prev_mac = pmac or AUDIT_GENESIS
        rows = con.execute(
            'select id, ts, event, path, detail, source, prev, mac from audit_log where id > ? order by id limit ?',
            (cur, window)).fetchall()
        checked = 0
        last_id = cur
        bad_id = 0
        bad_reason = ''
        for r in rows:
            if (r['prev'] or '') != prev_mac:
                bad_id, bad_reason = r['id'], 'prev 链接断裂（第 %d 条）' % r['id']
                break
            payload = canonical([prev_mac, r['id'], r['ts'], r['event'], r['path'] or '',
                                 r['detail'] or '', r['source'] or ''])
            if not hmac.compare_digest(hmac_sign(key, 'audit:' + payload), r['mac'] or ''):
                bad_id, bad_reason = r['id'], 'HMAC 校验失败（第 %d 条内容被修改）' % r['id']
                break
            prev_mac = r['mac'] or ''
            last_id = r['id']
            checked += 1
        if bad_id:
            out.update(ok=False, bad_id=bad_id, reason=bad_reason, checked=checked)
            return out
        out['checked'] = checked
        if rows and last_id >= head_id:
            st = {'cursor': 0, 'cycle': int(st.get('cycle') or 0) + 1, 'full_at': int(time.time()),
                  'checked': int(st.get('checked') or 0) + checked}
        else:
            st['cursor'] = last_id
            st['checked'] = int(st.get('checked') or 0) + checked
        _vstate_save(con, key, st)
        out.update(cursor=st['cursor'], cycle=st['cycle'], full_at=st['full_at'])
        if state_tampered:
            out.update(ok=False, reason='滚动校验状态异常：%s（已从链起点重新校验）' % state_msg)
        return out
    except Exception as e:
        return {'ok': False, 'reason': '滚动校验异常: %s' % e, 'bad_id': 0, 'checked': 0,
                'cursor': 0, 'head_id': 0, 'cycle': 0, 'full_at': 0}
    finally:
        if own:
            try:
                con.close()
            except Exception:
                pass


# ---- 审计归档（修复「审计表与锚点只增不减」） --------------------------------

def _anchor_compact(cut_id, cut_mac, key):
    """压缩锚点文件：只保留 id > cut_id 的行，并在首行写入压缩边界标记（格式与普通锚点一致，签名可校验）。"""
    marker = '%d\t%d\t%s\t%s\n' % (int(time.time()), cut_id, cut_mac,
                                   hmac_sign(key, 'anchor:%d:%s' % (cut_id, cut_mac)))
    paths = [ANCHOR_PATH]
    ext = _anchor_ext_path()
    if ext:
        paths.append(ext)
    for p in paths:
        try:
            keep = []
            if os.path.exists(p):
                with open(p, 'r', encoding='utf-8', errors='ignore') as f:
                    for ln in f:
                        ln = ln.rstrip('\n')
                        if not ln.strip():
                            continue
                        parts = ln.split('\t')
                        if len(parts) != 4:
                            continue
                        try:
                            rid = int(parts[1])
                        except ValueError:
                            continue
                        if rid > cut_id:
                            keep.append(ln)
            data = marker + ''.join(x + '\n' for x in keep)
            tmp = '%s.tmp.%d.%d' % (p, os.getpid(), threading.get_ident())
            with open(tmp, 'w', encoding='utf-8', newline='\n') as f:
                f.write(data)
            os.chmod(tmp, 0o600)
            os.replace(tmp, p)
        except Exception:
            pass


def audit_archive(force=False, max_rows=None, batch=None, con=None, key=None, cfg=None):
    """把最早的审计记录打包为带签名的 .jsonl.gz 归档段并从在线表移除，同时压缩锚点文件。

    归档段校验和与段签名写入 audit_segments 表，归档前缀（id+mac）带签名写入 meta，
    全量校验 verify_audit 会把归档段 + 在线表当作一条连续链重算。
    """
    own = con is None
    if own:
        try:
            con = get_db()
        except Exception as e:
            return {'ok': False, 'reason': '数据库不可用: %s' % e, 'archived': 0}
    try:
        key = key or read_key()
        if not key:
            return {'ok': False, 'reason': 'HMAC 密钥缺失', 'archived': 0}
        if cfg is None:
            try:
                cfg = load_config()
            except Exception:
                cfg = default_config()
        if max_rows is None:
            max_rows = int(cfg.get('audit_archive_rows', 100000) or 0)
        if batch is None:
            batch = int(cfg.get('audit_archive_batch', 40000) or 40000)
        batch = max(10, min(int(batch), 1000000))
        total = con.execute('select count(*) c from audit_log').fetchone()['c']
        if not force and (max_rows <= 0 or total <= max_rows):
            return {'ok': True, 'skipped': True, 'archived': 0, 'total': total, 'reason': '未达到归档阈值'}
        # 串行化：多个进程（守护 / 看门狗 / CLI）同时归档时只允许一个进入
        try:
            if not con.in_transaction:
                con.execute('BEGIN IMMEDIATE')
        except Exception:
            pass
        rows = con.execute(
            'select id, ts, event, path, detail, source, prev, mac from audit_log order by id limit ?',
            (batch,)).fetchall()
        if len(rows) >= total:
            rows = rows[:-1]  # 至少保留一条在线记录作为链尾
        if not rows:
            try:
                con.rollback()
            except Exception:
                pass
            return {'ok': True, 'skipped': True, 'archived': 0, 'total': total, 'reason': '记录过少，暂不归档'}
        pid, pmac, pok, pmsg = _archive_prefix(con, key)
        if not pok:
            try:
                con.rollback()
            except Exception:
                pass
            return {'ok': False, 'reason': pmsg, 'archived': 0}
        if (rows[0]['prev'] or '') != (pmac or AUDIT_GENESIS):
            try:
                con.rollback()
            except Exception:
                pass
            return {'ok': False, 'archived': 0,
                    'reason': '归档起点与已有归档前缀不连续（第 %d 条）' % rows[0]['id']}
        first_id = rows[0]['id']
        last_id = rows[-1]['id']
        first_prev = rows[0]['prev'] or ''
        last_mac = rows[-1]['mac'] or ''
        try:
            os.makedirs(AUDIT_ARCHIVE_DIR, exist_ok=True)
            fname = 'audit-%d-%d.jsonl.gz' % (first_id, last_id)
            fpath = os.path.join(AUDIT_ARCHIVE_DIR, fname)
            header = {'v': 1, 'first_id': first_id, 'last_id': last_id, 'first_prev': first_prev,
                      'last_mac': last_mac, 'rows': len(rows)}
            tmp = fpath + '.tmp.%d.%d' % (os.getpid(), threading.get_ident())
            with gzip.open(tmp, 'wt', encoding='utf-8', newline='\n') as f:
                f.write(json.dumps(header, ensure_ascii=False, sort_keys=True) + '\n')
                for r in rows:
                    f.write(json.dumps([r['id'], r['ts'], r['event'], r['path'] or '', r['detail'] or '',
                                        r['source'] or '', r['prev'] or '', r['mac'] or ''],
                                       ensure_ascii=False) + '\n')
            os.replace(tmp, fpath)
            try:
                os.chmod(fpath, 0o600)
            except OSError:
                pass
        except Exception as e:
            try:
                con.rollback()
            except Exception:
                pass
            return {'ok': False, 'reason': '写入归档段失败: %s' % e, 'archived': 0}
        sha = sha256_file(fpath) or ''
        sig = hmac_sign(key, 'seg:' + canonical([first_id, last_id, len(rows), first_prev, last_mac, fname, sha]))
        con.execute(
            'insert into audit_segments(first_id, last_id, rows, first_prev, last_mac, file, sha256, sig, created_at) '
            'values(?,?,?,?,?,?,?,?,?)',
            (first_id, last_id, len(rows), first_prev, last_mac, fname, sha, sig, int(time.time())))
        con.execute('delete from audit_log where id <= ?', (last_id,))
        con.execute('insert or replace into meta(k, v) values(?, ?)',
                    (APREFIX_KEY, canonical({'id': last_id, 'mac': last_mac})))
        con.execute('insert or replace into meta(k, v) values(?, ?)',
                    (APREFIX_SIG_KEY, hmac_sign(key, 'aprefix:%d:%s' % (last_id, last_mac))))
        old_arch = int(get_meta(con, ARCHIVED_ROWS_KEY, '0') or 0)
        con.execute('insert or replace into meta(k, v) values(?, ?)', (ARCHIVED_ROWS_KEY, str(old_arch + len(rows))))
        st, state_ok, _m = _vstate_read(con, key)
        if state_ok and int(st.get('cursor') or 0) <= last_id:
            st['cursor'] = 0
            con.execute('insert or replace into meta(k, v) values(?, ?)', (VSTATE_KEY, canonical(st)))
            con.execute('insert or replace into meta(k, v) values(?, ?)',
                        (VSTATE_SIG_KEY, _vstate_sig(key, st)))
        con.commit()
        _anchor_compact(last_id, last_mac, key)
        try:
            audit_append(con, 'audit_archive', fpath,
                         'id %d~%d 共 %d 条 -> %s' % (first_id, last_id, len(rows), fname), 'archive', key=key)
        except Exception:
            pass
        return {'ok': True, 'skipped': False, 'archived': len(rows), 'first_id': first_id,
                'last_id': last_id, 'file': fpath, 'sha256': sha}
    except Exception as e:
        try:
            con.rollback()
        except Exception:
            pass
        return {'ok': False, 'reason': '归档失败: %s' % e, 'archived': 0}
    finally:
        if own:
            try:
                con.close()
            except Exception:
                pass


# ---- 锚点外送（修复「本机证据被整体清除后无外部记录」） ----------------------

def anchor_push(cfg=None, force=False, key=None):
    """把最新锚点行推送到远端 HTTP(S) 采集端（anchor_sink），按 anchor_sink_interval 节流。"""
    key = key or read_key()
    if not key:
        return False, 'HMAC 密钥缺失'
    if cfg is None:
        try:
            cfg = load_config()
        except Exception:
            cfg = default_config()
    url = str(cfg.get('anchor_sink') or '').strip()
    if not url:
        return False, '未配置 anchor_sink'
    if not (url.startswith('http://') or url.startswith('https://')):
        return False, 'anchor_sink 必须以 http:// 或 https:// 开头'
    interval = int(cfg.get('anchor_sink_interval', 60) or 60)
    con = get_db()
    try:
        last_ts = int(get_meta(con, 'anchor_push_ts', '0') or 0)
        if not force and last_ts and time.time() - last_ts < interval:
            return True, '未到外送间隔'
        line = read_anchor_raw_line()
        parts = (line or '').split('\t')
        if len(parts) != 4:
            return False, '锚点文件为空或格式异常，无法外送'
        now = int(time.time())
        doc = {'host': socket.gethostname(), 'id': int(parts[1]), 'ts': int(parts[0]), 'mac': parts[2],
               'sig': parts[3], 'keyfp': key_fingerprint(key), 'sent_at': now, 'version': VERSION}
        body = json.dumps(doc, ensure_ascii=False, sort_keys=True).encode('utf-8')
        req = urllib.request.Request(
            url, data=body, method='POST',
            headers={'Content-Type': 'application/json', 'User-Agent': 'tamper_guard/%s' % VERSION})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                resp.read(256)
        except Exception as e:
            _set_metas(con, {'anchor_push_ts': now, 'anchor_push_ok': '0',
                             'anchor_push_err': str(e)[:200]})
            return False, '锚点外送失败: %s' % e
        _set_metas(con, {'anchor_push_ts': now, 'anchor_push_ok': '1', 'anchor_push_err': '',
                         'anchor_push_id': str(parts[1])})
        return True, '已推送锚点 #%s' % parts[1]
    except Exception as e:
        return False, '锚点外送异常: %s' % e
    finally:
        con.close()


def _audit_mac_by_id(con, rid):
    """按 id 取审计 mac：先查在线表，未命中再查归档段（锚点校验用）。"""
    try:
        row = con.execute('select mac from audit_log where id=?', (rid,)).fetchone()
        if row is not None:
            return row['mac'] or ''
    except Exception:
        return ''
    try:
        seg = con.execute(
            'select file from audit_segments where first_id<=? and last_id>=? order by id limit 1',
            (rid, rid)).fetchone()
    except Exception:
        return ''
    if seg is None:
        return ''
    path = os.path.join(AUDIT_ARCHIVE_DIR, seg['file'])
    try:
        with gzip.open(path, 'rt', encoding='utf-8') as f:
            f.readline()
            for ln in f:
                if not ln.strip():
                    continue
                rec = json.loads(ln)
                if rec and int(rec[0]) == rid:
                    return str(rec[7])
    except Exception:
        return ''
    return ''


def audit_tail_ok(con=None, key=None):
    """轻量校验：只核对链尾记录、meta 链头与锚点，O(1)，适合守护进程周期调用。"""
    own = con is None
    if own:
        try:
            con = get_db()
        except Exception as e:
            return False, '数据库不可用: %s' % e
    try:
        key = key or read_key()
        if not key:
            return False, 'HMAC 密钥缺失'
        row = con.execute(
            'select id, ts, event, path, detail, source, prev, mac from audit_log order by id desc limit 1').fetchone()
        meta_id = int(get_meta(con, 'audit_head_id', '0') or 0)
        meta_mac = get_meta(con, 'audit_head_mac', '')
        anchor = read_anchor(key)
        if row is None:
            if meta_id != 0:
                return False, '审计记录被清空（meta 链头 id=%d）' % meta_id
            if anchor['present'] and anchor['id'] > 0:
                return False, '审计记录被清空（锚点记录 id=%d）' % anchor['id']
            return True, ''
        payload = canonical([row['prev'] or '', row['id'], row['ts'], row['event'], row['path'] or '',
                             row['detail'] or '', row['source'] or ''])
        exp = hmac_sign(key, 'audit:' + payload)
        if not hmac.compare_digest(exp, row['mac'] or ''):
            return False, '审计尾记录 %d HMAC 校验失败' % row['id']
        if meta_id != row['id'] or meta_mac != row['mac']:
            return False, '审计尾记录与 meta 链头不一致（尾部被截断或替换）'
        if anchor['present']:
            if anchor.get('ok') is False:
                return False, anchor.get('reason') or '锚点校验失败'
            if anchor['id'] > row['id']:
                return False, '锚点 id=%d 大于库内审计尾 id=%d（尾部被删除）' % (anchor['id'], row['id'])
            if anchor['id'] == row['id'] and anchor['mac'] != row['mac']:
                return False, '锚点 MAC 与库内审计尾不一致（审计被替换）'
            if anchor['id'] < row['id']:
                old_mac = _audit_mac_by_id(con, anchor['id'])
                if old_mac == '':
                    return False, '锚点记录 id=%d 在在线表与归档段中都不存在（历史被删除）' % anchor['id']
                if old_mac != anchor['mac']:
                    return False, '审计第 %d 条 MAC 与锚点不一致（历史被重写）' % anchor['id']
        return True, ''
    except Exception as e:
        return False, '审计校验异常: %s' % e
    finally:
        if own:
            try:
                con.close()
            except Exception:
                pass


def verify_audit(con=None, key=None, full=True):
    """全量校验审计链：逐条重算 HMAC、校验 prev 链接、meta 链头与锚点。"""
    own = con is None
    if own:
        try:
            con = get_db()
        except Exception as e:
            return {'ok': False, 'reason': '数据库不可用: %s' % e, 'total': 0, 'head_id': 0, 'head_mac': ''}
    try:
        key = key or read_key()
        out = {'ok': False, 'total': 0, 'head_id': 0, 'head_mac': '', 'bad_id': 0,
               'reason': '', 'anchor_ok': None, 'key_ok': bool(key),
               'segments': 0, 'archived': 0, 'online': 0}
        if not key:
            out['reason'] = 'HMAC 密钥缺失，无法校验审计链'
            return out
        prev = AUDIT_GENESIS
        total = 0
        bad = 0
        reason = ''
        archived_rows = 0
        segments = 0
        if full:
            # 1) 归档段：校验和、段签名、段内逐行重算、段间 prev 连续
            for seg in con.execute('select * from audit_segments order by id').fetchall():
                spath = os.path.join(AUDIT_ARCHIVE_DIR, seg['file'])
                if not os.path.isfile(spath):
                    out['bad_id'] = seg['first_id']
                    out['reason'] = '归档段文件缺失: %s' % seg['file']
                    return out
                if sha256_file(spath) != (seg['sha256'] or ''):
                    out['bad_id'] = seg['first_id']
                    out['reason'] = '归档段文件校验和不符: %s' % seg['file']
                    return out
                exp_seg = hmac_sign(key, 'seg:' + canonical(
                    [seg['first_id'], seg['last_id'], seg['rows'], seg['first_prev'], seg['last_mac'],
                     seg['file'], seg['sha256']]))
                if not hmac.compare_digest(exp_seg, seg['sig'] or ''):
                    out['bad_id'] = seg['first_id']
                    out['reason'] = '归档段签名校验失败: %s' % seg['file']
                    return out
                try:
                    n = 0
                    with gzip.open(spath, 'rt', encoding='utf-8') as f:
                        header = json.loads(f.readline() or '{}')
                        for ln in f:
                            if not ln.strip():
                                continue
                            rec = json.loads(ln)
                            rid, rts, rev, rpath, rdetail, rsrc, rprev, rmac = (
                                rec[0], rec[1], rec[2], rec[3], rec[4], rec[5], rec[6], rec[7])
                            if (rprev or '') != prev:
                                out['bad_id'] = rid
                                out['reason'] = '归档段 prev 链接断裂（第 %d 条）' % rid
                                return out
                            payload = canonical([prev, rid, rts, rev, rpath or '', rdetail or '', rsrc or ''])
                            if not hmac.compare_digest(hmac_sign(key, 'audit:' + payload), rmac or ''):
                                out['bad_id'] = rid
                                out['reason'] = '归档段 HMAC 校验失败（第 %d 条内容被修改）' % rid
                                return out
                            prev = rmac or ''
                            n += 1
                    if (n != int(seg['rows']) or prev != (seg['last_mac'] or '')
                            or int(header.get('first_id') or 0) != int(seg['first_id'])
                            or int(header.get('last_id') or 0) != int(seg['last_id'])):
                        out['bad_id'] = seg['last_id']
                        out['reason'] = '归档段行数或链尾与登记不一致: %s' % seg['file']
                        return out
                except Exception as e:
                    out['bad_id'] = seg['first_id']
                    out['reason'] = '归档段读取失败（%s）: %s' % (seg['file'], e)
                    return out
                segments += 1
                archived_rows += int(seg['rows'])
            # 2) 归档前缀与段链尾一致（防止归档段被整体删除/前缀被改）
            pid, pmac, pok, pmsg = _archive_prefix(con, key)
            if not pok:
                out['bad_id'] = pid
                out['reason'] = pmsg
                return out
            if segments > 0 and not pid:
                out['bad_id'] = 0
                out['reason'] = '归档前缀元数据缺失（存在归档段但前缀被删除）'
                return out
            if pid and prev != pmac:
                out['bad_id'] = pid
                out['reason'] = '归档前缀与归档段链尾不一致（第 %d 条，归档段可能被删除或替换）' % pid
                return out
            out['segments'] = segments
            out['archived'] = archived_rows
            # 3) 在线表：从归档前缀接续，逐条重算
            for row in con.execute('select id, ts, event, path, detail, source, prev, mac from audit_log order by id'):
                total += 1
                if (row['prev'] or '') != prev:
                    bad, reason = row['id'], 'prev 链接断裂（第 %d 条）' % row['id']
                    break
                payload = canonical([prev, row['id'], row['ts'], row['event'], row['path'] or '',
                                     row['detail'] or '', row['source'] or ''])
                exp = hmac_sign(key, 'audit:' + payload)
                if not hmac.compare_digest(exp, row['mac'] or ''):
                    bad, reason = row['id'], 'HMAC 校验失败（第 %d 条内容被修改）' % row['id']
                    break
                prev = row['mac']
            out['total'] = total
            if bad:
                out['bad_id'] = bad
                out['reason'] = reason
                return out
        last = con.execute('select id, mac from audit_log order by id desc limit 1').fetchone()
        last_id = last['id'] if last is not None else 0
        last_mac = (last['mac'] if last is not None else '') or ''
        out['head_id'], out['head_mac'] = last_id, last_mac
        if not full:
            out['total'] = con.execute('select count(*) c from audit_log').fetchone()['c']
        out['online'] = con.execute('select count(*) c from audit_log').fetchone()['c']
        meta_id = int(get_meta(con, 'audit_head_id', '0') or 0)
        meta_mac = get_meta(con, 'audit_head_mac', '')
        if last_id != meta_id or last_mac != meta_mac:
            out['bad_id'] = max(last_id, meta_id)
            out['reason'] = 'meta 链头不一致：库内尾 id=%d meta id=%d（尾部被截断）' % (last_id, meta_id)
            return out
        anchor = read_anchor(key)
        if anchor['present']:
            if anchor.get('ok') is False:
                out['reason'] = anchor.get('reason') or '锚点校验失败'
                out['bad_id'] = anchor['id']
                return out
            out['anchor_ok'] = True
            if anchor['id'] > last_id:
                out['bad_id'] = anchor['id']
                out['reason'] = '锚点 id=%d 大于库内审计尾 id=%d（尾部被删除）' % (anchor['id'], last_id)
                return out
            if anchor['id'] == last_id and anchor['mac'] != last_mac:
                out['bad_id'] = last_id
                out['reason'] = '锚点 MAC 与库内审计尾不一致（审计链被替换）'
                return out
            if anchor['id'] < last_id:
                old_mac = _audit_mac_by_id(con, anchor['id'])
                if old_mac == '' or old_mac != anchor['mac']:
                    out['bad_id'] = anchor['id']
                    out['reason'] = '审计第 %d 条与锚点不一致（历史被重写或删除）' % anchor['id']
                    return out
        out['ok'] = True
        return out
    except Exception as e:
        return {'ok': False, 'reason': '审计校验异常: %s' % e, 'total': 0, 'head_id': 0, 'head_mac': ''}
    finally:
        if own:
            try:
                con.close()
            except Exception:
                pass


def anchor_line_text():
    """返回当前锚点末行，供导出后异地留存。"""
    return read_anchor_raw_line()


def read_anchor_raw_line():
    try:
        with open(ANCHOR_PATH, 'rb') as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - 4096))
            raw = f.read().decode('utf-8', 'ignore')
        lines = [ln for ln in raw.splitlines() if ln.strip()]
        return lines[-1] if lines else ''
    except Exception:
        return ''


# ---- 自检清单（插件自身文件封存） ------------------------------------------

def _manifest_entries():
    files = {}
    missing = []
    for rel in SELF_FILES:
        p = os.path.join(PLUGIN_DIR, rel)
        if os.path.isfile(p):
            sha = sha256_file(p)
            if sha:
                files[p] = sha
            else:
                missing.append(rel)
        else:
            missing.append(rel)
    for p in SYSTEM_FILES:
        if os.path.isfile(p):
            sha = sha256_file(p)
            if sha:
                files[p] = sha
    return files, missing


def _manifest_mac(key, v, sealed_at, files):
    return hmac_sign(key, 'manifest:' + canonical([v, sealed_at, files]))


def self_seal():
    """把插件自身文件与已安装的系统侧文件哈希封存为 HMAC 签名清单。"""
    key = ensure_key(True)
    if not key:
        return False, '无法生成或读取 HMAC 密钥'
    files, missing = _manifest_entries()
    if not files:
        return False, '未找到可封存的插件文件'
    doc = {'v': 1, 'sealed_at': int(time.time()), 'files': files}
    doc['mac'] = _manifest_mac(key, doc['v'], doc['sealed_at'], files)
    try:
        _atomic_write(MANIFEST_PATH, json.dumps(doc, ensure_ascii=False, indent=1), 0o600)
    except Exception as e:
        return False, '写入自检清单失败: %s' % e
    return True, {'sealed_at': doc['sealed_at'], 'files': len(files), 'missing': missing}


def self_check():
    """校验插件自身文件与封存清单是否一致。"""
    key = read_key()
    base = {'ok': False, 'state': 'unsealed', 'sealed_at': 0, 'total': 0,
            'changed': [], 'missing': [], 'reason': ''}
    if not key:
        base['state'] = 'key_missing'
        base['reason'] = 'HMAC 密钥缺失'
        return base
    if not os.path.exists(MANIFEST_PATH):
        base['state'] = 'unsealed'
        base['reason'] = '尚未封存自检清单（请执行重新封存自检清单 / self-seal）'
        return base
    try:
        with open(MANIFEST_PATH, 'r', encoding='utf-8') as f:
            doc = json.load(f)
        if not isinstance(doc, dict):
            raise ValueError('not a dict')
    except Exception as e:
        base['state'] = 'tampered'
        base['reason'] = '自检清单损坏: %s' % e
        return base
    files = doc.get('files') or {}
    v = doc.get('v')
    sealed_at = int(doc.get('sealed_at') or 0)
    base['sealed_at'] = sealed_at
    base['total'] = len(files)
    if not isinstance(files, dict):
        base['state'] = 'tampered'
        base['reason'] = '自检清单格式异常'
        return base
    exp = _manifest_mac(key, v, sealed_at, files)
    if not hmac.compare_digest(exp, str(doc.get('mac') or '')):
        base['state'] = 'tampered'
        base['reason'] = '自检清单签名校验失败（清单被篡改）'
        return base
    changed = []
    missing = []
    for p, sha in sorted(files.items()):
        cur = sha256_file(p)
        if cur is None:
            missing.append(p)
        elif cur != sha:
            changed.append(p)
    base['changed'] = changed
    base['missing'] = missing
    if changed or missing:
        base['state'] = 'tampered'
        base['reason'] = '%d 个文件被修改，%d 个文件缺失' % (len(changed), len(missing))
        return base
    base['ok'] = True
    base['state'] = 'sealed'
    return base


# ---- 心跳与停止标记 --------------------------------------------------------

def write_heartbeat(extra=None):
    key = read_key()
    doc = {'ts': int(time.time()), 'pid': os.getpid()}
    if extra:
        doc.update(extra)
    if key:
        doc['sig'] = hmac_sign(key, 'hb:' + canonical({k: v for k, v in doc.items() if k != 'sig'}))
    try:
        _atomic_write(HEARTBEAT_PATH, json.dumps(doc, ensure_ascii=False), 0o600)
    except Exception:
        return None
    return doc


def heartbeat_read():
    out = {'present': False, 'age': None, 'valid': False, 'data': {}}
    try:
        with open(HEARTBEAT_PATH, 'r', encoding='utf-8') as f:
            doc = json.load(f)
    except Exception:
        return out
    if not isinstance(doc, dict):
        return out
    out['present'] = True
    out['data'] = doc
    ts = int(doc.get('ts') or 0)
    out['age'] = max(0, int(time.time()) - ts) if ts else None
    key = read_key()
    if key:
        sig = str(doc.get('sig') or '')
        body = {k: v for k, v in doc.items() if k != 'sig'}
        out['valid'] = bool(sig) and hmac.compare_digest(hmac_sign(key, 'hb:' + canonical(body)), sig)
    return out


def set_stop_flag(on):
    try:
        if on:
            _atomic_write(STOP_FLAG, str(int(time.time())), 0o600)
        elif os.path.exists(STOP_FLAG):
            os.unlink(STOP_FLAG)
    except Exception:
        pass


def stop_flag_on():
    return os.path.exists(STOP_FLAG)


# ---- 安全状态汇总 ----------------------------------------------------------

def security_status(con=None):
    own = con is None
    if own:
        try:
            con = get_db()
        except Exception:
            con = None
    try:
        ks = key_status()
        sc = self_check()
        cs = config_sig_state()
        audit = {'total': 0, 'head_id': 0, 'head_ts': 0, 'head_mac': '', 'chain_ok': False, 'chain_msg': '未校验'}
        if con is not None:
            try:
                audit['total'] = con.execute('select count(*) c from audit_log').fetchone()['c']
                last = con.execute('select id, ts, mac from audit_log order by id desc limit 1').fetchone()
                if last is not None:
                    audit['head_id'] = last['id']
                    audit['head_ts'] = last['ts']
                    audit['head_mac'] = last['mac'] or ''
                ok, msg = audit_tail_ok(con)
                audit['chain_ok'] = ok
                audit['chain_msg'] = msg or '链尾校验通过'
            except Exception as e:
                audit['chain_msg'] = '审计状态读取失败: %s' % e
        raw_cfg = _read_json_file(CONFIG_PATH) or {}
        stale = int(raw_cfg.get('heartbeat_stale', 90) or 90)
        hb = heartbeat_read()
        ds = daemon_status()
        hb_fresh = bool(hb['present'] and hb['age'] is not None and hb['age'] <= stale)
        hb_info = {'present': hb['present'], 'age': hb['age'], 'valid': hb['valid'], 'fresh': hb_fresh,
                   'stale_after': stale, 'pid': hb['data'].get('pid'), 'running': ds['running']}
        wd = {'ts': 0, 'status': '', 'detail': ''}
        sink = {'url': str(raw_cfg.get('anchor_sink') or '').strip(), 'configured': False,
                'ts': 0, 'age': None, 'ok': None, 'id': 0, 'err': ''}
        sink['configured'] = bool(sink['url'])
        if con is not None:
            try:
                wd['ts'] = int(get_meta(con, 'watchdog_ts', '0') or 0)
                wd['status'] = get_meta(con, 'watchdog_status', '')
                wd['detail'] = get_meta(con, 'watchdog_detail', '')
            except Exception:
                pass
            try:
                audit['archived_rows'] = int(get_meta(con, ARCHIVED_ROWS_KEY, '0') or 0)
                audit['segments'] = int(con.execute('select count(*) c from audit_segments').fetchone()['c'])
                _pid, _pmac, pok, pmsg = _archive_prefix(con, read_key())
                audit['archive_prefix_id'] = _pid
                audit['archive_ok'] = pok
                if not pok:
                    audit['archive_msg'] = pmsg
                vst, vok, vmsg = _vstate_read(con, read_key())
                window = int(raw_cfg.get('audit_rolling_rows', 50000) or 50000)
                r_interval = int(raw_cfg.get('audit_rolling_interval', 3) or 3)
                if window < 1:
                    window = 1
                if r_interval < 1:
                    r_interval = 1
                audit['rolling'] = {
                    'ok': vok, 'msg': vmsg or '滚动校验状态正常', 'cursor': int(vst.get('cursor') or 0),
                    'cycle': int(vst.get('cycle') or 0), 'full_at': int(vst.get('full_at') or 0),
                    'checked': int(vst.get('checked') or 0), 'window': window, 'interval': r_interval,
                    'cycle_seconds': ((int((audit['total'] + window - 1) // window) * r_interval)
                                      if audit['total'] else 0),
                }
            except Exception as e:
                audit['rolling'] = {'ok': False, 'msg': '滚动校验状态读取失败: %s' % e, 'cursor': 0,
                                    'cycle': 0, 'full_at': 0, 'checked': 0, 'window': 0, 'interval': 0,
                                    'cycle_seconds': 0}
            try:
                sink['ts'] = int(get_meta(con, 'anchor_push_ts', '0') or 0)
                sink['id'] = int(get_meta(con, 'anchor_push_id', '0') or 0)
                okv = get_meta(con, 'anchor_push_ok', '')
                sink['ok'] = None if okv == '' else (okv == '1')
                sink['err'] = get_meta(con, 'anchor_push_err', '')
                sink['age'] = max(0, int(time.time()) - sink['ts']) if sink['ts'] else None
            except Exception:
                pass
        problems = []
        if not ks.get('ok'):
            problems.append('密钥异常: %s' % ks.get('msg', ''))
        if not sc.get('ok'):
            problems.append('自检未通过: %s' % sc.get('reason', ''))
        if not cs.get('ok'):
            problems.append('配置异常: %s' % cs.get('msg', ''))
        if not audit['chain_ok']:
            problems.append('审计链异常: %s' % audit['chain_msg'])
        if audit.get('rolling') and not audit['rolling'].get('ok', True):
            problems.append('滚动校验状态异常: %s' % audit['rolling'].get('msg', ''))
        if audit.get('archive_ok') is False:
            problems.append('归档校验异常: %s' % audit.get('archive_msg', ''))
        if ds['running'] and not hb_fresh:
            problems.append('守护进程心跳超时' if not hb['present'] else '守护进程心跳超时（%s 秒前）' % hb['age'])
        if sink['configured']:
            s_interval = int(raw_cfg.get('anchor_sink_interval', 60) or 60)
            if sink['ok'] is False:
                problems.append('锚点外送失败: %s' % (sink['err'] or '未知错误'))
            elif sink['age'] is not None and sink['age'] > max(600, s_interval * 10):
                problems.append('锚点外送已中断 %d 秒（远端采集端可能不可达）' % sink['age'])
            elif sink['age'] is None:
                problems.append('已配置锚点外送但尚未成功推送')
        rs = {}
        try:
            rs = rules_status(con)
        except Exception as e:
            rs = {'error': str(e)}
        if rs.get('sig_ok') is False:
            problems.append('规则文件异常: %s' % (rs.get('sig_msg') or '签名不符'))
        yst = {}
        try:
            yst = yara_status(con)
        except Exception as e:
            yst = {'error': str(e)}
        if yst.get('sig_ok') is False:
            problems.append('YARA 规则异常: %s' % (yst.get('sig_msg') or '签名不符'))
        if yst.get('error') and yst.get('available'):
            problems.append('YARA 引擎异常: %s' % yst.get('error'))
        fan = {'mode': 'inotify', 'available': False, 'reason': '守护进程尚未上报'}
        try:
            if con is not None:
                fan['mode'] = get_meta(con, 'fan_mode', 'inotify')
                fan['available'] = get_meta(con, 'fan_available', '0') == '1'
                fan['reason'] = get_meta(con, 'fan_reason', '')
                fan['ts'] = int(get_meta(con, 'fan_ts', '0') or 0)
        except Exception:
            pass
        learn = {'active': False}
        try:
            if con is not None:
                learn = learn_status(con)
        except Exception:
            pass
        return {'ok': not problems, 'problems': problems, 'key': ks, 'selfcheck': sc, 'config': cs,
                'audit': audit, 'heartbeat': hb_info, 'watchdog': wd, 'sink': sink,
                'rules': rs, 'yara': yst, 'fanotify': fan, 'learn': learn,
                'anchor': {'present': os.path.exists(ANCHOR_PATH), 'ext': bool(_anchor_ext_path())}}
    finally:
        if own and con is not None:
            try:
                con.close()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# 通用工具
# ---------------------------------------------------------------------------

def sha256_file(path):
    try:
        h = hashlib.sha256()
        with open(path, 'rb') as f:
            while True:
                chunk = f.read(1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None


# ---- v1.4 快速指纹（blake3 / xxhash 预筛） ----------------------------------

_FP_SWITCH = {'ts': 0.0, 'v': True}


def fp_switch():
    """配置开关 fast_hash_enabled（2 秒短缓存）。"""
    now = time.time()
    if _FP_SWITCH['ts'] > 0 and now - _FP_SWITCH['ts'] < 2.0:
        return _FP_SWITCH['v']
    try:
        v = bool(load_config().get('fast_hash_enabled', True))
    except Exception:
        v = True
    _FP_SWITCH['ts'] = now
    _FP_SWITCH['v'] = v
    return v


def fp_engine():
    """当前可用的快速指纹引擎（'' 表示未启用或依赖缺失）。"""
    if not fp_switch():
        return ''
    return tg_opt.fast_hash_engine()


def fast_hash_file(path):
    """只算快速指纹，返回 (engine, hex)；不可用返回 ('', '')。"""
    engine = fp_engine()
    if not engine:
        return '', ''
    e, fp = tg_opt.fast_hash_file(path)
    return e, fp


def sha256_and_fp(path):
    """一次读盘同时计算 sha256 与快速指纹，返回 (sha256, fp)。sha256 失败返回 (None, '')。"""
    engine = fp_engine()
    try:
        h = hashlib.sha256()
        fh = None
        if engine:
            e, fh = tg_opt.fast_hasher()
            if e != engine:
                fh = None
        with open(path, 'rb') as f:
            while True:
                chunk = f.read(1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
                if fh is not None:
                    fh.update(chunk)
        return h.hexdigest(), (fh.hexdigest() if fh is not None else '')
    except Exception:
        return None, ''


def baseline_unchanged_by_fp(path, rec):
    """快速指纹预筛：返回 True 表示文件内容与基线一致（可跳过 sha256 重算）。"""
    try:
        rec_fp = (rec['fp'] or '') if 'fp' in rec.keys() else ''
    except Exception:
        rec_fp = ''
    if not rec_fp:
        return False
    engine, fp = fast_hash_file(path)
    return bool(fp and fp == rec_fp)


def path_excluded(path, patterns):
    """白名单匹配：含 / 的模式按完整路径 fnmatch；不含 / 的模式按路径分量 fnmatch。"""
    p = path.replace('\\', '/')
    base = p.rsplit('/', 1)[-1]
    parts = [x for x in p.split('/') if x]
    for pat in patterns:
        pat = (pat or '').strip()
        if not pat:
            continue
        if '/' in pat:
            if fnmatch.fnmatchcase(p, pat):
                return True
            if fnmatch.fnmatchcase(p, pat.rstrip('/') + '/*'):
                return True
        else:
            if fnmatch.fnmatchcase(base, pat):
                return True
            for part in parts:
                if fnmatch.fnmatchcase(part, pat):
                    return True
    return False


def webshell_excludes(patterns):
    """Webshell 扫描白名单：跳过运行时目录，但上传目录仍保持检测。"""
    out = list(WEBSHELL_HARD_SKIP)
    for p in patterns:
        low = (p or '').lower()
        if not p:
            continue
        if 'upload' in low or 'attachment' in low:
            continue
        if p not in out:
            out.append(p)
    return out


def is_script_path(path):
    base = os.path.basename(path).lower()
    if base in ('.user.ini', '.htaccess'):
        return True
    return os.path.splitext(base)[1] in SCRIPT_EXTS


def vault_path(sha):
    return os.path.join(VAULT_DIR, sha[:2], sha)


def chattr(path, flag):
    """flag: '+i' 或 '-i'。成功返回 (True, '')。"""
    try:
        r = subprocess.run(['chattr', flag, path], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
        if r.returncode == 0:
            return True, ''
        err = (r.stderr or b'').decode('utf-8', 'ignore').strip()
        return False, err or ('chattr exit=%d' % r.returncode)
    except Exception as e:
        return False, str(e)


def is_immutable(path):
    try:
        r = subprocess.run(['lsattr', '-d', path], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
        if r.returncode != 0:
            return False
        out = (r.stdout or b'').decode('utf-8', 'ignore').strip()
        parts = out.split()
        if not parts:
            return False
        attrs = parts[0]
        return 'i' in attrs and attrs.startswith('-')
    except Exception:
        return False


def delete_file(path):
    try:
        if os.path.lexists(path) and is_immutable(path):
            chattr(path, '-i')
        if os.path.lexists(path):
            os.unlink(path)
        return True, ''
    except Exception as e:
        return False, str(e)


def service_ctl(action):
    initd = '/etc/init.d/tamper_guard'
    unit = '/etc/systemd/system/tamper_guard.service'
    use_systemd = os.path.isdir('/run/systemd/system') and bool(shutil.which('systemctl')) and os.path.exists(unit)
    if use_systemd:
        cmd = ['systemctl', action, 'tamper_guard']
    elif os.path.exists(initd):
        cmd = [initd, action]
    else:
        return False, '未找到服务脚本，请重新执行安装脚本 install.sh'
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=40)
        out = (r.stdout or b'').decode('utf-8', 'ignore').strip()
        return r.returncode == 0, out or ('exit=%d' % r.returncode)
    except Exception as e:
        return False, str(e)


def deps_status():
    """可选增强依赖状态（yara / blake3 / xxhash / psutil / orjson）与当前生效引擎。"""
    try:
        st = tg_opt.status()
    except Exception as e:
        st = {'modules': {}, 'engines': {}, 'error': str(e)}
    try:
        st['yara'] = yara_status()
    except Exception:
        st['yara'] = {}
    st['fast_hash'] = {'enabled': fp_switch(), 'engine': tg_opt.fast_hash_engine(), 'active': fp_engine()}
    st['install_hint'] = tg_opt.pip_install_hint()
    return st


def system_info():
    """主机资源快照（psutil 优先，缺失回退 /proc 与 os.statvfs）。"""
    return tg_opt.system_info()


def daemon_resource():
    """守护进程资源占用：psutil 优先，缺失回退 /proc。未运行返回 available=False。"""
    ds = daemon_status()
    if not ds.get('running') or not ds.get('pid'):
        return {'available': False, 'running': False, 'pid': 0}
    try:
        info = tg_opt.process_info(ds['pid'])
        info['running'] = True
        return info
    except Exception:
        return {'available': False, 'running': True, 'pid': ds.get('pid')}


def daemon_status():
    pid = None
    try:
        with open(PID_PATH, 'r') as f:
            pid = int((f.read() or '').strip())
    except Exception:
        pid = None
    alive = False
    if pid and pid > 0:
        try:
            os.kill(pid, 0)
            alive = True
        except OSError:
            alive = False
    return {'running': alive, 'pid': pid if alive else None}


# ---------------------------------------------------------------------------
# 通知
# ---------------------------------------------------------------------------

def send_webhook(cfg, text, extra=None):
    url = (cfg.get('notify_url') or '').strip()
    if not url:
        return False, '未配置通知地址'
    typ = (cfg.get('notify_type') or 'generic').lower()
    if typ in ('wecom', 'dingtalk'):
        body = {'msgtype': 'text', 'text': {'content': text}}
    elif typ == 'feishu':
        body = {'msg_type': 'text', 'content': {'text': text}}
    else:
        body = {'event': 'tamper_guard', 'text': text}
        if extra:
            body.update(extra)
    data = tg_opt.json_dumps(body, ensure_ascii=False).encode('utf-8')
    req = urllib.request.Request(url, data=data, headers={'Content-Type': 'application/json; charset=utf-8'}, method='POST')
    try:
        with urllib.request.urlopen(req, timeout=6) as resp:
            resp.read(2048)
        return True, '通知已发送'
    except Exception as e:
        return False, '通知发送失败: %s' % e


def notify_alert(cfg, path, action, detail, level):
    if not cfg.get('notify_enabled'):
        return
    url = (cfg.get('notify_url') or '').strip()
    if not url:
        return
    try:
        text = '[防篡改] %s\n主机: %s\n动作: %s\n路径: %s\n详情: %s\n时间: %s' % (
            level.upper(), socket.gethostname(), action, path, (detail or '')[:300],
            time.strftime('%Y-%m-%d %H:%M:%S'))
        send_webhook(cfg, text, {'path': path, 'action': action, 'detail': detail, 'level': level})
    except Exception:
        pass


# ---------------------------------------------------------------------------
# 受保护文件遍历
# ---------------------------------------------------------------------------

def iter_protected_files(con, cfg, patterns):
    seen = set()
    rows = con.execute('select path from dirs where enabled=1 order by id').fetchall()
    max_size = int(cfg.get('hash_max_size', 20 * 1024 * 1024))
    for row in rows:
        root = row['path'].rstrip('/') or '/'
        if path_excluded(root, patterns):
            continue
        try:
            st = os.stat(root)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode):
            if root in seen or path_excluded(root, patterns):
                continue
            if st.st_size > max_size:
                continue
            seen.add(root)
            yield root
            continue
        if not stat.S_ISDIR(st.st_mode):
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            pruned = []
            for d in dirnames:
                full = os.path.join(dirpath, d)
                if os.path.islink(full):
                    continue
                if path_excluded(full, patterns) or path_excluded(full + '/x', patterns):
                    continue
                pruned.append(d)
            dirnames[:] = pruned
            for fn in filenames:
                full = os.path.join(dirpath, fn)
                if full in seen:
                    continue
                if path_excluded(full, patterns):
                    continue
                try:
                    fst = os.lstat(full)
                except OSError:
                    continue
                if not stat.S_ISREG(fst.st_mode):
                    continue
                if fst.st_size > max_size:
                    continue
                seen.add(full)
                yield full


# ---------------------------------------------------------------------------
# Webshell 内容分析（纯函数，便于单测与复用）
# ---------------------------------------------------------------------------

def analyze_script_ex(name, text, yara_enabled=None):
    """对脚本文本做「正则权重 + YARA 规则」双引擎打分。

    返回 dict: score / hits(全部命中名，YARA 命中加 'yara:' 前缀) /
    regex_hits / yara_hits([{rule, weight}]).
    """
    score = 0
    hits = []
    regex_hits = []
    lname = (name or '').lower()
    if lname == '.user.ini':
        low = text.lower()
        if 'auto_prepend_file' in low or 'auto_append_file' in low:
            score += 9
            hits.append('user_ini_auto_prepend')
            regex_hits.append('user_ini_auto_prepend')
    if lname == '.htaccess' and re.search(r'(?:addtype|addhandler)\s+[^\n]*php', text, re.I):
        score += 8
        hits.append('htaccess_php_handler')
        regex_hits.append('htaccess_php_handler')
    for rname, rx, weight in current_ws_rules():
        if rx.search(text):
            score += weight
            hits.append(rname)
            regex_hits.append(rname)
    yara_hits = []
    if yara_enabled is None:
        yara_enabled = yara_engine_enabled()
    if yara_enabled:
        for yname, weight in yara_match(text):
            score += weight
            hits.append('yara:' + yname)
            yara_hits.append({'rule': yname, 'weight': weight})
    return {'score': score, 'hits': hits, 'regex_hits': regex_hits, 'yara_hits': yara_hits}


def analyze_script(name, text):
    """对脚本文本做打分，返回 (score, [命中规则名])。旧调用方接口保持兼容。"""
    res = analyze_script_ex(name, text)
    return res['score'], res['hits']


# ---------------------------------------------------------------------------
# 白名单学习模式 / 临时放行窗口
# ---------------------------------------------------------------------------

LEARN_SKIP_ACTIONS = ('webshell', 'webshell_traffic', 'self_tamper', 'audit_tamper',
                      'config_tamper', 'lock_lost', 'lock_restored', 'key_lost')


def learn_active(con=None):
    own = con is None
    if own:
        con = get_db()
    try:
        until = int(get_meta(con, 'learn_until', '0') or 0)
        if not until:
            return False, 0
        now = int(time.time())
        if until > 0 and now >= until:
            return False, 0
        return True, max(0, until - now)
    finally:
        if own:
            con.close()


def learn_start(con=None, days=7, source='panel'):
    """开始学习：记录期间的新增/修改/删除，不用于告警（仍写审计），到期自动结束。"""
    own = con is None
    if own:
        con = get_db()
    try:
        days = max(1, min(60, int(days or 7)))
        now = int(time.time())
        until = now + days * 86400
        clear_meta = ('learn_started_at', str(now))
        set_meta(con, 'learn_started_at', str(now))
        set_meta(con, 'learn_until', str(until))
        set_meta(con, 'learn_days', str(days))
        audit_append(con, 'learn_start', '', 'days=%d until=%d' % (days, until), source)
        return {'ok': True, 'days': days, 'until': until}
    finally:
        if own:
            con.close()


def learn_stop(con=None, source='panel'):
    own = con is None
    if own:
        con = get_db()
    try:
        set_meta(con, 'learn_until', '0')
        audit_append(con, 'learn_stop', '', '', source)
        return {'ok': True}
    finally:
        if own:
            con.close()


def learn_status(con=None):
    own = con is None
    if own:
        con = get_db()
    try:
        active, left = learn_active(con)
        now = int(time.time())
        total = con.execute('select count(*) c from learn_events').fetchone()['c']
        recent = con.execute('select count(*) c from learn_events where ts>=?',
                             (now - 86400,)).fetchone()['c']
        by_action = {r['action']: r['c'] for r in con.execute(
            'select action, count(*) c from learn_events group by action').fetchall()}
        return {
            'active': active, 'remaining': left,
            'started_at': int(get_meta(con, 'learn_started_at', '0') or 0),
            'until': int(get_meta(con, 'learn_until', '0') or 0),
            'days': int(get_meta(con, 'learn_days', '0') or 0),
            'total': total, 'recent_24h': recent, 'by_action': by_action,
            'windows': con.execute('select count(*) c from allow_windows where expires_at=0 or expires_at>?',
                                   (now,)).fetchone()['c'],
        }
    finally:
        if own:
            con.close()


def learn_record(con, path, action, source='daemon'):
    try:
        con.execute('insert into learn_events(ts, path, action, source) values(?,?,?,?)',
                    (int(time.time()), path, action, source))
        con.commit()
    except Exception:
        pass


def learn_candidates(con=None, limit=200):
    """把学习期事件聚合成白名单候选：
    - 同一目录下 >= 3 个不同路径变更 → 目录级候选 `dir/*`
    - 单个路径 → 文件级候选（原样路径）
    返回 [{pattern, kind, hits, files, first_ts, last_ts, actions, exists}]
    """
    own = con is None
    if own:
        con = get_db()
    try:
        rows = con.execute('select path, action, count(*) c, min(ts) f, max(ts) l from learn_events group by path, action').fetchall()
        excluded = [r['pattern'] for r in con.execute('select pattern from excludes').fetchall()]
        dirs = {}
        files = []
        for r in rows:
            p = r['path']
            d = (os.path.dirname(p) or '/').replace('\\', '/')
            ent = dirs.setdefault(d, {'hits': 0, 'paths': set(), 'first': r['f'], 'last': r['l'], 'actions': {}})
            ent['hits'] += r['c']
            ent['paths'].add(p)
            ent['first'] = min(ent['first'], r['f'])
            ent['last'] = max(ent['last'], r['l'])
            ent['actions'][r['action']] = ent['actions'].get(r['action'], 0) + r['c']
            files.append({'pattern': p, 'kind': 'file', 'hits': r['c'], 'files': 1,
                          'first_ts': r['f'], 'last_ts': r['l'], 'action': r['action']})
        out = []
        for d, ent in dirs.items():
            if len(ent['paths']) >= 3:
                pat = d.rstrip('/') + '/*'
                if pat not in excluded:
                    out.append({'pattern': pat, 'kind': 'dir', 'hits': ent['hits'],
                                'files': len(ent['paths']), 'first_ts': ent['first'],
                                'last_ts': ent['last'], 'action': '+'.join(sorted(ent['actions']))})
        seen_dirs = {c['pattern'][:-2] for c in out}
        for f in files:
            d = (os.path.dirname(f['pattern']) or '/').replace('\\', '/')
            if d in seen_dirs:
                continue
            if f['pattern'] in excluded:
                continue
            out.append(f)
        out.sort(key=lambda x: (-x['hits'], x['pattern']))
        return out[:max(1, int(limit or 200))]
    finally:
        if own:
            con.close()


def learn_apply(con=None, patterns=None, ttl_days=0, mode='window', note='', source='panel'):
    """把候选白名单应用为：
    - mode='window'：临时放行窗口（到期自动失效），期内匹配路径的变更自动更新基线不告警
    - mode='exclude'：永久加入白名单 excludes
    """
    own = con is None
    if own:
        con = get_db()
    try:
        now = int(time.time())
        added = 0
        skipped = 0
        expires = 0
        if mode == 'window' and int(ttl_days or 0) > 0:
            expires = now + int(ttl_days) * 86400
        for pat in patterns or ():
            pat = str(pat or '').strip().replace('\\', '/')
            if not pat or len(pat) > 500:
                skipped += 1
                continue
            if mode == 'exclude':
                cur = con.execute('insert or ignore into excludes(pattern, note, added_at) values(?,?,?)',
                                  (pat, note or 'learn', now))
                if cur.rowcount:
                    added += 1
                else:
                    skipped += 1
            else:
                con.execute('delete from allow_windows where pattern=?', (pat,))
                con.execute('insert into allow_windows(pattern, note, created_at, expires_at, hits) values(?,?,?,?,0)',
                            (pat, note or 'learn', now, expires))
                added += 1
        con.commit()
        audit_append(con, 'learn_apply', '', 'mode=%s ttl_days=%s added=%d skipped=%d patterns=%s' % (
            mode, ttl_days, added, skipped, ','.join((patterns or [])[:20])[:600]), source)
        return {'ok': True, 'added': added, 'skipped': skipped, 'mode': mode, 'expires_at': expires}
    finally:
        if own:
            con.close()


def allow_windows_prune(con):
    try:
        con.execute('delete from allow_windows where expires_at>0 and expires_at<?', (int(time.time()),))
        con.commit()
    except Exception:
        pass


def allow_window_match(con, path):
    """路径是否落在有效期内的放行窗口里；命中则 hits+1 并返回该行。"""
    now = int(time.time())
    rows = con.execute('select id, pattern, note, expires_at, hits from allow_windows where expires_at=0 or expires_at>?',
                       (now,)).fetchall()
    for r in rows:
        if path_excluded(path, [r['pattern']]):
            try:
                con.execute('update allow_windows set hits=hits+1 where id=?', (r['id'],))
                con.commit()
            except Exception:
                pass
            return r
    return None


# ---------------------------------------------------------------------------
# 预拦截规则表
# ---------------------------------------------------------------------------

def seed_defend_rules(con):
    """首次播种默认防护规则（只播种一次）。"""
    if get_meta(con, 'defend_seeded', ''):
        return 0
    now = int(time.time())
    n = 0
    try:
        import tg_fan as fan
        defs = fan.DEFAULT_DEFEND_RULES
    except Exception:
        defs = []
    for pattern, kind, note in defs:
        cur = con.execute('insert or ignore into defend_rules(pattern, kind, enabled, note, source, created_at) '
                          'values(?,?,1,?,?,?)', (pattern, kind, note, 'default', now))
        n += cur.rowcount
    con.execute("insert or replace into meta(k, v) values('defend_seeded', ?)", (str(now),))
    con.commit()
    return n


def defend_rules_list(con=None):
    own = con is None
    if own:
        con = get_db()
    try:
        return [dict(r) for r in con.execute(
            'select id, pattern, kind, enabled, note, source, created_at from defend_rules order by id').fetchall()]
    finally:
        if own:
            con.close()


def defend_rule_add(con, pattern, kind='open', note='', source='panel'):
    pattern = str(pattern or '').strip()
    kind = (kind or 'open').strip().lower()
    if not pattern or len(pattern) > 500:
        return False, '规则模式不能为空且不超过 500 字符'
    if kind not in ('open', 'exec', 'both'):
        return False, '规则类型必须是 open / exec / both'
    cur = con.execute('insert or ignore into defend_rules(pattern, kind, enabled, note, source, created_at) '
                      'values(?,?,1,?,?,?)', (pattern, kind, note or '', source, int(time.time())))
    con.commit()
    if not cur.rowcount:
        return False, '规则已存在'
    audit_append(con, 'defend_rule_add', pattern, 'kind=%s note=%s' % (kind, note or ''), source)
    return True, '已添加防护规则'


def defend_rule_del(con, rid, source='panel'):
    row = con.execute('select id, pattern, kind from defend_rules where id=?', (int(rid or 0),)).fetchone()
    if row is None:
        return False, '规则不存在'
    con.execute('delete from defend_rules where id=?', (row['id'],))
    con.commit()
    audit_append(con, 'defend_rule_del', row['pattern'], 'kind=%s' % row['kind'], source)
    return True, '已删除防护规则'


# ---------------------------------------------------------------------------
# 告警聚合 / 摘要
# ---------------------------------------------------------------------------

def alert_agg_bump(con, action, path, cfg, sample_detail=''):
    """在聚合窗口内对 (action, 目录) 合并告警。返回 (should_notify: bool, count: int)。"""
    win = int(cfg.get('agg_window', 300) or 0) if cfg else 300
    if win <= 0:
        return True, 1
    now = int(time.time())
    d = os.path.dirname(path) or '/'
    k = action + '|' + d
    row = con.execute('select k, count, first_ts, last_ts, notified_at from alert_agg where k=?', (k,)).fetchone()
    if row is None:
        con.execute('insert into alert_agg(k, action, sample, count, first_ts, last_ts, notified_at, digested_count) '
                    'values(?,?,?,?,?,?,?,0)', (k, action, path, 1, now, now, now))
        con.commit()
        return True, 1
    cnt = int(row['count'] or 0) + 1
    notify = (now - int(row['notified_at'] or 0)) >= win
    con.execute('update alert_agg set count=?, last_ts=?, notified_at=? where k=?',
                (cnt, now, now if notify else int(row['notified_at'] or 0), k))
    con.commit()
    return notify, cnt


def alert_digest(con=None, cfg=None, min_count=2):
    """生成聚合摘要文本（只包含尚未摘要过且次数 >= min_count 的分组），并标记已摘要。"""
    own = con is None
    if own:
        con = get_db()
    try:
        if cfg is None:
            cfg = load_config()
        interval = int(cfg.get('agg_digest_interval', 300) or 300)
        now = int(time.time())
        rows = con.execute('select k, action, sample, count, first_ts, last_ts, digested_count from alert_agg '
                           'where count>=? and count>digested_count and last_ts>=? order by count desc limit 50',
                           (min_count, now - interval * 2)).fetchall()
        if not rows:
            return '', []
        lines = ['[防篡改] %s 告警聚合摘要（主机 %s）' % (time.strftime('%H:%M'), socket.gethostname())]
        items = []
        for r in rows:
            lines.append('- %s x%d（%s ~ %s，示例: %s）' % (
                r['action'], r['count'],
                time.strftime('%H:%M:%S', time.localtime(r['first_ts'])),
                time.strftime('%H:%M:%S', time.localtime(r['last_ts'])),
                r['sample']))
            items.append({'action': r['action'], 'count': r['count'], 'sample': r['sample']})
            con.execute('update alert_agg set digested_count=? where k=?', (r['count'], r['k']))
        con.commit()
        con.execute('delete from alert_agg where last_ts<? and count<=digested_count', (now - 7 * 86400,))
        con.commit()
        return '\n'.join(lines), items
    finally:
        if own:
            con.close()


def push_alert_digest(cfg=None):
    """把聚合摘要推送到 Webhook；无内容返回 (True, 'empty')。"""
    own = cfg is None
    con = get_db()
    try:
        if cfg is None:
            cfg = load_config()
        text, items = alert_digest(con, cfg)
        if not text:
            return True, ''
        if not cfg.get('notify_enabled') or not (cfg.get('notify_url') or '').strip():
            return False, '未启用通知，摘要未推送'
        ok, msg = send_webhook(cfg, text, {'event': 'digest', 'items': items})
        return ok, msg
    finally:
        con.close()


# ---------------------------------------------------------------------------
# Guard：所有扫描 / 处置逻辑
# ---------------------------------------------------------------------------


class Guard(object):
    def __init__(self, source='scan', cfg=None):
        ensure_env()
        self.source = source
        self.cfg = cfg or load_config()
        self.con = get_db()
        self.stats = {'modified': 0, 'deleted': 0, 'created': 0, 'restored': 0,
                      'quarantined': 0, 'webshells': 0, 'scanned': 0}
        self.patterns = []
        self.ws_patterns = []
        self.reload()

    def close(self):
        try:
            self.con.close()
        except Exception:
            pass

    def reload(self):
        self.cfg = load_config()
        self.patterns = [r['pattern'] for r in self.con.execute('select pattern from excludes').fetchall()]
        self.ws_patterns = webshell_excludes(self.patterns)
        st = LAST_CONFIG_STATE
        if st.get('state') in ('bad', 'recovered', 'key_missing', 'unreadable'):
            self.alert(CONFIG_PATH, 'config_tamper', 'high',
                       '配置完整性校验失败（%s）：%s' % (st.get('state'), st.get('msg') or ''))

    def audit(self, event, path='', detail=''):
        """写入签名审计链（与告警表独立，记录所有关键操作）。"""
        ok, rid, _mac = audit_append(self.con, event, path, detail, self.source)
        return ok

    def is_excluded(self, path, kind='integrity'):
        pats = self.patterns if kind == 'integrity' else self.ws_patterns
        return path_excluded(path, pats)

    def is_locked(self, path):
        return self.con.execute('select 1 from locks where path=?', (path,)).fetchone() is not None

    # ---- 告警 -------------------------------------------------------------

    def alert(self, path, action, level='high', detail='', prov=None):
        now = int(time.time())
        prov = prov or {}
        # 学习模式：仅记录候选白名单，不产生告警与通知（高危事件除外）
        if action not in LEARN_SKIP_ACTIONS and action not in ('webshell', 'denied_open', 'denied_exec'):
            try:
                active, _left = learn_active(self.con)
                if active:
                    dup = self.con.execute(
                        'select 1 from learn_events where path=? and action=? and ts>=? limit 1',
                        (path, action, now - 60)).fetchone()
                    if dup is None:
                        learn_record(self.con, path, action, self.source)
                    audit_append(self.con, 'learn:' + action, path, (detail or '')[:400], self.source, ts=now)
                    return False
            except Exception:
                pass
        interval = int(self.cfg.get('min_alert_interval', 60))
        last = self.con.execute('select ts, action, detail from alerts where path=? order by id desc limit 1', (path,)).fetchone()
        if last is not None and last['action'] == action and last['detail'] == detail and now - last['ts'] < interval:
            return False
        ptext = ''
        try:
            import tg_fan as _fan
            ptext = _fan.prov_text(prov)
        except Exception:
            ptext = ''
        full_detail = (detail or '') + ((' ' + ptext) if ptext else '')
        self.con.execute(
            'insert into alerts(ts, path, action, level, detail, source, pid, uid, exe, cmd) values(?,?,?,?,?,?,?,?,?,?)',
            (now, path, action, level, full_detail[:2000], self.source,
             int(prov.get('pid') or 0), int(prov.get('uid', -1) if prov.get('uid') is not None else -1),
             str(prov.get('exe') or '')[:300], str(prov.get('cmd') or '')[:400]))
        self.con.commit()
        audit_append(self.con, 'alert:' + action, path, full_detail[:1900], self.source, ts=now)
        if level in ('high', 'medium'):
            should_notify, count = True, 1
            try:
                should_notify, count = alert_agg_bump(self.con, action, path, self.cfg, full_detail)
            except Exception:
                should_notify, count = True, 1
            if should_notify:
                suffix = ('（%d 秒内同目录已累计 %d 次同类事件）' % (int(self.cfg.get('agg_window', 300) or 300), count)) if count > 1 else ''
                notify_alert(self.cfg, path, action, full_detail + suffix, level)
        return True

    def record_access_hit(self, hit):
        """请求侧 Webshell 命中处理：落库 + 告警 + 可选联动隔离对应脚本。"""
        hid = review_access_hit(self.con, hit)
        if hid is None:
            return None
        target = hit.get('path') or ''
        detail = 'ip=%s method=%s score=%d rules=%s target=%s' % (
            hit.get('ip'), hit.get('method'), int(hit.get('score') or 0),
            ','.join((hit.get('hits') or [])[:6]), (hit.get('target') or '')[:300])
        self.alert(target, 'webshell_traffic', 'high', detail)
        # 联动：命中请求对应的脚本落盘内容也过一遍规则，达阈值直接隔离
        script = self._resolve_script(target)
        if script:
            try:
                res = self.webshell_check_file(script)
            except Exception:
                res = None
            if res and self.cfg.get('access_log_auto_quarantine') and not self.is_excluded(script, 'integrity'):
                ok, msg = self.quarantine(script, '请求侧 Webshell 命中 score=%d' % res[0])
                if ok:
                    self.alert(script, 'quarantined', 'medium', '请求侧命中联动隔离 score=%d' % res[0])
        return hid

    def _resolve_script(self, url_path):
        """把 URL 路径映射到磁盘上的脚本文件（按保护目录逐个拼接，存在的第一个）。"""
        if not url_path or not is_script_path(url_path):
            return ''
        rel = url_path.split('?', 1)[0].lstrip('/')
        roots = [r['path'].rstrip('/') for r in self.con.execute('select path from dirs where enabled=1').fetchall()]
        for root in roots:
            cand = os.path.normpath(os.path.join(root, rel))
            if os.path.isfile(cand) and cand.startswith(root + '/'):
                return cand
        return ''

    # ---- 备份库 -----------------------------------------------------------

    def vault_put(self, path, sha):
        if not sha:
            return False
        dst = vault_path(sha)
        if os.path.exists(dst):
            return True
        try:
            if os.path.getsize(path) > int(self.cfg.get('vault_max_size', 5 * 1024 * 1024)):
                return False
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            tmp = dst + '.tmp.%d' % os.getpid()
            shutil.copyfile(path, tmp)
            if sha256_file(tmp) != sha:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                return False
            os.replace(tmp, dst)
            return True
        except Exception:
            return False

    def restore_from_vault(self, path, rec):
        sha = rec['sha256']
        src = vault_path(sha)
        if not os.path.exists(src):
            return False, '备份库中无该文件副本（文件可能超过单文件备份上限或基线建立于旧版本）'
        parent = os.path.dirname(path) or '/'
        tmp = None
        try:
            if not os.path.isdir(parent):
                os.makedirs(parent, exist_ok=True)
            if os.path.lexists(path) and is_immutable(path):
                chattr(path, '-i')
            tmp = os.path.join(parent, '.tg_restore.%d.%s' % (os.getpid(), os.path.basename(path)))
            shutil.copyfile(src, tmp)
            if sha256_file(tmp) != sha:
                os.unlink(tmp)
                return False, '备份副本校验失败'
            try:
                os.chmod(tmp, int(rec['mode']))
            except OSError:
                pass
            try:
                if hasattr(os, 'geteuid') and os.geteuid() == 0:
                    os.chown(tmp, int(rec['uid']), int(rec['gid']))
            except OSError:
                pass
            os.replace(tmp, path)
            tmp = None
            try:
                ns = int(rec['mtime_ns'])
                os.utime(path, ns=(ns, ns))
            except OSError:
                pass
            try:
                st = os.lstat(path)
                self.con.execute('update baseline set inode=?, mtime_ns=?, size=?, mode=?, uid=?, gid=? where path=?',
                                 (st.st_ino, st.st_mtime_ns, st.st_size, stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, path))
                self.con.commit()
            except OSError:
                pass
            if self.is_locked(path) or self.cfg.get('auto_lock_on_tamper'):
                chattr(path, '+i')
            return True, '已从备份恢复'
        except Exception as e:
            if tmp and os.path.exists(tmp):
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
            return False, '恢复失败: %s' % e

    # ---- Webshell 检测 ----------------------------------------------------

    def webshell_check_file(self, path, st=None):
        """命中阈值返回 (score, [rules]) 并落库 + 告警；否则返回 None。"""
        name = os.path.basename(path).lower()
        ext = os.path.splitext(name)[1]
        special = name in ('.user.ini', '.htaccess')
        if ext not in SCRIPT_EXTS and not special:
            return None
        try:
            if st is None:
                st = os.lstat(path)
            if not stat.S_ISREG(st.st_mode):
                return None
            if st.st_size > 2 * 1024 * 1024:
                return None
            with open(path, 'rb') as f:
                data = f.read(int(self.cfg.get('max_content_scan', 256 * 1024)))
        except OSError:
            return None
        if b'\x00' in data[:2048]:
            return None
        text = data.decode('utf-8', 'ignore')
        res = analyze_script_ex(name, text, yara_enabled=bool(self.cfg.get('yara_enabled', True)))
        score, hits = res['score'], res['hits']
        if score < int(self.cfg.get('webshell_threshold', 6)):
            return None
        sha = sha256_file(path) or ''
        exists = self.con.execute('select id from webshells where path=? and sha256=? and handled=0', (path, sha)).fetchone()
        if not exists:
            self.con.execute('insert into webshells(ts, path, sha256, score, rules) values(?, ?, ?, ?, ?)',
                             (int(time.time()), path, sha, score, ','.join(hits)))
            self.con.commit()
            self.alert(path, 'webshell', 'high', 'score=%d rules=%s' % (score, ','.join(hits[:8])))
        return score, hits

    # ---- 篡改处置 ---------------------------------------------------------

    def handle_modified(self, path, rec, st, new_sha, prov=None):
        detail = 'sha256 %s -> %s size=%d' % ((rec['sha256'] or '')[:12], (new_sha or '')[:12], st.st_size)
        ws = self.webshell_check_file(path, st)
        quarantined = False
        if ws and self.cfg.get('webshell_auto_quarantine'):
            ok, msg = self.quarantine(path, 'webshell score=%d rules=%s' % (ws[0], ','.join(ws[1][:6])))
            if ok:
                quarantined = True
                self.alert(path, 'quarantined', 'medium', 'Webshell 已自动隔离 score=%d' % ws[0], prov)
        if self.cfg.get('mode') == 'restore':
            ok, msg = self.restore_from_vault(path, rec)
            if ok:
                self.alert(path, 'modified', 'high', detail, prov)
                self.alert(path, 'restored', 'high', '已从备份恢复 sha256=%s' % (rec['sha256'] or '')[:12], prov)
                self.stats['restored'] += 1
                return
            note = '；已自动恢复失败: %s' % msg
            if quarantined:
                note += '（篡改文件已隔离）'
            self.alert(path, 'modified', 'high', detail + note, prov)
            self.stats['modified'] += 1
            return
        self.alert(path, 'modified', 'high', detail + ('；已隔离篡改文件' if quarantined else ''), prov)
        self.stats['modified'] += 1

    def handle_created(self, path, st, sha, prov=None):
        ws = self.webshell_check_file(path, st)
        if ws and self.cfg.get('webshell_auto_quarantine'):
            ok, msg = self.quarantine(path, 'webshell score=%d rules=%s' % (ws[0], ','.join(ws[1][:6])))
            if ok:
                self.alert(path, 'quarantined', 'medium', '新增 Webshell 已自动隔离 score=%d' % ws[0], prov)
                self.stats['quarantined'] += 1
                return
        if self.cfg.get('auto_remove_new') and not self.is_excluded(path, 'integrity'):
            ok, msg = self.quarantine(path, '新增文件自动隔离')
            if ok:
                self.alert(path, 'quarantined', 'medium', '新增文件已自动隔离', prov)
                self.stats['quarantined'] += 1
                return
        self.alert(path, 'created', 'medium', '新增文件 size=%d sha256=%s' % (st.st_size, (sha or '')[:12]), prov)
        self.stats['created'] += 1

    def handle_deleted(self, path, rec, prov=None):
        if self.cfg.get('mode') == 'restore':
            ok, msg = self.restore_from_vault(path, rec)
            if ok:
                self.alert(path, 'deleted', 'high', '文件被删除', prov)
                self.alert(path, 'restored', 'high', '已从备份恢复 sha256=%s' % (rec['sha256'] or '')[:12], prov)
                self.stats['restored'] += 1
                return
            self.alert(path, 'deleted', 'high', '文件被删除；已自动恢复失败: %s' % msg, prov)
        else:
            self.alert(path, 'deleted', 'high', '文件被删除', prov)
        self.stats['deleted'] += 1

    def handle_attrib(self, path, rec, st, prov=None):
        detail = 'mode %o -> %o uid %d -> %d gid %d -> %d' % (
            int(rec['mode']), stat.S_IMODE(st.st_mode), int(rec['uid']), st.st_uid, int(rec['gid']), st.st_gid)
        self.alert(path, 'attrib', 'low', detail, prov)
        self.con.execute('update baseline set mode=?, uid=?, gid=?, inode=?, mtime_ns=?, size=? where path=?',
                         (stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, st.st_ino, st.st_mtime_ns, st.st_size, path))
        self.con.commit()

    # ---- 单个路径校验（守护进程 inotify 事件入口） -------------------------

    def _window_accept(self, norm, prov=None):
        """放行窗口内的变更：直接接受为新基线（已备份到 vault），不告警。"""
        try:
            st = os.lstat(norm)
        except OSError:
            return
        if not stat.S_ISREG(st.st_mode) or st.st_size > int(self.cfg.get('hash_max_size', 20 * 1024 * 1024)):
            return
        sha, fp = sha256_and_fp(norm)
        if not sha:
            return
        self.vault_put(norm, sha)
        self.con.execute(
            'insert or replace into baseline(path, sha256, fp, size, mode, mtime_ns, uid, gid, inode, updated_at) values(?,?,?,?,?,?,?,?,?,?)',
            (norm, sha, fp, st.st_size, stat.S_IMODE(st.st_mode), st.st_mtime_ns, st.st_uid, st.st_gid, st.st_ino, int(time.time())))
        self.con.execute('update alerts set handled=1, handled_at=? where path=? and handled=0', (int(time.time()), norm))
        self.con.commit()
        self.audit('allow_window', norm, '放行窗口内变更已自动接受为新基线 sha256=%s' % sha[:12])

    def verify_path(self, path, prov=None):
        if not path:
            return
        norm = path.rstrip('/') or '/'
        name = os.path.basename(norm)
        if name.startswith('.tg_restore.'):
            return
        # 临时放行窗口：期内该路径的变更直接接受为新基线，不告警（用于发布 / 升级窗口）
        try:
            win = allow_window_match(self.con, norm)
        except Exception:
            win = None
        if win is not None:
            if os.path.isfile(norm):
                self._window_accept(norm, prov)
            return
        if self.is_excluded(norm, 'integrity'):
            # 白名单路径不做完整性校验，但脚本文件仍做 Webshell 检测（覆盖上传目录）
            if not path_excluded(norm, self.ws_patterns) and is_script_path(norm):
                try:
                    st = os.lstat(norm)
                    if stat.S_ISREG(st.st_mode):
                        self.webshell_check_file(norm, st)
                except OSError:
                    pass
            return
        try:
            st = os.lstat(norm)
        except OSError:
            st = None
        rec = self.con.execute('select * from baseline where path=?', (norm,)).fetchone()
        if st is None:
            if rec is not None:
                self.handle_deleted(norm, rec, prov)
            else:
                rows = self.con.execute('select * from baseline where path like ?',
                                        (norm.rstrip('/\\') + os.sep + '%',)).fetchall()
                for r in rows:
                    if not os.path.exists(r['path']):
                        self.handle_deleted(r['path'], r, prov)
            return
        if stat.S_ISDIR(st.st_mode) or not stat.S_ISREG(st.st_mode):
            return
        # 文件锁失锁自愈
        if self.is_locked(norm):
            if not is_immutable(norm):
                okc, cerr = chattr(norm, '+i')
                if okc:
                    self.alert(norm, 'lock_restored', 'high', 'chattr +i 不可变属性被移除，已重新加锁', prov)
                else:
                    self.alert(norm, 'lock_lost', 'high', 'chattr +i 不可变属性被移除且重新加锁失败: %s' % cerr, prov)
        if rec is None:
            if st.st_size > int(self.cfg.get('hash_max_size', 20 * 1024 * 1024)):
                return
            sha = sha256_file(norm)
            if sha:
                self.handle_created(norm, st, sha, prov)
            return
        if (st.st_size == rec['size'] and st.st_mtime_ns == rec['mtime_ns']
                and stat.S_IMODE(st.st_mode) == rec['mode'] and st.st_uid == rec['uid']
                and st.st_gid == rec['gid'] and st.st_ino == rec['inode']):
            return
        if st.st_size > int(self.cfg.get('hash_max_size', 20 * 1024 * 1024)):
            return
        if baseline_unchanged_by_fp(norm, rec):
            # 快速指纹一致：内容未变（仅时间戳/元数据变化），跳过 sha256 重算
            if (stat.S_IMODE(st.st_mode) != rec['mode'] or st.st_uid != rec['uid'] or st.st_gid != rec['gid']):
                self.handle_attrib(norm, rec, st, prov)
            else:
                self.con.execute('update baseline set mtime_ns=?, inode=? where path=?', (st.st_mtime_ns, st.st_ino, norm))
                self.con.commit()
            return
        sha = sha256_file(norm)
        if sha is None:
            return
        if sha == rec['sha256']:
            if (stat.S_IMODE(st.st_mode) != rec['mode'] or st.st_uid != rec['uid'] or st.st_gid != rec['gid']):
                self.handle_attrib(norm, rec, st, prov)
            else:
                self.con.execute('update baseline set mtime_ns=?, inode=? where path=?', (st.st_mtime_ns, st.st_ino, norm))
                self.con.commit()
            return
        self.handle_modified(norm, rec, st, sha, prov)

    # ---- 全量扫描 ---------------------------------------------------------

    def scan(self):
        t0 = time.time()
        self.reload()
        self.stats = {'modified': 0, 'deleted': 0, 'created': 0, 'restored': 0,
                      'quarantined': 0, 'webshells': 0, 'scanned': 0}
        baseline = {}
        for row in self.con.execute('select * from baseline').fetchall():
            baseline[row['path']] = row
        seen = set()
        for path in iter_protected_files(self.con, self.cfg, self.patterns):
            seen.add(path)
            self.stats['scanned'] += 1
            rec = baseline.get(path)
            try:
                st = os.lstat(path)
            except OSError:
                continue
            if rec is None:
                sha = sha256_file(path)
                if sha:
                    self.handle_created(path, st, sha)
                continue
            if (st.st_size == rec['size'] and st.st_mtime_ns == rec['mtime_ns']
                    and stat.S_IMODE(st.st_mode) == rec['mode'] and st.st_uid == rec['uid']
                    and st.st_gid == rec['gid']):
                continue
            if baseline_unchanged_by_fp(path, rec):
                # 快速指纹一致：内容未变（仅时间戳/元数据变化），跳过 sha256 重算
                if (stat.S_IMODE(st.st_mode) != rec['mode'] or st.st_uid != rec['uid'] or st.st_gid != rec['gid']):
                    self.handle_attrib(path, rec, st)
                else:
                    self.con.execute('update baseline set mtime_ns=?, inode=? where path=?', (st.st_mtime_ns, st.st_ino, path))
                    self.con.commit()
                continue
            sha = sha256_file(path)
            if sha is None:
                continue
            if sha == rec['sha256']:
                if (stat.S_IMODE(st.st_mode) != rec['mode'] or st.st_uid != rec['uid'] or st.st_gid != rec['gid']):
                    self.handle_attrib(path, rec, st)
                else:
                    self.con.execute('update baseline set mtime_ns=?, inode=? where path=?', (st.st_mtime_ns, st.st_ino, path))
                    self.con.commit()
                continue
            self.handle_modified(path, rec, st, sha)
        # 已删除的基线文件
        for path in baseline:
            if path in seen:
                continue
            if not os.path.exists(path):
                self.handle_deleted(path, baseline[path])
        self.stats['webshells'] = self.con.execute('select count(*) c from webshells where handled=0').fetchone()['c']
        set_meta(self.con, 'last_scan', str(int(time.time())))
        set_meta(self.con, 'last_scan_summary', tg_opt.json_dumps(self.stats, ensure_ascii=False))
        result = dict(self.stats)
        result['elapsed'] = round(time.time() - t0, 2)
        self.audit('scan', '', tg_opt.json_dumps(result, ensure_ascii=False))
        return result

    # ---- 基线 -------------------------------------------------------------

    def build_baseline(self, rebuild=False):
        t0 = time.time()
        self.reload()
        if rebuild:
            self.con.execute('delete from baseline')
            self.con.commit()
        existing = {}
        for row in self.con.execute('select path, sha256, size, mtime_ns from baseline').fetchall():
            existing[row['path']] = row
        seen = set()
        n_new = n_changed = n_same = n_fail = 0
        i = 0
        for path in iter_protected_files(self.con, self.cfg, self.patterns):
            seen.add(path)
            i += 1
            try:
                st = os.lstat(path)
            except OSError:
                continue
            old = existing.get(path)
            if old is not None and old['size'] == st.st_size and old['mtime_ns'] == st.st_mtime_ns and os.path.exists(vault_path(old['sha256'])):
                n_same += 1
                continue
            sha, fp = sha256_and_fp(path)
            if not sha:
                n_fail += 1
                continue
            self.vault_put(path, sha)
            self.con.execute(
                'insert or replace into baseline(path, sha256, fp, size, mode, mtime_ns, uid, gid, inode, updated_at) values(?,?,?,?,?,?,?,?,?,?)',
                (path, sha, fp, st.st_size, stat.S_IMODE(st.st_mode), st.st_mtime_ns, st.st_uid, st.st_gid, st.st_ino, int(time.time())))
            if old is None:
                n_new += 1
            elif old['sha256'] != sha:
                n_changed += 1
            else:
                n_same += 1
            if i % 300 == 0:
                self.con.commit()
        self.con.commit()
        stale = 0
        for path in existing:
            if path not in seen:
                self.con.execute('delete from baseline where path=?', (path,))
                stale += 1
        self.con.commit()
        if rebuild:
            self._vault_gc()
        now = int(time.time())
        set_meta(self.con, 'baseline_at', str(now))
        vault_stats(self.con, force=True)
        res = {'files': len(seen), 'new': n_new, 'changed': n_changed, 'same': n_same,
               'skipped_deleted': stale, 'failed': n_fail, 'elapsed': round(time.time() - t0, 2)}
        self.audit('baseline_rebuild' if rebuild else 'baseline', '', tg_opt.json_dumps(res, ensure_ascii=False))
        return res

    def _vault_gc(self):
        used = set()
        for row in self.con.execute('select distinct sha256 from baseline').fetchall():
            used.add(row['sha256'])
        if not os.path.isdir(VAULT_DIR):
            return
        for dirpath, _dirnames, filenames in os.walk(VAULT_DIR):
            for fn in filenames:
                if fn in used:
                    continue
                if '.tmp.' in fn:
                    continue
                try:
                    os.unlink(os.path.join(dirpath, fn))
                except OSError:
                    pass

    def accept(self, path):
        path = os.path.normpath(path)
        now = int(time.time())
        if not os.path.lexists(path):
            self.con.execute('delete from baseline where path=?', (path,))
            self.con.execute('update alerts set handled=1, handled_at=? where path=? and handled=0', (now, path))
            self.con.commit()
            self.audit('accept', path, '接受删除并移除基线')
            return True, '已接受删除并移除基线'
        try:
            st = os.lstat(path)
        except OSError as e:
            return False, str(e)
        if stat.S_ISDIR(st.st_mode) or not stat.S_ISREG(st.st_mode):
            return False, '仅支持普通文件'
        sha, fp = sha256_and_fp(path)
        if not sha:
            return False, '无法读取文件'
        self.vault_put(path, sha)
        self.con.execute(
            'insert or replace into baseline(path, sha256, fp, size, mode, mtime_ns, uid, gid, inode, updated_at) values(?,?,?,?,?,?,?,?,?,?)',
            (path, sha, fp, st.st_size, stat.S_IMODE(st.st_mode), st.st_mtime_ns, st.st_uid, st.st_gid, st.st_ino, now))
        self.con.execute('update alerts set handled=1, handled_at=? where path=? and handled=0', (now, path))
        self.con.commit()
        self.audit('accept', path, '接受当前文件为新基线 sha256=%s' % sha[:12])
        vault_stats(self.con, force=True)
        return True, '已接受当前文件为新基线'

    def restore_path(self, path):
        path = os.path.normpath(path)
        rec = self.con.execute('select * from baseline where path=?', (path,)).fetchone()
        if rec is None:
            return False, '基线中没有该文件，无法从备份恢复'
        ok, msg = self.restore_from_vault(path, rec)
        if ok:
            self.alert(path, 'restored', 'high', '手动恢复 sha256=%s' % (rec['sha256'] or '')[:12])
            self.audit('restore', path, '手动从备份恢复 sha256=%s' % (rec['sha256'] or '')[:12])
            self.con.execute('update alerts set handled=1, handled_at=? where path=? and handled=0', (int(time.time()), path))
            self.con.commit()
            return True, '已从备份恢复'
        self.alert(path, 'restore_failed', 'high', '手动恢复失败: %s' % msg)
        return False, msg

    # ---- 文件锁 -----------------------------------------------------------

    def lock_path(self, path):
        path = os.path.normpath(path)
        if not os.path.exists(path):
            return False, '文件不存在'
        try:
            st = os.lstat(path)
        except OSError as e:
            return False, str(e)
        if not stat.S_ISREG(st.st_mode):
            return False, '仅支持对普通文件加锁（不支持目录、符号链接）'
        if not self.con.execute('select 1 from baseline where path=?', (path,)).fetchone():
            sha, fp = sha256_and_fp(path)
            if not sha:
                return False, '无法读取文件'
            self.vault_put(path, sha)
            self.con.execute(
                'insert or replace into baseline(path, sha256, fp, size, mode, mtime_ns, uid, gid, inode, updated_at) values(?,?,?,?,?,?,?,?,?,?)',
                (path, sha, fp, st.st_size, stat.S_IMODE(st.st_mode), st.st_mtime_ns, st.st_uid, st.st_gid, st.st_ino, int(time.time())))
        ok, msg = chattr(path, '+i')
        if not ok:
            self.con.commit()
            return False, 'chattr +i 失败：%s（需 root 权限，且文件系统需支持不可变属性，如 ext4/xfs）' % msg
        self.con.execute('insert or replace into locks(path, locked_at) values(?, ?)', (path, int(time.time())))
        self.con.commit()
        self.audit('lock', path, 'chattr +i 加锁')
        return True, '已加锁：任何进程（包括 root）在解锁前均无法修改或删除该文件'

    def unlock_path(self, path):
        path = os.path.normpath(path)
        if os.path.lexists(path):
            if is_immutable(path):
                ok, msg = chattr(path, '-i')
                if not ok:
                    return False, 'chattr -i 失败：%s' % msg
        self.con.execute('delete from locks where path=?', (path,))
        self.con.commit()
        self.audit('unlock', path, '解除文件锁')
        return True, '已解锁'

    # ---- 隔离区 -----------------------------------------------------------

    def quarantine(self, path, reason):
        path = os.path.normpath(path)
        if os.path.islink(path) or not os.path.isfile(path):
            return False, '非普通文件，无法隔离'
        day = time.strftime('%Y%m%d')
        qdir = os.path.join(QUARANTINE_DIR, day)
        sha = sha256_file(path) or 'nohash'
        try:
            os.makedirs(qdir, exist_ok=True)
            dst = os.path.join(qdir, '%d_%s_%s.quar' % (int(time.time() * 1000), sha[:8], os.path.basename(path)))
            if is_immutable(path):
                chattr(path, '-i')
            shutil.move(path, dst)
            size = os.path.getsize(dst)
            self.con.execute('insert into quarantine(ts, orig_path, qpath, sha256, size, reason) values(?,?,?,?,?,?)',
                             (int(time.time()), path, dst, sha, size, reason or ''))
            self.con.commit()
            self.audit('quarantine', path, (reason or '')[:200] + ' -> ' + dst)
            return True, dst
        except Exception as e:
            return False, '隔离失败: %s' % e

    def restore_quarantine(self, qid):
        row = self.con.execute('select * from quarantine where id=?', (qid,)).fetchone()
        if row is None:
            return False, '记录不存在'
        if not os.path.exists(row['qpath']):
            return False, '隔离文件已不存在'
        orig = row['orig_path']
        if os.path.lexists(orig):
            return False, '原路径已存在文件，请先处理后再恢复'
        try:
            parent = os.path.dirname(orig)
            if parent and not os.path.isdir(parent):
                os.makedirs(parent, exist_ok=True)
            shutil.move(row['qpath'], orig)
            self.con.execute('update quarantine set restored=1 where id=?', (qid,))
            self.con.commit()
            self.audit('quarantine_restore', orig, '从隔离区恢复 id=%d' % qid)
            return True, '已恢复到原路径'
        except Exception as e:
            return False, '恢复失败: %s' % e

    def delete_quarantine(self, qid):
        row = self.con.execute('select * from quarantine where id=?', (qid,)).fetchone()
        if row is None:
            return False, '记录不存在'
        try:
            if os.path.exists(row['qpath']):
                os.unlink(row['qpath'])
            self.con.execute('delete from quarantine where id=?', (qid,))
            self.con.commit()
            self.audit('quarantine_delete', row['orig_path'], '彻底删除隔离文件 id=%d' % qid)
            return True, '已删除隔离文件'
        except Exception as e:
            return False, str(e)

    # ---- Webshell 全量扫描 -------------------------------------------------

    def scan_webshells(self):
        self.reload()
        n = found = quarantined = 0
        seen = set()
        roots = [r['path'] for r in self.con.execute('select path from dirs where enabled=1 order by id').fetchall()]

        def handle(full):
            nonlocal n, found, quarantined
            if full in seen:
                return
            if not is_script_path(full):
                return
            if path_excluded(full, self.ws_patterns):
                return
            seen.add(full)
            try:
                st = os.lstat(full)
            except OSError:
                return
            if not stat.S_ISREG(st.st_mode):
                return
            n += 1
            res = self.webshell_check_file(full, st)
            if not res:
                return
            found += 1
            if self.cfg.get('webshell_auto_quarantine'):
                ok, msg = self.quarantine(full, 'webshell score=%d rules=%s' % (res[0], ','.join(res[1][:6])))
                if ok:
                    quarantined += 1
                    self.con.execute('update webshells set handled=1, quarantined=1 where path=? and handled=0', (full,))
                    self.con.commit()
                    self.alert(full, 'quarantined', 'medium', 'Webshell 已隔离 score=%d' % res[0])

        for root in roots:
            if not os.path.exists(root):
                continue
            if os.path.isfile(root):
                handle(root)
                continue
            for dirpath, dirnames, filenames in os.walk(root):
                pruned = []
                for d in dirnames:
                    full_d = os.path.join(dirpath, d)
                    if os.path.islink(full_d):
                        continue
                    if path_excluded(full_d, self.ws_patterns) or path_excluded(full_d + '/x', self.ws_patterns):
                        continue
                    pruned.append(d)
                dirnames[:] = pruned
                for fn in filenames:
                    handle(os.path.join(dirpath, fn))
        set_meta(self.con, 'last_shell_scan', str(int(time.time())))
        return {'scanned': n, 'found': found, 'quarantined': quarantined}


# ---------------------------------------------------------------------------
# 统计
# ---------------------------------------------------------------------------

def vault_stats(con=None, force=False):
    own = con is None
    if own:
        con = get_db()
    now = int(time.time())
    ts = int(get_meta(con, 'vault_stats_ts', '0') or 0)
    if not force and ts and now - ts < 120:
        return {'files': int(get_meta(con, 'vault_files', '0') or 0), 'size': int(get_meta(con, 'vault_size', '0') or 0)}
    files = 0
    size = 0
    if os.path.isdir(VAULT_DIR):
        for dirpath, _dirnames, filenames in os.walk(VAULT_DIR):
            for fn in filenames:
                if '.tmp.' in fn:
                    continue
                try:
                    size += os.path.getsize(os.path.join(dirpath, fn))
                    files += 1
                except OSError:
                    pass
    set_meta(con, 'vault_stats_ts', str(now))
    set_meta(con, 'vault_files', str(files))
    set_meta(con, 'vault_size', str(size))
    if own:
        con.close()
    return {'files': files, 'size': size}


def overview():
    ensure_env()
    con = get_db()
    cfg = load_config()
    try:
        total_files = con.execute('select count(*) c from baseline').fetchone()['c']
        total_size = con.execute('select coalesce(sum(size), 0) s from baseline').fetchone()['s']
        baseline_at = int(get_meta(con, 'baseline_at', '0') or 0)
        last_scan = int(get_meta(con, 'last_scan', '0') or 0)
        last_shell_scan = int(get_meta(con, 'last_shell_scan', '0') or 0)
        try:
            last_summary = json.loads(get_meta(con, 'last_scan_summary', '{}'))
        except Exception:
            last_summary = {}
        now = int(time.time())
        c = {
            'unhandled_alerts': con.execute('select count(*) c from alerts where handled=0').fetchone()['c'],
            'alerts_24h': con.execute('select count(*) c from alerts where ts>=?', (now - 86400,)).fetchone()['c'],
            'unhandled_webshells': con.execute('select count(*) c from webshells where handled=0').fetchone()['c'],
            'locks': con.execute('select count(*) c from locks').fetchone()['c'],
            'protected_dirs': con.execute('select count(*) c from dirs where enabled=1').fetchone()['c'],
            'quarantine': con.execute('select count(*) c from quarantine where restored=0').fetchone()['c'],
            'excludes': con.execute('select count(*) c from excludes').fetchone()['c'],
            'access_hits_24h': con.execute('select count(*) c from access_hits where ts>=?', (now - 86400,)).fetchone()['c'],
            'defend_rules': con.execute('select count(*) c from defend_rules where enabled=1').fetchone()['c'],
            'allow_windows': con.execute('select count(*) c from allow_windows where expires_at=0 or expires_at>?', (now,)).fetchone()['c'],
        }
        recent = [dict(r) for r in con.execute('select * from alerts order by id desc limit 8').fetchall()]
        task = con.execute('select * from tasks order by id desc limit 1').fetchone()
        task_d = dict(task) if task is not None else None
        if task_d is not None:
            try:
                task_d['result_data'] = json.loads(task_d['result']) if task_d['result'] else None
            except Exception:
                task_d['result_data'] = None
        vs = vault_stats(con)
        try:
            sec = security_status(con)
        except Exception as e:
            sec = {'ok': False, 'problems': ['安全状态检查失败: %s' % e]}
        try:
            sysinfo = system_info()
        except Exception:
            sysinfo = {}
        try:
            daemon_res = daemon_resource()
        except Exception:
            daemon_res = {'available': False}
        try:
            depst = deps_status()
        except Exception:
            depst = {}
        yst = depst.get('yara') or {}
        fh = depst.get('fast_hash') or {}
        engine = {
            'yara': {
                'available': bool((depst.get('modules') or {}).get('yara', {}).get('available', False)),
                'enabled': bool(cfg.get('yara_enabled', True)),
                'compiled': bool(yst.get('compiled')),
                'count': int(yst.get('count') or 0),
                'source': yst.get('source', 'none'),
                'sig_ok': yst.get('sig_ok'),
                'error': yst.get('error', ''),
            },
            'fast_hash': {'enabled': bool(cfg.get('fast_hash_enabled', True)),
                          'engine': fh.get('engine', ''), 'active': fh.get('active', '')},
            'orjson': bool((depst.get('modules') or {}).get('orjson', {}).get('available', False)),
            'psutil': bool((depst.get('modules') or {}).get('psutil', {}).get('available', False)),
        }
        return {
            'version': VERSION,
            'daemon': daemon_status(),
            'daemon_res': daemon_res,
            'sys': sysinfo,
            'engine': engine,
            'mode': cfg.get('mode', 'restore'),
            'baseline': {'files': total_files, 'size': total_size, 'baseline_at': baseline_at,
                         'vault_files': vs['files'], 'vault_size': vs['size']},
            'counts': c,
            'recent_alerts': recent,
            'task': task_d,
            'last_scan': last_scan,
            'last_scan_summary': last_summary,
            'last_shell_scan': last_shell_scan,
            'security': {
                'ok': sec.get('ok', False),
                'problems': sec.get('problems', []),
                'key_ok': bool((sec.get('key') or {}).get('ok')),
                'selfcheck': (sec.get('selfcheck') or {}).get('state', ''),
                'selfcheck_reason': (sec.get('selfcheck') or {}).get('reason', ''),
                'config': (sec.get('config') or {}).get('state', ''),
                'config_msg': (sec.get('config') or {}).get('msg', ''),
                'audit_ok': bool((sec.get('audit') or {}).get('chain_ok')),
                'audit_msg': (sec.get('audit') or {}).get('chain_msg', ''),
                'audit_total': (sec.get('audit') or {}).get('total', 0),
                'audit_head_id': (sec.get('audit') or {}).get('head_id', 0),
                'heartbeat': sec.get('heartbeat') or {},
                'watchdog': sec.get('watchdog') or {},
                'fanotify': sec.get('fanotify') or {},
                'learn': (sec.get('learn') or {}).get('active', False),
                'rules': {'count': (sec.get('rules') or {}).get('count', 0),
                          'source': (sec.get('rules') or {}).get('source', 'builtin'),
                          'sig_ok': (sec.get('rules') or {}).get('sig_ok')},
                'yara': {'available': bool((depst.get('modules') or {}).get('yara', {}).get('available', False)),
                         'enabled': bool(cfg.get('yara_enabled', True)),
                         'count': int((sec.get('yara') or {}).get('count') or 0),
                         'sig_ok': (sec.get('yara') or {}).get('sig_ok')},
            },
        }
    finally:
        con.close()
