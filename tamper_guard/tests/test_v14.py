# -*- coding: utf-8 -*-
"""tamper_guard v1.4 回归测试（pytest）：可选增强引擎 yara / blake3 / xxhash / psutil / orjson
以及全部降级路径。

运行：
    python -m pytest -q            # 在插件目录下执行
    python tests/run_tests.py      # 统一入口（优先调用 pytest）
"""
import os
import sys
import json
import time
import shutil
import tempfile

import pytest

_HERE = os.path.dirname(os.path.abspath(__file__))
_PLUGIN = os.path.dirname(_HERE)
if _PLUGIN not in sys.path:
    sys.path.insert(0, _PLUGIN)

if not os.environ.get('TG_DATA_DIR'):
    os.environ['TG_DATA_DIR'] = os.path.join(tempfile.mkdtemp(prefix='tg_v14_'), 'data')

import tg_core as core   # noqa: E402
import tg_opt            # noqa: E402


def _reset_caches():
    core._WS_CACHE.update({'sig': None, 'rules': None, 'meta': {}, 'error': ''})
    core._YARA_CACHE.update({'sig': None, 'compiled': None, 'meta': {}, 'error': '', 'loaded': False})
    core._YARA_SWITCH['ts'] = 0.0
    core._FP_SWITCH['ts'] = 0.0


@pytest.fixture()
def env(tmp_path):
    """独立沙箱：规则目录、数据库表与配置全部重置。"""
    core.RULES_DIR = str(tmp_path / 'rules')
    core.WS_RULES_FILE = os.path.join(core.RULES_DIR, 'webshell.json')
    core.YARA_DIR = os.path.join(core.RULES_DIR, 'yara')
    core.YARA_RULES_FILE = os.path.join(core.YARA_DIR, 'webshell.yar')
    _reset_caches()
    try:
        core.ensure_key(True)
    except Exception:
        pass
    core.ensure_env()
    con = core.get_db()
    try:
        for t in ('dirs', 'excludes', 'alerts', 'audit_log', 'webshells', 'learn_events',
                  'allow_windows', 'alert_agg', 'access_hits', 'baseline', 'locks'):
            con.execute('delete from %s' % t)
        con.execute("delete from meta where k like 'learn_%'")
        con.commit()
    finally:
        con.close()
    root = tmp_path / 'root'
    root.mkdir()
    con = core.get_db()
    try:
        con.execute('insert into dirs(path, recursive, enabled, added_at) values(?,1,1,?)',
                    (str(root), int(time.time())))
        con.commit()
    finally:
        con.close()
    cfg = core.default_config()
    cfg['mode'] = 'monitor'
    core.save_config(cfg)
    _reset_caches()
    yield {'root': str(root), 'tmp': str(tmp_path)}
    _reset_caches()


def _mkfile(root, rel, content):
    p = os.path.normpath(os.path.join(root, *rel.split('/')))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, 'w', encoding='utf-8') as f:
        f.write(content)
    return p


# ---------------------------------------------------------------------------
# 依赖探测 / orjson
# ---------------------------------------------------------------------------

def test_deps_status_lists_all_modules(env):
    st = core.deps_status()
    mods = st.get('modules') or {}
    assert set(mods.keys()) >= {'yara', 'blake3', 'xxhash', 'psutil', 'orjson'}
    for name, m in mods.items():
        assert 'available' in m and 'pip' in m and 'purpose' in m and 'fallback' in m
    assert st.get('fast_hash', {}).get('engine') in ('blake3', 'xxhash', '')
    assert 'pip' in (st.get('install_hint') or '')
    assert isinstance(st.get('yara'), dict)


def test_orjson_roundtrip_and_fallbacks(env):
    obj = {'b': 1, 'a': [1, 2, {'k': '中文'}], 'c': None}
    text = tg_opt.json_dumps(obj)
    assert json.loads(text) == obj
    assert tg_opt.json_loads(text) == obj
    # 非字符串 key：orjson 会抛错，应自动回退标准库 json
    raw = tg_opt.json_dumps({1: 'x'})
    assert json.loads(raw) == {'1': 'x'}
    # ensure_ascii=True：必须走标准库并转义
    esc = tg_opt.json_dumps({'k': '中文'}, ensure_ascii=True)
    assert esc.isascii()


def test_canonical_stable_regardless_of_orjson(env):
    # canonical 用于 HMAC 签名，必须与标准库 json 输出逐字节一致
    obj = {'z': 1, 'a': ['中文', None, 2]}
    std = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(',', ':'))
    assert core.canonical(obj) == std
    assert core.hmac_sign('k', 'audit:' + core.canonical(obj)) == core.hmac_sign('k', 'audit:' + std)


# ---------------------------------------------------------------------------
# 快速指纹（blake3 / xxhash）
# ---------------------------------------------------------------------------

def test_fast_hash_engines_and_fallbacks(env, tmp_path, monkeypatch):
    p = str(tmp_path / 'f.bin')
    with open(p, 'wb') as f:
        f.write(b'hello blake3' * 100)

    engines = []
    if tg_opt.avail('blake3'):
        engines.append('blake3')
        import blake3  # noqa: F401
        e, fp = tg_opt.fast_hash_file(p)
        assert e == 'blake3'
        assert fp == __import__('blake3').blake3(open(p, 'rb').read()).hexdigest()
    if tg_opt.avail('xxhash'):
        engines.append('xxhash')
        monkeypatch.setitem(tg_opt._LOADED, 'blake3', None)
        e2, fp2 = tg_opt.fast_hash_file(p)
        assert e2 == 'xxhash' and len(fp2) == 16
    if not engines:
        pytest.skip('未安装 blake3 / xxhash')

    # 两者都缺失：返回空，上层回退 sha256
    monkeypatch.setitem(tg_opt._LOADED, 'blake3', None)
    monkeypatch.setitem(tg_opt._LOADED, 'xxhash', None)
    assert tg_opt.fast_hash_engine() == ''
    assert tg_opt.fast_hash_file(p) == ('', '')
    _reset_caches()
    assert core.fp_engine() == ''
    assert core.sha256_and_fp(p)[0] == core.sha256_file(p)
    assert core.sha256_and_fp(p)[1] == ''


def test_fast_hash_can_be_disabled_by_config(env, tmp_path, monkeypatch):
    if not tg_opt.fast_hash_engine():
        pytest.skip('无快速指纹依赖')
    p = str(tmp_path / 'f.bin')
    with open(p, 'wb') as f:
        f.write(b'abc')
    cfg = core.load_config()
    cfg['fast_hash_enabled'] = False
    core.save_config(cfg)
    core._FP_SWITCH['ts'] = 0.0
    assert core.fp_engine() == ''
    assert core.fast_hash_file(p) == ('', '')
    sha, fp = core.sha256_and_fp(p)
    assert sha == core.sha256_file(p) and fp == ''
    cfg['fast_hash_enabled'] = True
    core.save_config(cfg)
    core._FP_SWITCH['ts'] = 0.0


def test_baseline_stores_fp_and_scan_skips_sha256(env, monkeypatch):
    root = env['root']
    p = _mkfile(root, 'site/a.php', '<?php echo 1; ?>')
    g = core.Guard(source='test')
    try:
        res = g.build_baseline()
        assert res['files'] == 1
        row = g.con.execute('select sha256, fp from baseline where path=?', (p,)).fetchone()
        assert row['sha256'] == core.sha256_file(p)
        engine = tg_opt.fast_hash_engine()
        if engine:
            assert row['fp'] == tg_opt.fast_hash_file(p)[1]
        else:
            assert row['fp'] == ''

        # 仅修改 mtime（内容不变）：快速指纹命中 → 不调用 sha256_file
        calls = {'n': 0}
        orig = core.sha256_file

        def counting(path):
            calls['n'] += 1
            return orig(path)

        monkeypatch.setattr(core, 'sha256_file', counting)
        t = time.time() + 5
        os.utime(p, (t, t))
        stats = g.scan()
        assert stats['modified'] == 0
        if engine:
            assert calls['n'] == 0
        assert g.con.execute('select count(*) c from alerts where action="modified"').fetchone()['c'] == 0

        # 内容篡改：fp 不一致 → 回到 sha256 并识别为 modified
        _mkfile(root, 'site/a.php', '<?php eval($_POST["x"]); ?>')
        t2 = time.time() + 10
        os.utime(p, (t2, t2))
        stats2 = g.scan()
        assert stats2['modified'] == 1
        if engine:
            assert calls['n'] >= 1
    finally:
        g.close()


# ---------------------------------------------------------------------------
# YARA
# ---------------------------------------------------------------------------

yara_needed = pytest.mark.skipif(not tg_opt.avail('yara'), reason='未安装 yara-python')


@yara_needed
def test_yara_status_default_rules(env):
    st = core.yara_status()
    assert st['available'] is True
    assert st['compiled'] is True
    assert st['count'] >= 10
    assert st['sig_ok'] is True
    assert 'php_eval_request_var' in st['names']
    assert st['rules_file'] == core.YARA_RULES_FILE
    assert os.path.isfile(core.YARA_RULES_FILE)


@yara_needed
def test_yara_dual_engine_scoring(env):
    bad = core.analyze_script_ex('x.php', "<?php eval($_POST['cmd']); ?>")
    assert bad['score'] >= 9
    assert any(h.startswith('yara:') for h in bad['hits'])
    assert bad['yara_hits']
    score, hits = core.analyze_script('x.php', "<?php eval($_POST['cmd']); ?>")
    assert score == bad['score'] and hits == bad['hits']

    benign = core.analyze_script_ex('x.php', '<?php echo "hello"; $a = 1 + 2; ?>')
    assert benign['score'] == 0
    assert benign['yara_hits'] == []

    jsp = core.analyze_script_ex('x.jsp', 'Runtime.getRuntime().exec(request.getParameter("cmd"));')
    assert any(h == 'yara:jsp_runtime_exec' for h in jsp['hits'])

    # 弱信号单独不达阈值（eval($x) 仅 yara 2 分 + 正则无命中）
    weak = core.analyze_script_ex('x.php', '<?php eval($code); ?>')
    assert weak['score'] < 6


@yara_needed
def test_yara_rules_save_tamper_reset(env):
    text = ('rule test_marker\n{\n    meta:\n        weight = 9\n        desc = "test"\n'
            '    strings:\n        $a = "TG_YARA_MARKER_123"\n    condition:\n        $a\n}\n')
    st = core.yara_rules_save(text, note='unit', source='test')
    assert st['count'] == 1
    assert st['sig_ok'] is True
    assert st['names'] == ['test_marker']
    res = core.analyze_script_ex('x.php', '<?php echo "TG_YARA_MARKER_123"; ?>')
    assert res['score'] >= 9 and 'yara:test_marker' in res['hits']

    # 非法规则：报错且不覆盖现有文件
    before = core._yara_file_sha()
    with pytest.raises(Exception):
        core.yara_rules_save('rule broken { condition: $undefined }')
    assert core._yara_file_sha() == before

    # 无 rule 定义的文本同样拒绝
    with pytest.raises(Exception):
        core.yara_rules_save('// nothing here')

    # 篡改检测：直接改文件 → 签名校验失败
    with open(core.YARA_RULES_FILE, 'a', encoding='utf-8') as f:
        f.write('\n')
    st2 = core.yara_status()
    assert st2['sig_ok'] is False
    assert '不符' in st2['sig_msg']

    # 重置回内置规则
    st3 = core.yara_rules_reset('test')
    assert st3['sig_ok'] is True
    assert st3['count'] >= 10
    assert 'php_eval_request_var' in st3['names']


@yara_needed
def test_yara_disabled_by_config(env):
    cfg = core.load_config()
    cfg['yara_enabled'] = False
    core.save_config(cfg)
    core._YARA_SWITCH['ts'] = 0.0
    res = core.analyze_script_ex('x.php', "<?php eval($_POST['cmd']); ?>")
    assert res['yara_hits'] == []
    assert any(h == 'eval_request' for h in res['hits'])  # 正则引擎仍生效
    cfg['yara_enabled'] = True
    core.save_config(cfg)
    core._YARA_SWITCH['ts'] = 0.0


def test_yara_missing_library_falls_back(env, monkeypatch):
    monkeypatch.setitem(tg_opt._LOADED, 'yara', None)
    core.load_yara_rules(force=True)
    st = core.yara_status()
    assert st['available'] is False
    assert st['compiled'] is False
    assert 'yara-python' in st['error']

    res = core.analyze_script_ex('x.php', "<?php eval($_POST['cmd']); ?>")
    assert res['yara_hits'] == []
    assert any(h == 'eval_request' for h in res['hits'])
    assert res['score'] >= 8

    with pytest.raises(Exception):
        core.yara_rules_save('rule x { condition: true }')
    # 降级后加载 / 匹配都不应抛异常
    assert core.load_yara_rules(force=True) is None
    assert core.yara_match('eval($_POST[1])') == []


def test_yara_match_never_raises(env, monkeypatch):
    class Bad(object):
        def match(self, **kwargs):
            raise RuntimeError('boom')
    monkeypatch.setattr(core, 'current_yara_rules', lambda: Bad())
    assert core.yara_match('eval($_POST[1])') == []


# ---------------------------------------------------------------------------
# psutil / 系统信息
# ---------------------------------------------------------------------------

def test_system_info_and_process_info(env):
    si = core.system_info()
    assert si['source'] in ('psutil', 'proc')
    assert si['cpus'] >= 1
    assert 'host' in si and 'kernel' in si
    if tg_opt.avail('psutil'):
        assert si['mem_total'] > 0
        assert si['mem_percent'] is not None and 0 <= si['mem_percent'] <= 100
        assert si['disk_total'] > 0
        pi = tg_opt.process_info(os.getpid())
        assert pi['available'] is True
        assert pi['pid'] == os.getpid()
        assert pi['rss'] > 0
    else:
        pytest.skip('未安装 psutil')


def test_system_info_fallback_without_psutil(env, monkeypatch):
    monkeypatch.setitem(tg_opt._LOADED, 'psutil', None)
    si = core.system_info()
    assert si['source'] == 'proc'
    assert si['cpus'] >= 1
    for k in ('mem_total', 'disk_total', 'uptime', 'loadavg', 'host', 'kernel'):
        assert k in si
    pi = tg_opt.process_info(os.getpid())
    assert isinstance(pi, dict) and 'available' in pi
    # 非运行进程 / 非法 pid
    assert tg_opt.process_info(0)['available'] is False
    assert tg_opt.process_info(-5)['available'] is False
    assert core.daemon_resource()['available'] in (True, False)


# ---------------------------------------------------------------------------
# 面板接口 / overview / CLI
# ---------------------------------------------------------------------------

def test_overview_includes_engine_sys_daemon(env):
    ov = core.overview()
    assert 'sys' in ov and 'engine' in ov and 'daemon_res' in ov
    eng = ov['engine']
    assert 'yara' in eng and 'fast_hash' in eng
    assert eng['fast_hash']['engine'] in ('blake3', 'xxhash', '')
    assert 'yara' in ov['security']


def test_panel_methods(env):
    import tamper_guard_main as tmain
    app = tmain.tamper_guard_main()

    r = app.get_deps({})
    assert r['status'] is True and 'modules' in r['deps']

    r2 = app.get_sysinfo({})
    assert r2['status'] is True and 'sys' in r2 and 'daemon_res' in r2

    r3 = app.get_yara({})
    assert isinstance(r3['status'], dict) and r3['status']['available'] is True
    assert 'php_eval_request_var' in (r3['text'] or '')
    assert r3['status']['rules_file'] == core.YARA_RULES_FILE

    # 保存非法 YARA 规则 → 失败但不崩溃
    rb = app.save_yara({'rules': 'rule x { condition: $nope }'})
    assert rb['status'] is False

    # 保存合法规则 / 重置
    if tg_opt.avail('yara'):
        good = 'rule panel_rule\n{\n meta:\n  weight = 7\n strings:\n  $a = "PANEL_XYZ"\n condition:\n  $a\n}\n'
        rg = app.save_yara({'rules': good})
        assert rg['status']['count'] == 1 and rg['status']['sig_ok'] is True
        rr = app.reset_yara({})
        assert rr['status']['count'] >= 10 and rr['status']['sig_ok'] is True

    # 新增配置项可保存并生效
    rc = app.save_config({'yara_enabled': 0, 'fast_hash_enabled': 0})
    assert rc['status'] is True
    cfg = core.load_config()
    assert cfg['yara_enabled'] is False
    assert cfg['fast_hash_enabled'] is False
    core._YARA_SWITCH['ts'] = 0.0
    core._FP_SWITCH['ts'] = 0.0
    rc2 = app.save_config({'yara_enabled': 1, 'fast_hash_enabled': 1})
    assert rc2['status'] is True


def test_ctl_cli_deps_yara_sysinfo(env, capsys):
    import tg_ctl
    assert tg_ctl.main(['deps']) == 0
    out = json.loads(capsys.readouterr().out)
    assert 'modules' in out and 'yara' in out['modules']

    assert tg_ctl.main(['sysinfo']) == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2['status'] is True and 'sys' in out2 and 'daemon_res' in out2

    assert tg_ctl.main(['yara', 'status']) == 0
    out3 = json.loads(capsys.readouterr().out)
    assert 'available' in out3

    if tg_opt.avail('yara'):
        path = os.path.join(env['tmp'], 'r.yar')
        with open(path, 'w', encoding='utf-8') as f:
            f.write('rule cli_rule\n{\n meta:\n  weight = 7\n strings:\n  $a = "CLI_MARK"\n condition:\n  $a\n}\n')
        assert tg_ctl.main(['yara', 'test', '--file', path]) == 0
        out4 = json.loads(capsys.readouterr().out)
        assert out4['count'] == 1 and out4['names'] == ['cli_rule']

        assert tg_ctl.main(['yara', 'update', '--file', path]) == 0
        capsys.readouterr()
        assert core.yara_status()['count'] == 1

        assert tg_ctl.main(['yara', 'reset']) == 0
        capsys.readouterr()
        assert core.yara_status()['count'] >= 10

        bad = os.path.join(env['tmp'], 'bad.yar')
        with open(bad, 'w', encoding='utf-8') as f:
            f.write('rule bad { condition: $nope }')
        assert tg_ctl.main(['yara', 'test', '--file', bad]) == 1
        capsys.readouterr()
