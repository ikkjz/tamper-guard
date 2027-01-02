# -*- coding: utf-8 -*-
"""
数据库防篡改基线、快照与自动恢复引擎
====================================
安全与业务友好设计：
1. 数据表只新增 3 张独立表（db_guard_sources / db_guard_policies / db_guard_logs），不动任何原有表；
2. 连接密码使用本机机器密钥（tg_core.read_key()）做 HMAC-CTR 流加密 + Encrypt-then-MAC 认证加密存储，
   不落地明文密码；解密只在内存中临时进行；
3. 快照文件以 gzip 压缩保存到 <DATA_DIR>/db_guard_snapshots/，MAC 写入 SQLite 策略行，
   读取快照前强制校验 HMAC，快照文件或数据库记录被篡改时拒绝用于恢复并告警；
4. 行级保护支持 pk_whitelist（只保护指定主键行，如官网首页 ID=1）与 where_filter（如 post_type='page'），
   默认【绝不删除基线外的新增行】，业务用户正常下新订单、发新评论完全不受干扰；
5. 自动恢复只针对“被篡改的行”和“被删除的行”做参数化 UPSERT，绝不全表清空重建；
6. 内容挂马/暗链采用【相对基线的差量扫描】：基线本来就有的脚本代码不误报，只报攻击者新注入的脚本/外链特征；
7. 监控模式告警按差异签名去重（默认 10 分钟最多推一次相同告警），防 Webhook 轰炸。
"""
import os
import re
import time
import json
import gzip
import hmac
import hashlib
from base64 import b64encode, b64decode

DB_GUARD_SCHEMA = """
CREATE TABLE IF NOT EXISTS db_guard_sources (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  engine TEXT NOT NULL DEFAULT 'mysql',
  host TEXT NOT NULL DEFAULT '127.0.0.1',
  port INTEGER NOT NULL DEFAULT 3306,
  username TEXT NOT NULL DEFAULT '',
  password_enc TEXT NOT NULL DEFAULT '',
  dbname TEXT NOT NULL DEFAULT '',
  proxy_enabled INTEGER NOT NULL DEFAULT 0,
  proxy_listen_host TEXT NOT NULL DEFAULT '127.0.0.1',
  proxy_port INTEGER NOT NULL DEFAULT 0,
  custom_rules_json TEXT NOT NULL DEFAULT '',
  last_status TEXT NOT NULL DEFAULT '',
  last_check_at INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS db_guard_policies (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  source_id INTEGER NOT NULL,
  name TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT 'table',
  db_name TEXT NOT NULL DEFAULT '',
  table_name TEXT NOT NULL DEFAULT '',
  pk_column TEXT NOT NULL DEFAULT '',
  pk_whitelist TEXT NOT NULL DEFAULT '',
  where_filter TEXT NOT NULL DEFAULT '',
  mode TEXT NOT NULL DEFAULT 'monitor',
  enable_content_scan INTEGER NOT NULL DEFAULT 1,
  auto_purge_added INTEGER NOT NULL DEFAULT 0,
  interval_sec INTEGER NOT NULL DEFAULT 60,
  enabled INTEGER NOT NULL DEFAULT 1,
  baseline_hash TEXT NOT NULL DEFAULT '',
  row_count INTEGER NOT NULL DEFAULT 0,
  snapshot_mac TEXT NOT NULL DEFAULT '',
  snapshot_at INTEGER NOT NULL DEFAULT 0,
  last_check_at INTEGER NOT NULL DEFAULT 0,
  last_status TEXT NOT NULL DEFAULT '',
  last_diff TEXT NOT NULL DEFAULT '',
  last_alert_sig TEXT NOT NULL DEFAULT '',
  last_alert_at INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_dbg_pol_source ON db_guard_policies(source_id);
CREATE TABLE IF NOT EXISTS db_guard_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  source_id INTEGER NOT NULL DEFAULT 0,
  policy_id INTEGER NOT NULL DEFAULT 0,
  engine TEXT NOT NULL DEFAULT 'mysql',
  log_type TEXT NOT NULL,
  db_name TEXT NOT NULL DEFAULT '',
  table_name TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  sql_text TEXT NOT NULL DEFAULT '',
  client_ip TEXT NOT NULL DEFAULT '',
  verdict TEXT NOT NULL DEFAULT 'alerted',
  handled INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_dbg_logs_time ON db_guard_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_dbg_logs_type ON db_guard_logs(log_type, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_dbg_logs_source ON db_guard_logs(source_id, created_at DESC);
"""


def migrate_db_guard(con):
    con.executescript(DB_GUARD_SCHEMA)
    con.commit()
    return True


# ---------------------------------------------------------------------------
# 密码与快照加密签名工具
# ---------------------------------------------------------------------------
class SecretBox(object):
    """基于机器密钥的 Encrypt-then-MAC 认证加密（纯标准库 HMAC-CTR + HMAC-SHA256）"""

    def __init__(self, master_key):
        if isinstance(master_key, str):
            master_key = master_key.encode('utf-8')
        if not master_key:
            raise ValueError('master key 为空')
        self.enc_key = hmac.new(master_key, b'tg-dbg-enc-v1', hashlib.sha256).digest()
        self.mac_key = hmac.new(master_key, b'tg-dbg-mac-v1', hashlib.sha256).digest()

    def _keystream(self, nonce, length):
        out = bytearray()
        ctr = 0
        while len(out) < length:
            block = hmac.new(self.enc_key, nonce + str(ctr).encode('ascii'), hashlib.sha256).digest()
            out.extend(block)
            ctr += 1
        return bytes(out[:length])

    def encrypt_str(self, text):
        if text is None or text == '':
            return ''
        data = text.encode('utf-8')
        nonce = os.urandom(16)
        ks = self._keystream(nonce, len(data))
        ct = bytes(a ^ b for a, b in zip(data, ks))
        tag = hmac.new(self.mac_key, nonce + ct, hashlib.sha256).digest()[:16]
        return 'v1:' + b64encode(nonce + tag + ct).decode('ascii')

    def decrypt_str(self, token):
        if not token:
            return ''
        if not token.startswith('v1:'):
            raise ValueError('未知的密码密文格式')
        raw = b64decode(token[3:].encode('ascii'))
        if len(raw) < 32:
            raise ValueError('密文长度异常')
        nonce, tag, ct = raw[:16], raw[16:32], raw[32:]
        expect = hmac.new(self.mac_key, nonce + ct, hashlib.sha256).digest()[:16]
        if not hmac.compare_digest(tag, expect):
            raise ValueError('密文完整性校验失败（机器密钥不匹配或密文被篡改）')
        ks = self._keystream(nonce, len(ct))
        return bytes(a ^ b for a, b in zip(ct, ks)).decode('utf-8')

    def mac_hex(self, data_bytes):
        return hmac.new(self.mac_key, data_bytes, hashlib.sha256).hexdigest()


def get_secret_box(core_mod, data_dir=None):
    key = None
    try:
        key = core_mod.read_key()
    except Exception:
        key = None
    if not key:
        dd = data_dir or getattr(core_mod, 'DATA_DIR', None) or os.path.dirname(os.path.abspath(__file__))
        os.makedirs(dd, exist_ok=True)
        kf = os.path.join(dd, 'db_guard.key')
        if not os.path.isfile(kf):
            with open(kf, 'wb') as f:
                f.write(b64encode(os.urandom(32)))
            try:
                os.chmod(kf, 0o600)
            except OSError:
                pass
        with open(kf, 'rb') as f:
            key = b64decode(f.read().strip())
    if isinstance(key, str):
        key = key.encode('utf-8')
    return SecretBox(key)


# ---------------------------------------------------------------------------
# 行序列化、哈希与快照存取
# ---------------------------------------------------------------------------
def row_hash(row):
    canon = json.dumps(row, sort_keys=True, ensure_ascii=False, separators=(',', ':'), default=str)
    return hashlib.sha256(canon.encode('utf-8')).hexdigest()


def snapshot_file_path(snapshot_dir, policy_id):
    return os.path.join(snapshot_dir, 'policy_%d.json.gz' % int(policy_id))


def save_snapshot(snapshot_dir, policy_id, payload, box):
    os.makedirs(snapshot_dir, exist_ok=True)
    data = json.dumps(payload, ensure_ascii=False, default=str).encode('utf-8')
    gz = gzip.compress(data)
    final = snapshot_file_path(snapshot_dir, policy_id)
    bak = final + '.bak.gz'
    mac = box.mac_hex(gz)
    if os.path.isfile(final):
        try:
            import shutil
            shutil.copyfile(final, bak)
        except OSError:
            pass
    tmp = final + '.tmp.%d' % os.getpid()
    with open(tmp, 'wb') as f:
        f.write(gz)
    os.replace(tmp, final)
    return mac, payload.get('row_count', len(payload.get('rows', [])))


def load_snapshot(snapshot_dir, policy_id, expected_mac, box):
    final = snapshot_file_path(snapshot_dir, policy_id)
    if not os.path.isfile(final):
        return None, '快照文件不存在（请先点击「建立基线快照」）'
    with open(final, 'rb') as f:
        gz = f.read()
    mac = box.mac_hex(gz)
    if expected_mac and not hmac.compare_digest(mac, expected_mac):
        return None, '快照完整性校验失败：快照文件或数据库记录可能被篡改，已拒绝用于恢复！'
    payload = json.loads(gzip.decompress(gz).decode('utf-8'))
    return payload, ''


# ---------------------------------------------------------------------------
# 网页挂马 / 暗链特征（差量模式：相对基线新增的才算威胁）
# ---------------------------------------------------------------------------
CONTENT_THREAT_RULES = [
    ('恶意脚本标签', re.compile(r'<script[\s>][\s\S]{0,500}?(?:src\s*=|eval\(|atob\(|fromCharCode|base64|document\.write)', re.I)),
    ('脚本标签内嵌执行', re.compile(r'<script[^>]*>\s*(?:eval\(|var\s+\w+\s*=\s*["\']?[A-Za-z0-9+/=]{40,}|window\.)', re.I)),
    ('外链 iframe 嵌入', re.compile(r'<iframe[^>]+src\s*=\s*["\']?\s*https?://', re.I)),
    ('JS 伪协议链接', re.compile(r'href\s*=\s*["\']?\s*javascript\s*:', re.I)),
    ('事件属性注入', re.compile(r'\son(?:error|load|mouseover|focus)\s*=\s*["\']?\s*[^"\'\s>]+', re.I)),
    ('动态代码执行特征', re.compile(r'\beval\s*\(\s*(?:atob|unescape|decodeURIComponent|String\.fromCharCode)', re.I)),
    ('PHP 反弹/混淆特征', re.compile(r'(?:base64_decode|gzinflate|str_rot13)\s*\(\s*["\']', re.I)),
    ('隐藏样式暗链特征', re.compile(r'display\s*:\s*none[\s\S]{0,120}?<a\s+[^>]*href\s*=\s*["\']?https?://', re.I)),
]


def detect_content_threats(text):
    if not text or not isinstance(text, str):
        return []
    t = text[:200000]
    return [label for label, rx in CONTENT_THREAT_RULES if rx.search(t)]


# ---------------------------------------------------------------------------
# 策略执行引擎
# ---------------------------------------------------------------------------
class BaselineEngine(object):
    def __init__(self, core_mod, db_factory, snapshot_dir=None, connector_factory=None, notify=None, logger=None):
        self.core = core_mod
        self.db_factory = db_factory
        self.connector_factory = connector_factory
        self.notify = notify if notify is not None else getattr(core_mod, 'notify_alert', None)
        self.logger = logger
        data_dir = getattr(core_mod, 'DATA_DIR', None) or os.path.dirname(snapshot_dir or os.path.abspath(__file__))
        self.snapshot_dir = snapshot_dir or os.path.join(data_dir, 'db_guard_snapshots')
        self.box = get_secret_box(core_mod, data_dir=data_dir)
        self._connector_cache = {}

    def get_connector(self, source_row):
        src = dict(source_row) if not isinstance(source_row, dict) else dict(source_row)
        if 'password' not in src:
            try:
                src['password'] = self.box.decrypt_str(src.get('password_enc') or '')
            except Exception as e:
                raise RuntimeError('数据库密码解密失败（可能更换过机器密钥）: %s' % e)
        if self.connector_factory is not None:
            return self.connector_factory(src)
        from db_connector import DbConnector
        return DbConnector(src)

    def _log(self, con, source_id, policy_id, engine, log_type, db_name='', table_name='',
             action='', detail='', sql_text='', client_ip='', verdict='alerted'):
        con.execute(
            'INSERT INTO db_guard_logs (source_id, policy_id, engine, log_type, db_name, table_name, action, detail, sql_text, client_ip, verdict, handled, created_at) '
            'VALUES (?,?,?,?,?,?,?,?,?,?,?,0,?)',
            (int(source_id), int(policy_id or 0), engine, log_type, db_name, table_name, action,
             (detail or '')[:2000], (sql_text or '')[:1500], client_ip, verdict, int(time.time())),
        )

    def _notify_alert(self, cfg, title, detail, path_label):
        if not self.notify:
            return
        try:
            self.notify(cfg, path_label, title, detail, 'high')
        except Exception:
            pass

    def capture_snapshot(self, con, policy_row, conn_obj=None):
        """建立/更新基线快照（显式动作，代表当前状态为可信基线）"""
        p = dict(policy_row) if not isinstance(policy_row, dict) else dict(policy_row)
        kind = p.get('kind', 'table')
        c = conn_obj or self.get_connector_for_policy(con, p)
        now = int(time.time())
        if kind == 'table':
            if not p.get('pk_column'):
                raise ValueError('建立表行级快照前必须指定主键字段（如 id）')
            pk_list = json.loads(p['pk_whitelist']) if p.get('pk_whitelist') else []
            if not isinstance(pk_list, list):
                pk_list = []
            rows = c.fetch_rows(p['db_name'], p['table_name'], p['pk_column'], pk_list, p.get('where_filter') or '')
            max_rows = 10000
            rows = rows[:max_rows]
            hashes = {str(r.get(p['pk_column'])): row_hash(r) for r in rows}
            payload = {
                'kind': 'table', 'captured_at': now, 'pk_column': p['pk_column'],
                'rows': rows, 'row_hashes': hashes, 'row_count': len(rows),
            }
            bh = row_hash(hashes)
        elif kind == 'account':
            users = c.fetch_accounts()
            payload = {'kind': 'account', 'captured_at': now, 'accounts': users, 'row_count': len(users)}
            bh = row_hash([(u['account'], u['privs']) for u in users])
        else:  # object（表结构与触发器/存储过程基线）
            shash, cols = c.table_schema_hash(p['db_name'], p['table_name'])
            oh, od = c.fetch_objects_digest(p['db_name'])
            payload = {'kind': 'object', 'captured_at': now, 'schema_hash': shash,
                       'objects_hash': oh, 'schema_preview': [(x['name'], x['type']) for x in cols],
                       'row_count': len(cols)}
            bh = row_hash({'s': shash, 'o': oh})

        mac, cnt = save_snapshot(self.snapshot_dir, p['id'], payload, self.box)
        con.execute(
            'UPDATE db_guard_policies SET snapshot_mac=?, snapshot_at=?, row_count=?, baseline_hash=?, last_status=?, last_diff=?, updated_at=? WHERE id=?',
            (mac, now, cnt, bh, '快照已建立', '基线于 %s 建立，共保护 %d 个对象' % (time.strftime('%Y-%m-%d %H:%M', time.localtime(now)), cnt), now, p['id']),
        )
        con.commit()
        self._log(con, p['source_id'], p['id'], c.engine, 'baseline_diff', p.get('db_name', ''),
                  p.get('table_name', ''), 'capture_snapshot', '已建立可信基线快照（%d 个对象）' % cnt, verdict='snapshot')
        con.commit()
        return {'ok': True, 'row_count': cnt, 'baseline_hash': bh}

    def get_connector_for_policy(self, con, p):
        row = con.execute('SELECT * FROM db_guard_sources WHERE id=?', (p['source_id'],)).fetchone()
        if not row:
            raise ValueError('策略所属数据库实例不存在（id=%s）' % p.get('source_id'))
        return self.get_connector(row)

    def check_policy(self, con, policy_row, do_restore=True, conn_obj=None):
        """巡检单条策略；返回 {changed, restored, alerts_count, message}"""
        p = dict(policy_row) if not isinstance(policy_row, dict) else dict(policy_row)
        pid = p['id']
        kind = p.get('kind', 'table')
        mode = p.get('mode', 'monitor')
        now = int(time.time())

        # 未建立快照 → 首次巡检自动建立基线，绝不误报
        if not p.get('snapshot_at') or not p.get('snapshot_mac'):
            res = self.capture_snapshot(con, p, conn_obj)
            con.execute('UPDATE db_guard_policies SET last_check_at=?, last_status=? WHERE id=?',
                        (now, '已自动建立初始基线', pid))
            con.commit()
            return {'changed': False, 'restored': False, 'alerts_count': 0, 'message': '首次巡检：已自动建立基线快照'}

        snap, err = load_snapshot(self.snapshot_dir, pid, p.get('snapshot_mac'), self.box)
        if snap is None:
            self._log(con, p['source_id'], pid, '', 'baseline_diff', p.get('db_name', ''), p.get('table_name', ''),
                      'snapshot_tampered', err, verdict='alerted')
            con.execute('UPDATE db_guard_policies SET last_check_at=?, last_status=?, last_diff=? WHERE id=?',
                        (now, '快照异常', err, pid))
            con.commit()
            self._notify_alert(self.core.load_config(), '快照完整性异常', err, 'db://policy/%d' % pid)
            return {'changed': True, 'restored': False, 'alerts_count': 1, 'message': err}

        c = conn_obj or self.get_connector_for_policy(con, p)
        engine = getattr(c, 'engine', 'mysql')
        alerts = []          # (log_type, action, detail, verdict)
        rows_to_restore = {} # pk_str -> row

        if kind == 'table':
            pk_col = p['pk_column']
            pk_list = json.loads(p['pk_whitelist']) if p.get('pk_whitelist') else []
            cur_rows = c.fetch_rows(p['db_name'], p['table_name'], pk_col, pk_list, p.get('where_filter') or '')
            snap_map = {str(r.get(pk_col)): r for r in snap.get('rows', [])}
            cur_map = {str(r.get(pk_col)): r for r in cur_rows}
            modified, deleted, added = [], [], []
            content_hits = {}

            for k, srow in snap_map.items():
                crow = cur_map.get(k)
                if crow is None:
                    deleted.append(k)
                    rows_to_restore[k] = srow   # 被删除的行也必须放回待恢复集合
                else:
                    changed_fields = [col for col in set(list(srow.keys()) + list(crow.keys()))
                                      if srow.get(col) != crow.get(col)]
                    if changed_fields:
                        modified.append(k)
                        rows_to_restore[k] = srow
                    if p.get('enable_content_scan', 1):
                        for col in changed_fields or list(crow.keys()):
                            val = crow.get(col)
                            if isinstance(val, str):
                                before_threats = set(detect_content_threats(str(srow.get(col) or '')))
                                now_threats = set(detect_content_threats(val))
                                new_threats = now_threats - before_threats
                                if new_threats:
                                    content_hits.setdefault(k, set()).update(new_threats)
            for k in cur_map:
                if k not in snap_map:
                    added.append(k)

            if modified or deleted:
                detail = '数据库表 %s 基线不一致：' % (p['table_name']) + \
                         ('被篡改 %d 行（主键: %s）；' % (len(modified), ', '.join(modified[:10])) if modified else '') + \
                         ('被删除 %d 行（主键: %s）' % (len(deleted), ', '.join(deleted[:10])) if deleted else '')
                alerts.append(('baseline_diff', '数据行篡改' if modified else '数据行被删', detail, 'alerted'))
            if added:
                detail = '表 %s 监控范围内出现 %d 条基线外新增行（主键: %s）。默认仅告警不删除，保护正常新业务数据。' % (
                    p['table_name'], len(added), ', '.join(added[:10]))
                alerts.append(('baseline_diff', '范围内新增行', detail, 'alerted'))
            if content_hits:
                all_t = sorted(set(t for ts in content_hits.values() for t in ts))
                detail = '网页内容疑似被挂马/插入暗链！命中特征：%s；涉及主键：%s' % (
                    '、'.join(all_t[:5]), ', '.join(sorted(content_hits.keys())[:10]))
                alerts.append(('content_threat', '内容挂马/暗链', detail, 'alerted'))
                for k in content_hits:
                    if k in snap_map:
                        rows_to_restore[k] = snap_map[k]

            # 恢复执行
            restored = False
            restore_err = ''
            if do_restore and mode == 'restore' and rows_to_restore and p.get('snapshot_at'):
                try:
                    # 按快照基线中的行顺序还原
                    ordered = [r for r in snap['rows'] if str(r.get(pk_col)) in rows_to_restore]
                    n = c.upsert_rows(p['db_name'], p['table_name'], pk_col, ordered)
                    restored = n > 0
                    alerts.append(('restore', '自动恢复', '已根据可信快照自动恢复 %d 行被篡改/删除的数据' % n, 'restored'))
                except Exception as e:
                    restore_err = str(e)[:300]
                    alerts.append(('restore', '自动恢复失败', '快照恢复执行失败: %s' % restore_err, 'alerted'))

            # strict_rows 严格模式且开启清理新增行时才执行删除
            purged = 0
            if do_restore and mode == 'strict_rows' and p.get('auto_purge_added') and added:
                try:
                    purged = c.delete_rows_by_pk(p['db_name'], p['table_name'], pk_col, added[:2000])
                    if purged:
                        alerts.append(('restore', '清理违规新增行', '严格模式自动移除 %d 条非基线行' % purged, 'restored'))
                except Exception as e:
                    alerts.append(('restore', '清理新增行失败', str(e)[:200], 'alerted'))

            diff_summary = '正常（保护 %d 行一致）' % len(cur_map) if not (modified or deleted or added or content_hits) else \
                '修改%d/删%d/增%d/内容威胁%d%s' % (len(modified), len(deleted), len(added), len(content_hits),
                                              '（已恢复）' if restored else '')
            last_status = '已自动恢复' if restored else ('异常' if (modified or deleted or added or content_hits) else '正常')

        elif kind == 'account':
            cur_users = c.fetch_accounts()
            snap_users = snap.get('accounts', [])
            snap_map = {u['account']: set(u['privs']) for u in snap_users}
            cur_map = {u['account']: set(u['privs']) for u in cur_users}
            new_accs = sorted(set(cur_map) - set(snap_map))
            del_accs = sorted(set(snap_map) - set(cur_map))
            priv_up = []
            for a in sorted(set(snap_map) & set(cur_map)):
                if cur_map[a] != snap_map[a]:
                    priv_up.append(a)
            has_issue = bool(new_accs or del_accs or priv_up)
            if has_issue:
                detail = '数据库账号或权限变更：' + \
                         ('新增账号 [%s]；' % ', '.join(new_accs[:8]) if new_accs else '') + \
                         ('消失账号 [%s]；' % ', '.join(del_accs[:8]) if del_accs else '') + \
                         ('权限变动账号 [%s]' % ', '.join(priv_up[:8]) if priv_up else '')
                alerts.append(('priv_change', '数据库账号/权限变更', detail, 'alerted'))
            last_status = '异常' if has_issue else '正常'
            diff_summary = '账号权限正常（%d 个账号）' % len(cur_map) if not has_issue else '发现账号/权限异常变更'
            restored = False

        else:  # object 表结构与触发器/存储过程
            cur_sh, cols = c.table_schema_hash(p['db_name'], p['table_name'])
            cur_oh, _ = c.fetch_objects_digest(p['db_name'])
            schema_diff = cur_sh != snap.get('schema_hash')
            obj_diff = cur_oh != snap.get('objects_hash')
            has_issue = schema_diff or obj_diff
            if has_issue:
                detail = '表 %s 结构/触发器/存储过程基线变动：%s%s' % (
                    p['table_name'],
                    '字段定义变更 ' if schema_diff else '',
                    '表清单/触发器/存储过程变更' if obj_diff else '')
                alerts.append(('object_diff', '结构/触发器篡改', detail, 'alerted'))
            last_status = '异常' if has_issue else '正常'
            diff_summary = '结构与对象正常' if not has_issue else ('表结构变动 ' if schema_diff else '') + ('触发器/对象变动' if obj_diff else '')
            restored = False

        # 直接从 DB 读取最新的上次告警签名与时间，避免调用方传入旧 row 对象导致去重失效
        fresh = con.execute('SELECT last_alert_sig, last_alert_at FROM db_guard_policies WHERE id=?', (pid,)).fetchone()
        prev_sig = (fresh[0] if isinstance(fresh, tuple) else fresh['last_alert_sig']) if fresh else (p.get('last_alert_sig') or '')
        prev_at = int((fresh[1] if isinstance(fresh, tuple) else fresh['last_alert_at']) or 0) if fresh else int(p.get('last_alert_at') or 0)

        logged_alerts = 0
        diff_sig = row_hash([(a[0], a[1], a[2][:120]) for a in alerts if a[0] != 'restore']) if alerts else ''
        should_notify = False
        for ltype, act, det, verdict in alerts:
            # 非自动恢复的同一持续异常 10 分钟内不重复刷告警日志（避免监控模式日志爆炸）
            if verdict == 'alerted' and prev_sig == diff_sig and now - prev_at < 600:
                continue
            self._log(con, p['source_id'], pid, engine, ltype, p.get('db_name', ''), p.get('table_name', ''),
                      act, det, verdict=verdict)
            logged_alerts += 1
        if alerts and (prev_sig != diff_sig or now - prev_at >= 600 or restored):
            should_notify = True

        new_alert_sig = diff_sig if (logged_alerts or restored) else prev_sig
        new_alert_at = now if (logged_alerts or restored) else prev_at

        con.execute(
            'UPDATE db_guard_policies SET last_check_at=?, last_status=?, last_diff=?, last_alert_sig=?, last_alert_at=?, updated_at=? WHERE id=?',
            (now, last_status, diff_summary[:500], new_alert_sig, new_alert_at, now, pid),
        )
        con.commit()

        if should_notify and alerts:
            top = [a for a in alerts if a[0] != 'restore'] or alerts
            label = p['table_name'] or p['name'] or ('policy-%d' % pid)
            self._notify_alert(self.core.load_config(), '数据库防篡改告警（%s）' % top[0][1],
                               '%s\n%s' % (top[0][2], diff_summary[:200]),
                               'db://%s/%s' % (engine, label))
            # 若已恢复，再写一条原文件恢复日志风格的记录到原 alerts 由 _notify 统一带（可选）
        return {'changed': bool(alerts), 'restored': any(a[0] == 'restore' and a[3] == 'restored' for a in alerts),
                'alerts_count': logged_alerts, 'message': diff_summary}
