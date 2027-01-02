# -*- coding: utf-8 -*-
"""
MySQL / PostgreSQL 连接与元数据访问封装
=======================================
- MySQL 优先使用 pymysql（纯 Python，宝塔环境 pip 安装最稳）；
- PostgreSQL 自动兼容 psycopg3 或 psycopg2；
- 驱动未安装时给出明确中文安装指引，不影响面板与其他防篡改模块运行；
- 所有表名/库名/字段名经过严格白名单字符校验后再加引号包裹，所有数据值一律占位符参数化绑定。
"""
import re
import subprocess
import sys

_IDENT_OK = re.compile(r'^[A-Za-z0-9_$-￿]{1,128}$')
# 用于自定义过滤条件 where_filter 的危险关键字/拼接检测
_WHERE_FORBID = re.compile(
    r'(;|--|/\*|\*/|\x00|\bunion\b|\bdrop\b|\btruncate\b|\binto\s+(outfile|dumpfile)\b|\bgrant\b|\bsleep\s*\(|\bpg_sleep\b)',
    re.I,
)

MYSQL_SYSTEM_DBS = ('information_schema', 'performance_schema', 'sys', 'mysql')


def driver_info(engine='mysql'):
    if engine == 'mysql':
        try:
            import pymysql  # noqa: F401
            return {'engine': 'mysql', 'driver': 'pymysql', 'installed': True, 'package': 'pymysql', 'error': ''}
        except ImportError as e:
            return {'engine': 'mysql', 'driver': 'pymysql', 'installed': False, 'package': 'pymysql', 'error': str(e)}
    else:
        try:
            import psycopg  # noqa: F401
            return {'engine': 'postgres', 'driver': 'psycopg', 'installed': True, 'package': 'psycopg[binary]', 'error': ''}
        except ImportError:
            try:
                import psycopg2  # noqa: F401
                return {'engine': 'postgres', 'driver': 'psycopg2', 'installed': True, 'package': 'psycopg2-binary', 'error': ''}
            except ImportError as e:
                return {'engine': 'postgres', 'driver': 'psycopg2', 'installed': False, 'package': 'psycopg2-binary', 'error': str(e)}


def install_driver(engine, timeout=180):
    pkg = 'pymysql' if engine == 'mysql' else 'psycopg2-binary'
    if engine == 'postgres':
        try:
            import psycopg  # noqa: F401
            return {'ok': True, 'msg': 'psycopg 已安装'}
        except ImportError:
            pass
    try:
        p = subprocess.run(
            [sys.executable, '-m', 'pip', 'install', '--disable-pip-version-check', pkg],
            capture_output=True, text=True, timeout=timeout,
        )
        out = (p.stdout or '')[-1200:]
        err = (p.stderr or '')[-1200:]
        info = driver_info(engine)
        if p.returncode == 0 and info['installed']:
            return {'ok': True, 'msg': '驱动安装成功', 'output': out}
        return {'ok': False, 'msg': '驱动安装失败，请手动执行: %s -m pip install %s' % (sys.executable, pkg),
                'output': out + '\n' + err}
    except Exception as e:
        return {'ok': False, 'msg': '安装过程异常: %s（可手动执行: %s -m pip install %s）' % (e, sys.executable, pkg)}


def safe_ident(name, engine='mysql'):
    name = str(name or '').strip()
    if not _IDENT_OK.match(name):
        raise ValueError('非法的库名/表名/字段名: %r' % name)
    q = '`' if engine == 'mysql' else '"'
    return q + name + q


def validate_where_filter(where_filter):
    w = (where_filter or '').strip()
    if not w:
        return ''
    if len(w) > 500 or _WHERE_FORBID.search(w):
        raise ValueError('自定义过滤条件包含不安全字符或危险关键字（禁止分号、注释、子查询导出与函数执行）')
    return w


def _jsonable(v):
    if v is None or isinstance(v, (int, float, str, bool)):
        return v
    if isinstance(v, (bytes, bytearray, memoryview)):
        return 'hex:' + bytes(v).hex()
    return str(v)


class DbConnector(object):
    def __init__(self, source):
        self.source = dict(source)
        self.engine = self.source.get('engine', 'mysql')
        self.host = self.source.get('host', '127.0.0.1')
        self.port = int(self.source.get('port') or (3306 if self.engine == 'mysql' else 5432))
        self.username = self.source.get('username', '')
        self.password = self.source.get('password', '')
        self.dbname = self.source.get('dbname') or ''

    def _connect(self, dbname=None):
        target_db = dbname if dbname is not None else (self.dbname or None)
        if self.engine == 'mysql':
            import pymysql
            from pymysql.cursors import DictCursor
            conn = pymysql.connect(
                host=self.host, port=self.port, user=self.username, password=self.password,
                database=target_db or None, charset='utf8mb4',
                connect_timeout=6, read_timeout=25, write_timeout=25,
                autocommit=True, cursorclass=DictCursor,
            )
            return conn
        else:
            try:
                import psycopg
                from psycopg.rows import dict_row
                conn = psycopg.connect(
                    host=self.host, port=self.port, user=self.username, password=self.password,
                    dbname=target_db or 'postgres',
                    connect_timeout=6, autocommit=True, row_factory=dict_row,
                )
                return conn
            except ImportError:
                import psycopg2
                from psycopg2.extras import RealDictCursor
                conn = psycopg2.connect(
                    host=self.host, port=self.port, user=self.username, password=self.password,
                    dbname=target_db or 'postgres',
                    connect_timeout=6,
                )
                conn.autocommit = True
                return conn

    def _exec(self, cur, sql, params=None):
        cur.execute(sql, params or ())
        if cur.description:
            rows = cur.fetchall()
            return [dict(r) for r in rows]
        return []

    def _query(self, sql, params=None, dbname=None):
        conn = self._connect(dbname)
        try:
            cur = conn.cursor()
            try:
                return self._exec(cur, sql, params)
            finally:
                try:
                    cur.close()
                except Exception:
                    pass
        finally:
            conn.close()

    def test_connection(self):
        try:
            if self.engine == 'mysql':
                rows = self._query('SELECT VERSION() AS v, USER() AS u')
                ver = rows[0].get('v', '') if rows else ''
                cur_u = rows[0].get('u', '') if rows else ''
                # 测试 information_schema 可读性
                self._query('SELECT COUNT(*) AS c FROM information_schema.tables')
            else:
                rows = self._query('SELECT version() AS v, current_user AS u')
                ver = rows[0].get('v', '') if rows else ''
                cur_u = rows[0].get('u', '') if rows else ''
                self._query('SELECT COUNT(*) AS c FROM information_schema.tables')
            return {'ok': True, 'version': str(ver)[:80], 'current_user': str(cur_u),
                    'msg': '连接成功，驱动与权限正常'}
        except Exception as e:
            return {'ok': False, 'error': '%s: %s' % (type(e).__name__, str(e)[:300]),
                    'msg': '连接失败：%s' % str(e)[:200]}

    def list_databases(self):
        if self.engine == 'mysql':
            rows = self._query('SHOW DATABASES')
            names = [list(r.values())[0] for r in rows]
            return [n for n in names if n not in MYSQL_SYSTEM_DBS]
        else:
            rows = self._query("SELECT datname FROM pg_database WHERE datistemplate = false ORDER BY datname")
            return [r['datname'] for r in rows]

    def list_tables(self, db_name):
        safe_ident(db_name, self.engine)
        if self.engine == 'mysql':
            rows = self._query(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema=%s AND table_type='BASE TABLE' ORDER BY table_name", (db_name,), dbname=db_name)
            return [r.get('table_name') or r.get('TABLE_NAME') or list(r.values())[0] for r in rows]
        else:
            rows = self._query(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema='public' AND table_type='BASE TABLE' ORDER BY table_name", (), dbname=db_name)
            return [list(r.values())[0] for r in rows]

    def list_columns(self, db_name, table_name):
        t_ident = safe_ident(table_name, self.engine)
        safe_ident(db_name, self.engine)
        if self.engine == 'mysql':
            rows = self._query(
                "SELECT column_name AS name, column_type AS ctype, column_key AS ckey, ordinal_position AS pos "
                "FROM information_schema.columns WHERE table_schema=%s AND table_name=%s ORDER BY ordinal_position",
                (db_name, table_name), dbname=db_name)
            out = [{'name': r.get('name') or r.get('COLUMN_NAME'),
                    'type': r.get('ctype') or r.get('CTYPE'),
                    'is_pk': (r.get('ckey') or r.get('CKEY')) == 'PRI',
                    'pos': int(r.get('pos') or r.get('POS') or 0)} for r in rows]
            return sorted(out, key=lambda x: x['pos'])
        else:
            rows = self._query(
                "SELECT c.column_name AS name, c.data_type AS ctype, "
                "(CASE WHEN kcu.column_name IS NOT NULL THEN 1 ELSE 0 END) AS is_pk, c.ordinal_position AS pos "
                "FROM information_schema.columns c "
                "LEFT JOIN information_schema.table_constraints tc "
                "ON tc.table_name=c.table_name AND tc.table_schema=c.table_schema AND tc.constraint_type='PRIMARY KEY' "
                "LEFT JOIN information_schema.key_column_usage kcu "
                "ON kcu.constraint_name=tc.constraint_name AND kcu.table_schema=tc.table_schema "
                "AND kcu.table_name=tc.table_name AND kcu.column_name=c.column_name "
                "WHERE c.table_schema='public' AND c.table_name=%s GROUP BY c.column_name, c.data_type, kcu.column_name, c.ordinal_position "
                "ORDER BY c.ordinal_position", (table_name,), dbname=db_name)
            return [{'name': r['name'], 'type': r['ctype'], 'is_pk': bool(r['is_pk']), 'pos': int(r['pos'])} for r in rows]

    def table_schema_hash(self, db_name, table_name):
        import hashlib, json
        cols = self.list_columns(db_name, table_name)
        # 规范化摘要：名称 + 类型 + 是否主键（不依赖驱动微小差异）
        canon = json.dumps([(c['name'], str(c['type']).lower(), bool(c['is_pk'])) for c in cols],
                           ensure_ascii=False, separators=(',', ':'))
        return hashlib.sha256(canon.encode('utf-8')).hexdigest(), cols

    def fetch_objects_digest(self, db_name):
        """表清单 + 触发器/存储过程/函数指纹（用于表结构与触发器篡改巡检）"""
        import hashlib, json
        tables = sorted(self.list_tables(db_name))
        digest_input = {'tables': tables, 'triggers': [], 'routines': []}
        try:
            if self.engine == 'mysql':
                trs = self._query(
                    "SELECT trigger_name AS n, event_manipulation AS em, event_object_table AS t, action_statement AS s "
                    "FROM information_schema.triggers WHERE trigger_schema=%s ORDER BY trigger_name", (db_name,), dbname=db_name)
                digest_input['triggers'] = [(r['n'], r['em'], r['t'], str(r['s'])[:2000]) for r in trs]
                rts = self._query(
                    "SELECT routine_name AS n, routine_type AS t, routine_definition AS d "
                    "FROM information_schema.routines WHERE routine_schema=%s ORDER BY routine_name", (db_name,), dbname=db_name)
                digest_input['routines'] = [(r['n'], r['t'], str(r['d'])[:4000]) for r in rts]
            else:
                trs = self._query(
                    "SELECT trigger_name AS n, event_object_table AS t, action_statement AS s "
                    "FROM information_schema.triggers WHERE trigger_schema='public' ORDER BY trigger_name", (), dbname=db_name)
                digest_input['triggers'] = [(r['n'], '', r['t'], str(r['s'])[:2000]) for r in trs]
        except Exception as e:
            digest_input['objects_error'] = str(e)[:120]
        canon = json.dumps(digest_input, ensure_ascii=False, sort_keys=True, default=str)
        return hashlib.sha256(canon.encode('utf-8')).hexdigest(), digest_input

    def fetch_accounts(self):
        """数据库账号与权限摘要（不读取密码哈希）"""
        rows = []
        if self.engine == 'mysql':
            users = self._query('SELECT user AS u, host AS h FROM mysql.user ORDER BY user, host')
            for u in users:
                uname, host = u['u'], u['h']
                privs = []
                try:
                    grants = self._query('SHOW GRANTS FOR `%s`@`%s`' % (
                        str(uname).replace('`', ''), str(host).replace('`', '')))
                    for g in grants:
                        txt = str(list(g.values())[0])
                        # 只记录权限部分而非整个口令散列
                        ppart = txt.split(' TO ')[0]
                        privs.append(ppart[:200])
                except Exception:
                    privs.append('GRANTS_UNREADABLE')
                rows.append({'account': '%s@%s' % (uname, host), 'privs': sorted(set(privs))})
        else:
            rs = self._query('SELECT rolname, rolsuper, rolcreaterole, rolcreatedb, rolcantlogin FROM pg_roles ORDER BY rolname')
            for r in rs:
                flags = []
                for f in ('rolsuper', 'rolcreaterole', 'rolcreatedb'):
                    if r.get(f):
                        flags.append(f.upper())
                rows.append({'account': r['rolname'], 'privs': sorted(flags), 'login_allowed': not bool(r.get('rolcantlogin'))})
        return rows

    def fetch_rows(self, db_name, table_name, pk_column=None, pk_whitelist=None, where_filter=None, max_rows=2000):
        t_ref = safe_ident(table_name, self.engine)
        if self.engine == 'mysql' and db_name:
            t_ref = safe_ident(db_name, self.engine) + '.' + t_ref
        conds = []
        params = []
        pk_list = [x for x in (pk_whitelist or []) if str(x).strip() != '']
        if pk_list:
            if not pk_column:
                raise ValueError('使用主键白名单时必须指定主键字段')
            p_ident = safe_ident(pk_column, self.engine)
            placeholders = ','.join(['%s'] * min(len(pk_list), 2000))
            conds.append('%s IN (%s)' % (p_ident, placeholders))
            params.extend(pk_list[:2000])
        wf = validate_where_filter(where_filter)
        if wf:
            conds.append('(%s)' % wf)
        where_sql = (' WHERE ' + ' AND '.join(conds)) if conds else ''
        order_sql = ' ORDER BY %s' % safe_ident(pk_column, self.engine) if pk_column else ''
        lim = max(1, min(int(max_rows or 2000), 10000))
        sql = 'SELECT * FROM %s%s%s LIMIT %d' % (t_ref, where_sql, order_sql, lim)
        rows = self._query(sql, tuple(params), dbname=db_name)
        out = []
        for r in rows:
            out.append({k: _jsonable(v) for k, v in r.items()})
        return out

    def upsert_rows(self, db_name, table_name, pk_column, rows):
        """参数化恢复被篡改行 / 补回被删除行"""
        if not rows:
            return 0
        p_ident = safe_ident(pk_column, self.engine)
        t_ref = safe_ident(table_name, self.engine)
        if self.engine == 'mysql' and db_name:
            t_ref = safe_ident(db_name, self.engine) + '.' + t_ref
        conn = self._connect(db_name)
        n = 0
        try:
            cur = conn.cursor()
            try:
                for r in rows:
                    cols = list(r.keys())
                    if pk_column not in cols:
                        continue
                    col_sql = ', '.join(safe_ident(c, self.engine) for c in cols)
                    ph = ', '.join(['%s'] * len(cols))
                    vals = tuple(r[c] for c in cols)
                    if self.engine == 'mysql':
                        upd = ', '.join('%s=VALUES(%s)' % (safe_ident(c, self.engine), safe_ident(c, self.engine))
                                       for c in cols if c != pk_column)
                        sql = 'INSERT INTO %s (%s) VALUES (%s) ON DUPLICATE KEY UPDATE %s' % (t_ref, col_sql, ph, upd or p_ident + '=' + p_ident)
                    else:
                        upd = ', '.join('%s=EXCLUDED.%s' % (safe_ident(c, self.engine), safe_ident(c, self.engine))
                                        for c in cols if c != pk_column)
                        sql = 'INSERT INTO %s (%s) VALUES (%s) ON CONFLICT (%s) DO UPDATE SET %s' % (t_ref, col_sql, ph, p_ident, upd)
                    cur.execute(sql, vals)
                    n += 1
            finally:
                try:
                    cur.close()
                except Exception:
                    pass
        finally:
            conn.close()
        return n

    def delete_rows_by_pk(self, db_name, table_name, pk_column, pks):
        if not pks:
            return 0
        p_ident = safe_ident(pk_column, self.engine)
        t_ref = safe_ident(table_name, self.engine)
        if self.engine == 'mysql' and db_name:
            t_ref = safe_ident(db_name, self.engine) + '.' + t_ref
        conn = self._connect(db_name)
        try:
            cur = conn.cursor()
            try:
                ph = ','.join(['%s'] * len(pks))
                cur.execute('DELETE FROM %s WHERE %s IN (%s)' % (t_ref, p_ident, ph), tuple(pks))
                return len(pks)
            finally:
                try:
                    cur.close()
                except Exception:
                    pass
        finally:
            conn.close()
