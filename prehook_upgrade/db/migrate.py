# -*- coding: utf-8 -*-
"""
前置拦截模式：幂等数据库迁移片段
==============================
集成方式（二选一）：
  A. 独立脚本执行：python db/migrate.py /path/to/tg.db
  B. 在 tg_core.py 的 init_db() 末尾加一行（见 patches/tg_core_snippet.py）：
         import prehook_migrate; prehook_migrate.migrate_db(con)

只做增量：CREATE TABLE/INDEX IF NOT EXISTS + _ensure_columns 补列；不改动任何既有数据。
兼容 Python 3.7+，仅用标准库。
"""
import os
import sys
import sqlite3
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SQL_FILE = os.path.join(HERE, '001_prehook_schema.sql')

# 需要补列的既有表：复用 allow_windows 作为前置拦截「临时放行任务」存储。
# channel='legacy' 为原有学习模式放行窗口；channel='prehook' 为前置拦截放行任务（不影响旧逻辑查询）。
EXTRA_COLUMNS = {
    'allow_windows': {
        'channel': "TEXT NOT NULL DEFAULT 'legacy'",
    },
}


def ensure_columns(con, table, cols):
    """与 tg_core._ensure_columns 同款幂等补列。"""
    try:
        have = set(r[1] for r in con.execute('PRAGMA table_info(%s)' % table).fetchall())
    except Exception:
        return
    for name, decl in cols.items():
        if name in have:
            continue
        try:
            con.execute('ALTER TABLE %s ADD COLUMN %s %s' % (table, name, decl))
        except Exception:
            pass


def _table_exists(con, name):
    row = con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone()
    return row is not None


def migrate_db(con, sql_file=None):
    """幂等迁移入口；con 为 sqlite3 连接（tg_core.get_db() 返回值可直接传入）。"""
    path = sql_file or SQL_FILE
    with open(path, 'r', encoding='utf-8') as f:
        sql = f.read()
    for table, cols in EXTRA_COLUMNS.items():
        if _table_exists(con, table):
            ensure_columns(con, table, cols)
    con.executescript(sql)
    # 若库中尚无 meta 表（极端情况自建测试库），确保存在，供运行态标记使用
    con.execute('CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT DEFAULT \'\')')
    con.commit()
    return {
        'ok': True,
        'tables': ['prehook_dir_rules', 'prehook_whitelist', 'prehook_logs'],
        'view': 'v_tamper_unified_logs',
        'ts': int(time.time()),
    }


if __name__ == '__main__':
    if len(sys.argv) > 1:
        dbp = sys.argv[1]
    else:
        dbp = os.environ.get('TG_DB_PATH', '')
    if not dbp:
        print('usage: python migrate.py <tg.db path>')
        sys.exit(2)
    conn = sqlite3.connect(dbp, timeout=30)
    try:
        print(migrate_db(conn))
    finally:
        conn.close()
