# -*- coding: utf-8 -*-
"""
SQL 防火墙分词与规则判定引擎（纯标准库，零依赖）
================================================
设计要点（防止“字符串包含关键字误杀”与“注释拼接绕过”两个极端）：
1. 真正的字符级状态机分词：
   - 单引号/双引号字符串字面量整体折叠为占位 token <STR>，字符串内的 'drop table' 等字样绝不触发拦截；
   - 反引号标识符（MySQL）与双引号标识符（PG）记为 QIDENT，与 SQL 关键字 token 严格区分；
   - PG dollar-quoted 字符串（$tag$...$tag$）完整跳过，避免存储过程函数体干扰分词；
   - 普通注释 /* ... */ 与 -- / # 行注释替换为空格（防 DR/**/OP 拼接为 DROP 绕过，同时也符合真实 SQL 解析语义）；
   - MySQL 可执行注释 /*!50000 DROP ... */ 按 MySQL 真实语义展开内部 SQL 再分词（防可执行注释绕过）。
2. 多语句拆分：按顶层的分号 ; 拆分多条语句，任意一条被判定 block 则整条客户端报文全部拦截，绝不放部分过去。
3. 返回结构清晰的 trace 信息，便于面板「模拟攻击测试」展示判定原因。
"""
import re
from fnmatch import fnmatch

RULE_CATEGORIES = [
    ('block_ddl_drop', '删库 / 删表 / 删对象', True, 'block'),
    ('block_truncate', 'TRUNCATE 清空表', True, 'block'),
    ('block_alter_drop', 'ALTER 删列 / 删约束', True, 'block'),
    ('block_unsafe_dml', '无 WHERE 条件全表改删', True, 'block'),
    ('block_file_ops', '文件读写与系统命令（写马/读文件）', True, 'block'),
    ('block_priv_escalation', '数据库提权与新增账号', True, 'block'),
    ('block_schema_probe', '敏感系统表探测', False, 'block'),
    ('block_time_blind', '时间盲注函数 SLEEP/BENCHMARK', False, 'block'),
    ('block_mass_select', '无 LIMIT 全表批量拉取', False, 'block'),
]

_CATEGORY_MAP = {k: (label, en, act) for k, label, en, act in RULE_CATEGORIES}

_LABELS = {k: v[0] for k, v in _CATEGORY_MAP.items()}
_LABELS['custom_deny'] = '自定义拦截规则'


def default_sql_rules():
    rules = {
        'enabled': True,          # SQL 防火墙总开关（关闭则代理只转发记录，不阻断）
        'allow_db_users': [],     # 放行的数据库用户名（通配符，如 ['root', 'backup_*']）
        'allow_sql_patterns': [], # 自定义放行 SQL 正则（优先于所有 block 规则）
        'exempt_tables': [],      # 豁免无 WHERE 改删检查的表通配（如日志/队列临时表）
        'custom_deny': [],        # [{pattern: '...', note: '...', enabled: True}]
    }
    for key, _label, en, act in RULE_CATEGORIES:
        rules[key] = {'enabled': bool(en), 'action': act}
    return rules


def merge_sql_rules(raw):
    rules = default_sql_rules()
    if isinstance(raw, dict):
        rules['enabled'] = bool(raw.get('enabled', True))
        for k in ('allow_db_users', 'allow_sql_patterns', 'exempt_tables'):
            v = raw.get(k, [])
            if isinstance(v, list):
                rules[k] = [str(x).strip() for x in v if str(x).strip()][:200]
        cd = raw.get('custom_deny')
        if isinstance(cd, list):
            rules['custom_deny'] = [
                {'pattern': str(c.get('pattern', ''))[:200],
                 'note': str(c.get('note', ''))[:120],
                 'enabled': bool(c.get('enabled', True))}
                for c in cd if isinstance(c, dict) and str(c.get('pattern', '')).strip()
            ][:100]
        for key in _CATEGORY_MAP:
            val = raw.get(key)
            if isinstance(val, dict):
                rules[key] = {
                    'enabled': bool(val.get('enabled', rules[key]['enabled'])),
                    'action': 'block' if val.get('action') == 'block' else 'audit',
                }
            elif isinstance(val, bool):
                rules[key] = {'enabled': val, 'action': rules[key]['action']}
    return rules


# ---------------------------------------------------------------------------
# 分词器
# ---------------------------------------------------------------------------
_IDENT_START = re.compile(r'[A-Za-z_-￿]')
_IDENT_CHAR = re.compile(r'[A-Za-z0-9_$-￿]')
_DIGIT = re.compile(r'[0-9]')
_DOLLAR_TAG = re.compile(r'\$[A-Za-z_0-9]*\$')


def tokenize(sql, engine='mysql', _depth=0):
    """返回 token 列表: [(kind, value)]，kind in {'WORD','QIDENT','STR','NUM','PUNCT','OP'}"""
    if not isinstance(sql, str):
        sql = sql.decode('utf-8', 'replace') if isinstance(sql, (bytes, bytearray)) else str(sql)
    tokens = []
    i, n = 0, len(sql)
    pg = (engine == 'postgres')
    while i < n:
        ch = sql[i]
        # 空白
        if ch.isspace():
            i += 1
            continue
        # 行注释 --（后面是空白或结尾）和 MySQL # 注释
        if ch == '-' and i + 1 < n and sql[i + 1] == '-':
            j = sql.find('\n', i + 2)
            i = n if j < 0 else j + 1
            tokens.append(('PUNCT', ' '))
            continue
        if ch == '#' and not pg:
            j = sql.find('\n', i + 1)
            i = n if j < 0 else j + 1
            tokens.append(('PUNCT', ' '))
            continue
        # 块注释（含 MySQL 可执行注释 /*!...*/）
        if ch == '/' and i + 1 < n and sql[i + 1] == '*':
            end = sql.find('*/', i + 2)
            inner = sql[i + 2:end] if end >= 0 else sql[i + 2:]
            is_exec = inner.startswith('!')
            if is_exec:
                inner_body = inner[1:]
                m = re.match(r'\s*\d{5,6}\s*(.*)', inner_body, re.S)
                exec_sql = m.group(1) if m else inner_body
                if _depth < 4:
                    tokens.extend(tokenize(exec_sql, engine=engine, _depth=_depth + 1))
            i = (end + 2) if end >= 0 else n
            tokens.append(('PUNCT', ' '))
            continue
        # 单引号字符串
        if ch == "'":
            i += 1
            while i < n:
                if sql[i] == '\\' and not pg and i + 1 < n:
                    i += 2
                    continue
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            tokens.append(('STR', '?'))
            continue
        # 双引号：PG 默认作标识符；MySQL 默认作字符串
        if ch == '"':
            i += 1
            while i < n:
                if sql[i] == '\\' and not pg and i + 1 < n:
                    i += 2
                    continue
                if sql[i] == '"':
                    if i + 1 < n and sql[i + 1] == '"':
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            tokens.append(('QIDENT', '<dq_ident>') if pg else ('STR', '?'))
            continue
        # 反引号标识符
        if ch == '`':
            i += 1
            buf = []
            while i < n:
                if sql[i] == '`':
                    if i + 1 < n and sql[i + 1] == '`':
                        buf.append('`')
                        i += 2
                        continue
                    i += 1
                    break
                buf.append(sql[i])
                i += 1
            tokens.append(('QIDENT', ''.join(buf)))
            continue
        # PG dollar-quoted 字符串
        if pg and ch == '$':
            m = _DOLLAR_TAG.match(sql, i)
            if m:
                tag = m.group(0)
                close = sql.find(tag, m.end())
                i = n if close < 0 else close + len(tag)
                tokens.append(('STR', '?'))
                continue
        # 数字
        if _DIGIT.match(ch):
            j = i + 1
            while j < n and (_IDENT_CHAR.match(sql[j]) or sql[j] == '.'):
                j += 1
            tokens.append(('NUM', sql[i:j]))
            i = j
            continue
        # 普通关键字/标识符
        if _IDENT_START.match(ch):
            j = i + 1
            while j < n and _IDENT_CHAR.match(sql[j]):
                j += 1
            tokens.append(('WORD', sql[i:j].upper()))
            i = j
            continue
        # 标点与运算符
        tokens.append(('PUNCT', ch))
        i += 1
    return tokens


def norm_tokens(tokens):
    parts = []
    for kind, val in tokens:
        if kind == 'WORD':
            parts.append(val)
        elif kind == 'QIDENT':
            parts.append('`%s`' % val if val != '<dq_ident>' else '"ident"')
        elif kind == 'STR':
            parts.append('?')
        else:
            parts.append(val)
    return ' '.join(parts).strip()


def split_statements(sql, engine='mysql'):
    """按顶层分号拆分多语句，返回每条语句的 (tokens, norm_sql)"""
    toks = tokenize(sql, engine=engine)
    groups, cur = [], []
    for t in toks:
        if t[0] == 'PUNCT' and t[1] == ';':
            if cur:
                groups.append(cur)
                cur = []
        elif t != ('PUNCT', ' '):
            cur.append(t)
    if cur:
        groups.append(cur)
    return [(g, norm_tokens(g)) for g in groups]


def _kw_seq(tokens):
    """把连续单词合并为关键字序列字符串，如 DROP TABLE / INTO OUTFILE"""
    return ' '.join(v for k, v in tokens if k == 'WORD')


def _match_ident_path(tokens, start_idx):
    """从 tokens[start_idx] 解析表名（支持 db.table / `db`.`table`），返回 (table_part, full_part, next_idx)"""
    parts = []
    i = start_idx
    while i < len(tokens):
        k, v = tokens[i]
        if k == 'WORD' or k == 'QIDENT':
            if k == 'QIDENT' and v == '<dq_ident>':
                v = 'ident'
            parts.append(v if k == 'QIDENT' else v)
            i += 1
            if i < len(tokens) and tokens[i] == ('PUNCT', '.'):
                i += 1
                continue
            break
        break
    if not parts:
        return '', '', i
    return parts[-1].strip('`').lower(), '.'.join(p.strip('`') for p in parts).lower(), i


def _extract_tables(tokens):
    """提取语句里涉及的表名（小写）"""
    tables = set()
    i = 0
    targets = {'FROM', 'INTO', 'UPDATE', 'TABLE', 'TRUNCATE', 'JOIN'}
    while i < len(tokens):
        k, v = tokens[i]
        if k == 'WORD' and v in targets:
            # 跳过 IF NOT EXISTS / IF EXISTS / ONLY / TEMPORARY
            j = i + 1
            while j < len(tokens) and tokens[j][0] == 'WORD' and tokens[j][1] in (
                    'IF', 'NOT', 'EXISTS', 'ONLY', 'TEMPORARY', 'TABLE'):
                j += 1
            tname, _full, _ = _match_ident_path(tokens, j)
            if tname:
                tables.add(tname)
        elif k == 'PUNCT' and v == ',':
            # 简单多表 UPDATE a, b SET ...
            pass
        i += 1
    return tables


def _is_whereless_dml(tokens):
    """判断 UPDATE/DELETE 是否缺少有效 WHERE（含 WHERE 1=1 / WHERE true 恒真绕过）"""
    # 只检查顶层关键字（括号外的 WHERE）
    depth = 0
    has_where = False
    where_idx = -1
    has_limit = False
    for idx, (k, v) in enumerate(tokens):
        if k == 'PUNCT':
            if v == '(':
                depth += 1
            elif v == ')':
                depth = max(0, depth - 1)
        elif k == 'WORD' and depth == 0:
            if v == 'WHERE':
                has_where = True
                where_idx = idx
            elif v == 'LIMIT':
                has_limit = True
    if has_limit:
        return False   # 有 LIMIT 的分批删除不视为全表清空
    if not has_where:
        return True
    # 检查恒真条件 WHERE 1=1 / 1 = 1 / true
    tail = tokens[where_idx + 1:]
    norm = ' '.join(v for k, v in tail if k in ('WORD', 'NUM', 'PUNCT'))
    norm_compact = norm.replace(' ', '')
    for pat in ('1=1', 'TRUE=TRUE', "'1'='1'"):
        if pat.replace("'", '') in norm_compact.replace('?', ''):
            if norm_compact in (pat.replace("'", ''), pat.replace("'", '') + ')') or norm_compact.startswith(pat.replace("'", '') + 'OR') or norm_compact.startswith(pat.replace("'", '') + 'AND'):
                return True
            # 对纯恒真式（WHERE 1=1 或 WHERE 1=1 ORDER BY ...）
            if re.match(r'^1=1(\b|\s|$)', norm) and ' AND ' not in norm:
                return True
    if norm.strip().rstrip(')').strip().upper() in ('TRUE', '1'):
        return True
    return False


def _classify(tokens, norm, engine='mysql'):
    """返回命中的风险列表 [(rule_key, detail)]（不含规则开关，开关在 judge_sql 中判定）"""
    hits = []
    if not tokens:
        return hits
    first = tokens[0]
    first_kw = first[1] if first[0] == 'WORD' else ''
    kw_str = _kw_seq(tokens)
    up_norm = norm.upper()

    # 1. DROP 库/表/视图/用户等
    if first_kw == 'DROP' or (first_kw == 'ALTER' and ' DROP ' in ' ' + kw_str + ' '):
        if first_kw == 'DROP':
            # DROP 后面跟的对象类型
            second = next((tokens[i][1] for i in range(1, min(len(tokens), 6))
                           if tokens[i][0] == 'WORD' and tokens[i][1] not in ('TEMPORARY', 'IF', 'EXISTS', 'TABLESPACE')), '')
            if second in ('DATABASE', 'SCHEMA', 'TABLE', 'VIEW', 'TRIGGER', 'FUNCTION', 'PROCEDURE', 'EVENT', 'USER', 'ROLE', 'INDEX'):
                hits.append(('block_ddl_drop', '执行 DROP ' + second + ' 删除数据库对象'))
    # ALTER TABLE ... DROP
    if first_kw == 'ALTER' and re.search(r'\bALTER\s+TABLE\b[\s\S]*\bDROP\b', up_norm):
        hits.append(('block_alter_drop', 'ALTER TABLE 删除列/约束或重命名结构'))

    # 2. TRUNCATE
    if first_kw == 'TRUNCATE':
        hits.append(('block_truncate', 'TRUNCATE 清空整表数据'))

    # 4. 无 WHERE 的 UPDATE/DELETE（DELETE FROM t 或 DELETE t FROM t ...）
    if first_kw == 'UPDATE' or first_kw == 'DELETE':
        if _is_whereless_dml(tokens):
            hits.append(('block_unsafe_dml', first_kw + ' 语句未包含有效 WHERE 条件，可能清空整张表'))

    # 5. 文件读写与系统命令（基于 norm，不含字符串内容但能看到关键字结构）
    #    INTO OUTFILE / DUMPFILE / INFILE
    if re.search(r'\bINTO\s+(OUTFILE|DUMPFILE)\b', kw_str):
        hits.append(('block_file_ops', 'INTO OUTFILE/DUMPFILE 试图向服务器磁盘写入文件'))
    if re.search(r'\bLOAD\s+DATA\b[\s\S]*\bINFILE\b', kw_str):
        hits.append(('block_file_ops', 'LOAD DATA INFILE 批量导入磁盘文件'))
    if re.search(r'\bLOAD_FILE\s*\(', up_norm):
        hits.append(('block_file_ops', 'LOAD_FILE() 试图读取服务器任意文件'))
    # PG 危险函数与 COPY PROGRAM
    if re.search(r'\bPG_(READ_FILE|READ_BINARY_FILE|WRITE_FILE|LS_DIR|LS_LOGDIR|STAT_FILE)\b\s*\(', up_norm):
        hits.append(('block_file_ops', 'PostgreSQL 文件系统读取/目录列举函数调用'))
    if re.search(r'\b(LO_IMPORT|LO_EXPORT)\b\s*\(', up_norm):
        hits.append(('block_file_ops', 'PostgreSQL 大对象文件导入导出（可写 Webshell）'))
    if first_kw == 'COPY' and re.search(r'\b(PROGRAM)\b', kw_str):
        hits.append(('block_file_ops', 'PostgreSQL COPY ... PROGRAM 执行操作系统命令'))
    if re.search(r'\b(SYS_EXEC|SYS_EVAL)\b\s*\(', up_norm) or 'XP_CMDSHELL' in up_norm:
        hits.append(('block_file_ops', '调用 UDF / 扩展执行系统命令'))

    # 6. 提权与账号操作
    if first_kw in ('GRANT', 'REVOKE'):
        hits.append(('block_priv_escalation', first_kw + ' 修改数据库账号权限'))
    if first_kw in ('CREATE', 'ALTER', 'DROP', 'RENAME') and re.search(r'\b(USER|ROLE)\b', kw_str[:60]):
        if first_kw != 'DROP' or 'USER' in kw_str or 'ROLE' in kw_str:
            hits.append(('block_priv_escalation', '创建 / 修改 / 删除数据库账号或角色'))
    if first_kw == 'SET' and re.search(r'\b(PASSWORD|GLOBAL\s+SQL_LOG|GLOBAL\s+GENERAL_LOG|GLOBAL\s+SECURE_FILE_PRIV)\b', kw_str):
        hits.append(('block_priv_escalation', '修改密码或全局高危系统参数'))
    if first_kw == 'SET' and re.search(r'\bGLOBAL\b', kw_str) and re.search(r'\b(SUPER|LOCAL_INFILE|LOG_BIN|PLUGIN_DIR)\b', up_norm):
        hits.append(('block_priv_escalation', '修改高危全局数据库参数'))

    # 7. 敏感系统表探测（默认 audit）
    if re.search(r'\bINFORMATION_SCHEMA\b|`|pg_catalog\b', up_norm):
        if 'INFORMATION_SCHEMA' in up_norm or 'PG_CATALOG' in up_norm:
            hits.append(('block_schema_probe', '探测 information_schema / pg_catalog 元数据结构'))

    # 8. 时间盲注
    if re.search(r'\b(SLEEP|PG_SLEEP|PG_SLEEP_FOR|BENCHMARK)\b\s*\(', up_norm):
        hits.append(('block_time_blind', '包含 SLEEP / BENCHMARK / PG_SLEEP 时间盲注函数'))

    # 9. 无 LIMIT 大批量拉取（仅对 SELECT ... FROM 业务表判定）
    if first_kw == 'SELECT' and 'FROM' in kw_str:
        has_limit = bool(re.search(r'\bLIMIT\b', kw_str))
        is_union = bool(re.search(r'\bUNION\b', kw_str))
        if not has_limit and (is_union or 'INTO' in kw_str):
            hits.append(('block_mass_select', '无 LIMIT 的 UNION/INTO 批量查询，疑似拖库或注入拉取'))
    return hits


def judge_sql(sql, rules=None, context=None, engine='mysql'):
    """
    判定一条或多条 SQL。
    返回: {
      verdict: 'allow' | 'block' | 'audit',
      rule_key: str, label: str, reason: str,
      matched_sql: str, preview: str
    }
    """
    rules = merge_sql_rules(rules)
    context = context or {}
    preview = (sql or '').strip()[:240]

    def result(verdict, rule_key='', reason=''):
        label = _LABELS.get(rule_key, '自定义放行' if rule_key == 'allow_pattern' else '安全放行')
        return {
            'verdict': verdict, 'rule_key': rule_key, 'label': label,
            'reason': reason, 'preview': preview,
        }

    if not sql or not sql.strip():
        return result('allow', '', '空 SQL 放行')

    if not rules['enabled']:
        return result('allow', '', 'SQL 防火墙总开关已关闭，仅透明转发')

    # 防绕过：SQL 层动态预处理 PREPARE stmt FROM '...' / EXECUTE stmt
    s_strip = sql.lstrip()
    m_prep = re.match(r"^PREPARE\s+([A-Za-z0-9_]+)\s+FROM\s+'((?:[^'\\]|\\.|'')*)'", s_strip, re.I | re.S)
    if m_prep:
        raw_inner = m_prep.group(2).replace("\\'", "'").replace("''", "'").replace('\\\\', '\\')
        inner_res = judge_sql(raw_inner, rules, context, engine)
        if inner_res['verdict'] == 'block':
            inner_res['reason'] = 'PREPARE 动态预处理内嵌高危 SQL: ' + inner_res['reason']
            return inner_res
    m_exec = re.match(r'^EXECUTE\s+([A-Za-z0-9_]+)\s*$', s_strip, re.I)
    if m_exec and isinstance(context.get('prepared_map'), dict):
        key_p = m_exec.group(1).lower()
        pmap = {str(k).lower(): v for k, v in context['prepared_map'].items()}
        if key_p in pmap:
            inner_res = judge_sql(pmap[key_p], rules, context, engine)
            if inner_res['verdict'] == 'block':
                inner_res['reason'] = 'EXECUTE 动态执行内嵌高危 SQL: ' + inner_res['reason']
                return inner_res

    # 0. 数据库账号白名单
    db_user = str(context.get('db_user', '') or '').lower()
    if db_user and rules['allow_db_users']:
        for pat in rules['allow_db_users']:
            if fnmatch(db_user, pat.lower()):
                return result('allow', 'allow_user', '命中数据库账号白名单: %s' % pat)

    stmts = split_statements(sql, engine=engine)
    if not stmts:
        return result('allow', '', '无有效语句')

    audit_notes = []
    for idx, (toks, norm) in enumerate(stmts):
        # 自定义放行正则（最高优先，检查原始 SQL）
        for pat in rules['allow_sql_patterns']:
            try:
                if re.search(pat, sql, re.I):
                    return result('allow', 'allow_pattern', '命中自定义放行正则: %s' % pat[:80])
            except re.error:
                continue

        hits = _classify(toks, norm, engine=engine)

        # 表豁免（仅豁免 block_unsafe_dml）
        tables = _extract_tables(toks)
        exempt_unsafe = False
        if rules['exempt_tables'] and tables:
            exempt_unsafe = all(
                any(fnmatch(t, p.lower()) for p in [x.lower() for x in rules['exempt_tables']])
                for t in tables
            )
        if exempt_unsafe:
            hits = [h for h in hits if h[0] != 'block_unsafe_dml']

        # 自定义拒绝正则（在规范化 SQL 上匹配，防注释/字符串变形绕过）
        custom_rule = None
        for c in rules['custom_deny']:
            if not c.get('enabled', True):
                continue
            try:
                if re.search(c['pattern'], norm, re.I):
                    custom_rule = c
                    break
            except re.error:
                continue
        if custom_rule:
            return result('block', 'custom_deny',
                          '命中自定义拦截规则: %s' % (custom_rule.get('note') or custom_rule['pattern']))

        for rkey, detail in hits:
            conf = rules.get(rkey, {'enabled': False, 'action': 'block'})
            if not conf.get('enabled'):
                continue
            if conf.get('action') == 'block':
                prefix = '第 %d 条语句 ' % (idx + 1) if len(stmts) > 1 else ''
                return result('block', rkey, prefix + detail + '（' + rkey + '）')
            else:
                audit_notes.append((rkey, detail))

    if audit_notes:
        return result('audit', audit_notes[0][0], audit_notes[0][1])
    return result('allow', '', '未命中拦截规则')


def rule_catalog():
    """给前端渲染规则开关列表"""
    out = []
    for key, label, en, act in RULE_CATEGORIES:
        out.append({
            'key': key, 'label': label, 'default_enabled': en, 'default_action': act,
            'is_pattern_rule': False,
        })
    out.append({'key': 'custom_deny', 'label': '自定义拦截规则', 'default_enabled': True, 'default_action': 'block', 'is_pattern_rule': True})
    return out
