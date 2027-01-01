-- ============================================================================
-- 防篡改「前置拦截模式」数据库变更（纯增量，可重复执行）
-- 适用：现有 tamper_guard 插件 SQLite 库（DB_PATH，WAL 模式）
-- 原则：
--   1. 不修改 baseline、alerts、dirs、excludes 等原表的任何字段与既有数据；
--   2. 临时放行任务复用现有 allow_windows 表（仅幂等新增 channel 列，见 migrate.py）；
--   3. 前置拦截明细写入新表 prehook_logs，同时写一条摘要进 alerts(source='prehook')
--      以复用原有告警聚合/Webhook/概览计数；
--   4. 【前置拦截日志】与【旧模式恢复日志】由视图 v_tamper_unified_logs 统一区分。
-- 注意：allow_windows.channel 的 ALTER TABLE 幂等补列由 migrate.py 执行（纯 SQL 无法幂等 ALTER）。
-- ============================================================================

BEGIN;

-- 1. 保护目录级拦截规则（单条目录独立配置，优先级高于全局配置）
--    actions: JSON 字符串，9 类动作布尔值；use_global=1 时忽略本字段与 ext_filter，跟随全局配置。
--    ext_filter: 逗号分隔后缀（如 php,html,js,.htaccess），空字符串表示不限制后缀。
CREATE TABLE IF NOT EXISTS prehook_dir_rules(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  path TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT 'custom',
  enabled INTEGER NOT NULL DEFAULT 1,
  use_global INTEGER NOT NULL DEFAULT 0,
  actions TEXT NOT NULL DEFAULT '',
  ext_filter TEXT NOT NULL DEFAULT '',
  priority INTEGER NOT NULL DEFAULT 100,
  note TEXT NOT NULL DEFAULT '',
  added_at INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_prehook_dir_path ON prehook_dir_rules(path);
CREATE INDEX IF NOT EXISTS idx_prehook_dir_enabled ON prehook_dir_rules(enabled);

-- 2. 统一白名单表（进程 / 用户 / 用户组 / 排除目录 / 单文件白名单，全部支持通配符）
--    kind:
--      'process'     进程白名单（进程名或绝对路径；pattern 含 / 视为路径，否则视为进程名）
--      'user'        用户白名单（用户名或数字 UID）
--      'group'       用户组白名单（组名或数字 GID，同时匹配进程主组与附加组）
--      'exclude_dir' 排除目录（目录前缀或 glob，如 /www/wwwroot/site/uploads、*/cache/*）
--      'file'        单文件白名单（具体文件或文件 glob，如 /www/a/config.php、*/index.html）
--    value_type: 'auto'（按内容自动识别 name/path/uid/gid）| 'name' | 'path' | 'uid' | 'gid'
CREATE TABLE IF NOT EXISTS prehook_whitelist(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,
  pattern TEXT NOT NULL,
  value_type TEXT NOT NULL DEFAULT 'auto',
  enabled INTEGER NOT NULL DEFAULT 1,
  note TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_prehook_wl_uniq
  ON prehook_whitelist(kind, pattern, value_type);
CREATE INDEX IF NOT EXISTS idx_prehook_wl_kind ON prehook_whitelist(kind, enabled);

-- 3. 前置拦截日志（内核钩子/拦截服务落库；与旧模式恢复日志物理隔离）
CREATE TABLE IF NOT EXISTS prehook_logs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL DEFAULT 0,
  backend TEXT NOT NULL DEFAULT 'ebpf',
  action TEXT NOT NULL DEFAULT '',
  verdict TEXT NOT NULL DEFAULT 'deny',
  path TEXT NOT NULL DEFAULT '',
  src_path TEXT NOT NULL DEFAULT '',
  pid INTEGER NOT NULL DEFAULT 0,
  ppid INTEGER NOT NULL DEFAULT 0,
  uid INTEGER NOT NULL DEFAULT 0,
  gid INTEGER NOT NULL DEFAULT 0,
  comm TEXT NOT NULL DEFAULT '',
  exe TEXT NOT NULL DEFAULT '',
  rule_id INTEGER NOT NULL DEFAULT 0,
  dir_path TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  notified INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_prehook_logs_ts ON prehook_logs(ts);
CREATE INDEX IF NOT EXISTS idx_prehook_logs_action ON prehook_logs(action);
CREATE INDEX IF NOT EXISTS idx_prehook_logs_verdict ON prehook_logs(verdict);
CREATE INDEX IF NOT EXISTS idx_prehook_logs_path ON prehook_logs(path);

-- 4. 统一日志视图（仅查询用；区分 log_type = prehook / restore）
--    前置拦截日志：取 prehook_logs 明细；
--    旧模式恢复日志：取原 alerts 表中旧模式处置产生的 modified/deleted/restored 记录，
--                    并排除 source='prehook' 的摘要行，避免同一次拦截重复出现。
DROP VIEW IF EXISTS v_tamper_unified_logs;
CREATE VIEW v_tamper_unified_logs AS
SELECT
  id,
  'prehook' AS log_type,
  ts,
  backend,
  action,
  verdict,
  path,
  src_path,
  pid,
  uid,
  gid,
  comm,
  reason AS detail,
  0 AS handled,
  'high' AS level
FROM prehook_logs
UNION ALL
SELECT
  id,
  'restore' AS log_type,
  ts,
  'legacy' AS backend,
  action,
  CASE WHEN action='restored' THEN 'restored' ELSE action END AS verdict,
  path,
  '' AS src_path,
  0 AS pid,
  0 AS uid,
  0 AS gid,
  '' AS comm,
  detail,
  handled,
  level
FROM alerts
WHERE source != 'prehook'
  AND action IN ('modified', 'deleted', 'restored');

COMMIT;
