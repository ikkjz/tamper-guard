/* tamper_guard 宝塔插件前端逻辑 */
var tg = {
  cur: 'overview',
  taskId: null,
  _timer: null,
  _alerts: [],
  _baseline: [],
  _dirs: [],
  _excludes: [],
  _locks: [],
  _shells: [],
  _quarantine: [],
  alertState: { p: 1, filter: 'all' },
  baseState: { p: 1, kw: '' },
  shellState: { p: 1, filter: 'all' },
  auditState: { p: 1, kw: '' },
  _audits: [],

  /* ---------- 基础工具 ---------- */
  esc: function (s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  },
  fmt: function (ts) {
    ts = Number(ts) || 0;
    if (!ts) return '-';
    var d = new Date(ts * 1000);
    function z(n) { return n < 10 ? '0' + n : '' + n; }
    return d.getFullYear() + '-' + z(d.getMonth() + 1) + '-' + z(d.getDate()) + ' ' + z(d.getHours()) + ':' + z(d.getMinutes()) + ':' + z(d.getSeconds());
  },
  size: function (n) {
    n = Number(n) || 0;
    if (n < 1024) return n + ' B';
    var u = ['KB', 'MB', 'GB', 'TB'], i = -1;
    do { n = n / 1024; i++; } while (n >= 1024 && i < u.length - 1);
    return n.toFixed(n >= 100 ? 0 : (n >= 10 ? 1 : 2)) + ' ' + u[i];
  },
  msg: function (text, icon) {
    try { layer.msg(text, { icon: icon || 1, time: 2500 }); } catch (e) { console.log(text); }
  },
  api: function (method, data, cb) {
    var self = this;
    $.ajax({
      type: 'POST',
      url: '/plugin?action=a&s=' + encodeURIComponent(method) + '&name=tamper_guard',
      data: data || {},
      dataType: 'json',
      success: function (r) {
        if (r && r.status === false) {
          self.msg(r.msg || '操作失败', 2);
          if (cb) cb(r);
          return;
        }
        if (cb) cb(r || {});
      },
      error: function (x) {
        self.msg('请求失败（HTTP ' + x.status + '），请确认插件已正确安装', 2);
      }
    });
  },

  /* ---------- 任务轮询 ---------- */
  taskSummary: function (d) {
    if (!d || typeof d !== 'object') return '已完成';
    var names = {
      scanned: '校验文件', modified: '发现篡改', restored: '已自动恢复', deleted: '被删除',
      created: '新增文件', quarantined: '已隔离', found: '疑似 Webshell', webshells: '未处理 Webshell',
      'new': '新增基线', changed: '基线变化', same: '未变化', skipped_deleted: '移除基线',
      failed: '读取失败', elapsed: '耗时(s)', files: '文件总数'
    };
    var arr = [];
    for (var k in d) {
      if (Object.prototype.hasOwnProperty.call(d, k)) {
        arr.push((names[k] || k) + ' ' + d[k]);
      }
    }
    return arr.join('，');
  },
  watchTask: function (id) {
    var self = this;
    this.taskId = id;
    var bar = $('#tg_taskbar');
    function poll() {
      self.api('get_task', { task_id: id }, function (r) {
        var t = r.task || {};
        var running = (t.status === 'queued' || t.status === 'running');
        bar.removeClass('err').show();
        if (running) {
          bar.html('任务执行中：' + self.esc(t.name || '') + ' ...');
          self._timer = setTimeout(poll, 1200);
          return;
        }
        self.taskId = null;
        var ok = (t.status === 'done');
        bar.toggleClass('err', !ok);
        var text = ok
          ? ('任务完成：' + (t.name || '') + ' —— ' + self.taskSummary(t.result_data))
          : ('任务失败：' + (t.result || '未知错误'));
        bar.html(self.esc(text));
        self.msg(text, ok ? 1 : 2);
        setTimeout(function () { if (!self.taskId) bar.fadeOut(300); }, 5000);
        self.tab(self.cur);
      });
    }
    poll();
  },
  runTask: function (method) {
    var self = this;
    this.api(method, {}, function (r) {
      if (r && r.status && r.task_id) self.watchTask(r.task_id);
    });
  },
  confirmTask: function (method, label, warn) {
    var self = this;
    var text = (warn || '') + '确定执行「' + label + '」？';
    layer.confirm(text, { title: '确认操作', btn: ['确定', '取消'] }, function (idx) {
      layer.close(idx);
      self.runTask(method);
    }, function (idx) { layer.close(idx); });
  },

  /* ---------- 通用渲染片段 ---------- */
  card: function (title, value, sub, cls) {
    return '<div class="tg-card"><div class="t">' + this.esc(title) + '</div><div class="v ' + (cls || '') + '">'
      + this.esc(value) + '</div><div class="s">' + this.esc(sub || '') + '</div></div>';
  },
  actionTag: function (action) {
    var map = {
      modified: ['已篡改', 'tg-tag-red'], deleted: ['被删除', 'tg-tag-red'], created: ['新增文件', 'tg-tag-orange'],
      attrib: ['属性变更', 'tg-tag-blue'], webshell: ['Webshell', 'tg-tag-red'], restored: ['已恢复', 'tg-tag-green'],
      quarantined: ['已隔离', 'tg-tag-green'], lock_lost: ['锁被移除', 'tg-tag-red'], lock_restored: ['锁已恢复', 'tg-tag-green'],
      restore_failed: ['恢复失败', 'tg-tag-red'], accepted: ['已接受', 'tg-tag-gray'],
      config_tamper: ['配置被篡改', 'tg-tag-red'], self_tamper: ['自身文件异常', 'tg-tag-red'],
      audit_tamper: ['审计链异常', 'tg-tag-red'], key_lost: ['密钥异常', 'tg-tag-red'],
      daemon_down: ['守护停止', 'tg-tag-red'], heartbeat_lost: ['心跳失联', 'tg-tag-red'],
      heartbeat_forged: ['心跳伪造', 'tg-tag-red'],
      denied_open: ['已拦截打开', 'tg-tag-red'], denied_exec: ['已拦截执行', 'tg-tag-red'],
      webshell_traffic: ['请求侧Webshell', 'tg-tag-red'], rules_tamper: ['规则文件异常', 'tg-tag-red'],
      allow_window: ['放行窗口', 'tg-tag-blue'], learn: ['学习记录', 'tg-tag-gray']
    };
    var v = map[action] || [action, 'tg-tag-gray'];
    return '<span class="tg-tag ' + v[1] + '">' + this.esc(v[0]) + '</span>';
  },
  pager: function (r, stateName, renderFn) {
    var page = r.page || 1, pages = r.pages || 1;
    return '<div class="tg-pager">'
      + '<button class="tg-btn tg-btn-sm" ' + (page <= 1 ? 'disabled' : '') + ' onclick="tg.page(\'' + stateName + '\',-1,\'' + renderFn + '\')">上一页</button>'
      + '<span class="info">第 ' + page + ' / ' + pages + ' 页，共 ' + (r.total || 0) + ' 条</span>'
      + '<button class="tg-btn tg-btn-sm" ' + (page >= pages ? 'disabled' : '') + ' onclick="tg.page(\'' + stateName + '\',1,\'' + renderFn + '\')">下一页</button>'
      + '</div>';
  },
  page: function (stateName, delta, renderFn) {
    var st = this[stateName];
    st.p = Math.max(1, (st.p || 1) + delta);
    this[renderFn]();
  },
  tab: function (name) {
    this.cur = name;
    $('.bt-w-menu p').removeClass('bgw');
    $('.bt-w-menu p[data-tab="' + name + '"]').addClass('bgw');
    var fn = this['render_' + name];
    if (fn) fn.call(this);
  },

  /* ---------- 概览 ---------- */
  render_overview: function () {
    var self = this;
    this.api('overview', {}, function (r) {
      var d = r.daemon || {}, b = r.baseline || {}, c = r.counts || {}, sec = r.security || {};
      var h = '<div class="tg-toolbar">'
        + '<button class="tg-btn tg-btn-primary" onclick="tg.runTask(\'scan_now\')">立即扫描</button>'
        + '<button class="tg-btn" onclick="tg.confirmTask(\'update_baseline\',\'更新基线\')">更新基线</button>'
        + '<button class="tg-btn tg-btn-danger" onclick="tg.confirmTask(\'rebuild_baseline\',\'重建基线\',\'重建将清空现有基线并以当前文件重新建立，请在确认系统干净时执行。\')">重建基线</button>'
        + '<button class="tg-btn" onclick="tg.runTask(\'webshell_scan\')">Webshell 扫描</button>'
        + (d.running
          ? '<button class="tg-btn tg-btn-danger" onclick="tg.daemonOp(\'stop\')">停止实时防护</button>'
          : '<button class="tg-btn tg-btn-success" onclick="tg.daemonOp(\'start\')">启动实时防护</button>')
        + '</div>';
      h += '<div class="tg-cards">'
        + self.card('实时防护', d.running ? '运行中' : '已停止',
          d.running ? ('PID ' + d.pid + ((r.daemon_res && r.daemon_res.available && r.daemon_res.rss) ? ' · 内存 ' + self.size(r.daemon_res.rss) : '')) : 'inotify 守护进程未运行',
          d.running ? 'ok' : 'bad')
        + self.card('防护模式', r.mode === 'restore' ? '自动恢复' : '仅告警', r.mode === 'restore' ? '篡改 / 删除自动从备份还原' : '只记录告警不还原', r.mode === 'restore' ? 'ok' : 'warn')
        + self.card('基线文件', String(b.files || 0), '共 ' + self.size(b.size || 0) + '，建立于 ' + self.fmt(b.baseline_at), '')
        + self.card('备份副本', String(b.vault_files || 0), '占用 ' + self.size(b.vault_size || 0), '')
        + self.card('未处理告警', String(c.unhandled_alerts || 0), '24 小时新增 ' + (c.alerts_24h || 0) + ' 条', (c.unhandled_alerts || 0) > 0 ? 'bad' : 'ok')
        + self.card('待处理 Webshell', String(c.unhandled_webshells || 0), '隔离区 ' + (c.quarantine || 0) + ' 个文件', (c.unhandled_webshells || 0) > 0 ? 'bad' : 'ok')
        + self.card('已锁文件', String(c.locks || 0), '保护目录 ' + (c.protected_dirs || 0) + ' 个', '')
        + self.card('自保护', sec.ok ? '正常' : '异常',
          sec.ok
            ? ('审计链 ' + (sec.audit_total || 0) + ' 条 · 自检 ' + (sec.selfcheck === 'sealed' ? '已封存' : (sec.selfcheck || '未封存')))
            : ((sec.problems || []).join('；') || '自保护状态异常'),
          sec.ok ? 'ok' : 'bad')
        + '</div>';
      var sys = r.sys || {}, eng = r.engine || {}, ey = eng.yara || {}, ef = eng.fast_hash || {};
      var hasMem = (sys.mem_percent !== null && sys.mem_percent !== undefined);
      var hasDisk = (sys.disk_percent !== null && sys.disk_percent !== undefined);
      var yaraOk = !!(ey.available && ey.enabled && ey.compiled && ey.sig_ok !== false);
      h += '<div class="tg-cards">'
        + self.card('CPU / 负载',
          (sys.cpu_percent !== null && sys.cpu_percent !== undefined) ? (sys.cpu_percent + '%') : '-',
          '核心 ' + (sys.cpus || '-') + ' · 负载 ' + ((sys.loadavg && sys.loadavg.length) ? sys.loadavg.join(' / ') : '-'),
          ((sys.cpu_percent || 0) >= 95) ? 'bad' : '')
        + self.card('内存', hasMem ? (sys.mem_percent + '%') : '-',
          self.size(sys.mem_used || 0) + ' / ' + self.size(sys.mem_total || 0),
          (hasMem && sys.mem_percent >= 90) ? 'bad' : '')
        + self.card('磁盘 /', hasDisk ? (sys.disk_percent + '%') : '-',
          self.size(sys.disk_used || 0) + ' / ' + self.size(sys.disk_total || 0),
          (hasDisk && sys.disk_percent >= 90) ? 'bad' : '')
        + self.card('YARA 引擎',
          ey.available ? (ey.enabled ? ((ey.count || 0) + ' 条规则') : '已停用') : '未安装',
          ey.available
            ? ('来源 ' + (ey.source || '-') + (ey.sig_ok === false ? ' · 签名异常' : ' · 签名正常') + (ey.error ? ' · ' + ey.error : ''))
            : '未安装 yara-python，仅使用正则规则',
          yaraOk ? 'ok' : (ey.available ? 'warn' : ''))
        + self.card('快速指纹', ef.active ? ef.active : '未启用',
          ef.active ? '变更预筛：免去未变文件的 sha256 重算' : (ef.engine ? '配置中已停用' : '未安装 blake3 / xxhash'),
          ef.active ? 'ok' : '')
        + '</div>';
      var info = [];
      info.push('上次全量扫描：' + (r.last_scan ? self.fmt(r.last_scan) : '尚未执行'));
      if (r.last_scan_summary && Object.keys(r.last_scan_summary).length) {
        info.push('（' + self.taskSummary(r.last_scan_summary) + '）');
      }
      info.push('上次 Webshell 扫描：' + (r.last_shell_scan ? self.fmt(r.last_shell_scan) : '尚未执行'));
      if (sys.host) {
        var upDays = Math.floor((Number(sys.uptime) || 0) / 86400);
        var upHours = Math.floor(((Number(sys.uptime) || 0) % 86400) / 3600);
        info.push('主机：' + sys.host + ' · 内核 ' + (sys.kernel || '-') + ' · 已运行 ' + upDays + ' 天 ' + upHours + ' 小时');
      }
      h += '<div class="tg-muted" style="margin-bottom:12px;line-height:20px">' + self.esc(info.join(' ')) + '</div>';
      if (!d.running) {
        h += '<div class="tg-taskbar err" style="display:block">实时防护未运行：当前仅能依靠定时 / 手动扫描。请点击「启动实时防护」，若启动失败请到「设置」页查看守护日志。</div>';
      }
      if (!b.files) {
        h += '<div class="tg-taskbar" style="display:block">尚未建立文件基线：请先点击「重建基线」，建立基线后才能检测并自动还原篡改。</div>';
      }
      if (sec.problems && sec.problems.length) {
        h += '<div class="tg-taskbar err" style="display:block">自保护告警：' + self.esc(sec.problems.join('；')) + '，请到「安全审计」页查看处理。</div>';
      }
      h += '<div class="tg-sec-title">最近告警</div>';
      var list = r.recent_alerts || [];
      if (!list.length) {
        h += '<div class="tg-empty">暂无告警</div>';
      } else {
        h += '<table class="tg-table"><colgroup><col style="width:135px"><col style="width:92px"><col><col style="width:70px"></colgroup><thead><tr><th>时间</th><th>动作</th><th>路径 / 详情</th><th>来源</th></tr></thead><tbody>';
        for (var i = 0; i < list.length; i++) {
          var a = list[i];
          h += '<tr><td>' + self.fmt(a.ts) + '</td><td>' + self.actionTag(a.action) + '</td>'
            + '<td><div style="font-weight:600">' + self.esc(a.path) + '</div><div class="tg-muted">' + self.esc(a.detail || '') + '</div></td>'
            + '<td>' + self.esc(a.source || '') + '</td></tr>';
        }
        h += '</tbody></table>';
      }
      $('#tg_body').html(h);
      if (r.task && (r.task.status === 'queued' || r.task.status === 'running') && !self.taskId) {
        self.watchTask(r.task.id);
      }
    });
  },

  /* ---------- 告警记录 ---------- */
  render_alerts: function () {
    var self = this;
    this.api('get_alerts', { p: this.alertState.p, rows: 15, filter: this.alertState.filter }, function (r) {
      self._alerts = r.data || [];
      if (r.page > r.pages && r.pages >= 1) { self.alertState.p = r.pages; return self.render_alerts(); }
      var h = '<div class="tg-toolbar">'
        + '<div class="tg-filter-tabs">'
        + '<span class="' + (self.alertState.filter === 'all' ? 'on' : '') + '" onclick="tg.alertFilter(\'all\')">全部</span>'
        + '<span class="' + (self.alertState.filter === 'unhandled' ? 'on' : '') + '" onclick="tg.alertFilter(\'unhandled\')">未处理</span>'
        + '</div>'
        + '<button class="tg-btn" onclick="tg.handleAll()">全部标记已处理</button>'
        + '<span class="tg-hint">共 ' + (r.total || 0) + ' 条</span>'
        + '</div>';
      if (!self._alerts.length) {
        h += '<div class="tg-empty">暂无告警记录</div>';
      } else {
        h += '<table class="tg-table"><colgroup><col style="width:135px"><col style="width:80px"><col><col style="width:60px"><col style="width:64px"><col style="width:150px"></colgroup>'
          + '<thead><tr><th>时间</th><th>动作</th><th>路径 / 详情</th><th>来源</th><th>状态</th><th>操作</th></tr></thead><tbody>';
        for (var i = 0; i < self._alerts.length; i++) {
          var a = self._alerts[i];
          var ops = '';
          if (a.action === 'modified' || a.action === 'deleted' || a.action === 'restore_failed') {
            ops += '<button class="tg-btn tg-btn-sm" onclick="tg.alertOp(\'restore_file\',' + i + ')">恢复备份</button> ';
          }
          if (a.action === 'modified' || a.action === 'created' || a.action === 'deleted' || a.action === 'attrib' || a.action === 'restore_failed') {
            ops += '<button class="tg-btn tg-btn-sm" onclick="tg.alertOp(\'accept_file\',' + i + ')">接受</button> ';
          }
          if (!a.handled) {
            ops += '<button class="tg-btn tg-btn-sm" onclick="tg.alertOp(\'handle_alert\',' + i + ')">忽略</button>';
          }
          h += '<tr><td>' + self.fmt(a.ts) + '</td><td>' + self.actionTag(a.action) + '</td>'
            + '<td><div style="font-weight:600">' + self.esc(a.path) + '</div><div class="tg-muted">' + self.esc(a.detail || '') + '</div></td>'
            + '<td>' + self.esc(a.source || '') + '</td>'
            + '<td>' + (a.handled ? '<span class="tg-tag tg-tag-gray">已处理</span>' : '<span class="tg-tag tg-tag-orange">未处理</span>') + '</td>'
            + '<td>' + (ops || '<span class="tg-muted">-</span>') + '</td></tr>';
        }
        h += '</tbody></table>';
      }
      h += self.pager(r, 'alertState', 'render_alerts');
      $('#tg_body').html(h);
    });
  },
  alertFilter: function (f) { this.alertState.filter = f; this.alertState.p = 1; this.render_alerts(); },
  alertOp: function (method, idx) {
    var self = this;
    var row = this._alerts[idx];
    if (!row) return;
    var isPath = (method !== 'handle_alert');
    var data = isPath ? { path: row.path } : { id: row.id };
    var labels = { restore_file: '从备份恢复该文件', accept_file: '接受当前文件为新基线', handle_alert: '忽略该告警' };
    var text = '确定' + (labels[method] || '执行操作') + '？';
    if (isPath) text += '<br><span style="word-break:break-all;color:#6b7280">' + this.esc(row.path) + '</span>';
    layer.confirm(text, { title: '确认操作', btn: ['确定', '取消'] }, function (i2) {
      layer.close(i2);
      self.api(method, data, function (r) {
        if (r.status) self.msg(r.msg || '操作成功', 1);
        self.render_alerts();
      });
    }, function (i2) { layer.close(i2); });
  },
  handleAll: function () {
    var self = this;
    layer.confirm('确定将所有未处理告警标记为已处理？', { title: '确认操作', btn: ['确定', '取消'] }, function (i) {
      layer.close(i);
      self.api('handle_all_alerts', {}, function (r) {
        if (r.status) self.msg(r.msg || '已完成', 1);
        self.render_alerts();
      });
    }, function (i) { layer.close(i); });
  },

  /* ---------- 安全审计 ---------- */
  render_audit: function () {
    var self = this;
    this.api('get_security', {}, function (s) {
      self.api('get_audit', { p: self.auditState.p, rows: 15, kw: self.auditState.kw }, function (r) {
        self._audits = r.data || [];
        if (r.page > r.pages && r.pages >= 1) { self.auditState.p = r.pages; return self.render_audit(); }
        var sc = s.selfcheck || {}, audit = s.audit || {}, hb = s.heartbeat || {},
          wd = s.watchdog || {}, cfgS = s.config || {}, ks = s.key || {}, anc = s.anchor || {},
          sink = s.sink || {}, roll = audit.rolling || {};
        var scMap = { sealed: '已封存', unsealed: '未封存', tampered: '被篡改', key_missing: '密钥缺失' };
        var scText = scMap[sc.state] || sc.state || '-';
        var h = '';
        if (s.problems && s.problems.length) {
          h += '<div class="tg-taskbar err" style="display:block">自保护异常：' + self.esc(s.problems.join('；')) + '</div>';
        }
        h += '<div class="tg-cards">'
          + self.card('审计链', audit.chain_ok ? '正常' : '异常',
            '在线 ' + (audit.total || 0) + ' 条，链头 #' + (audit.head_id || 0) + ' ' + self.fmt(audit.head_ts || 0),
            audit.chain_ok ? 'ok' : 'bad')
          + self.card('滚动校验', roll.ok === false ? '异常' : (roll.cycle ? '已全覆盖' : '进行中'),
            '循环 ' + (roll.cycle || 0) + ' 轮' + (roll.cursor ? ('，游标 #' + roll.cursor) : '，下轮从头开始')
            + (roll.full_at ? ('，上次全覆盖 ' + self.fmt(roll.full_at)) : '')
            + '，每 ' + (roll.interval || 0) + ' 秒一轮、每轮 ' + (roll.window || 0) + ' 条'
            + (roll.cycle_seconds ? ('，全覆盖 ' + roll.cycle_seconds + ' 秒') : ''),
            roll.ok === false ? 'bad' : (roll.cycle ? 'ok' : ''))
          + self.card('审计归档', audit.segments ? (audit.segments + ' 段') : '未归档',
            '已归档 ' + (audit.archived_rows || 0) + ' 条，锚点已同步压缩',
            audit.archive_ok === false ? 'bad' : (audit.segments ? 'ok' : ''))
          + self.card('自检清单', scText,
            sc.ok ? ('封存 ' + (sc.total || 0) + ' 个文件，' + self.fmt(sc.sealed_at || 0)) : (sc.reason || '尚未封存'),
            sc.ok ? 'ok' : (sc.state === 'unsealed' ? 'warn' : 'bad'))
          + self.card('配置签名', cfgS.ok ? '正常' : '异常', cfgS.msg || '', cfgS.ok ? 'ok' : 'bad')
          + self.card('HMAC 密钥', ks.ok ? (ks.external ? '正常（已外置）' : '正常') : '异常',
            (ks.msg || '') + (ks.fingerprint ? (' · 指纹 ' + ks.fingerprint) : ''), ks.ok ? 'ok' : 'bad')
          + self.card('守护心跳', hb.fresh ? (hb.age + ' 秒前') : (hb.present ? (hb.age + ' 秒前（超时）') : '无心跳'),
            wd.ts ? ('看门狗 ' + self.fmt(wd.ts) + ' ' + (wd.status || '')) : '看门狗尚未运行',
            hb.fresh ? 'ok' : (hb.running ? 'bad' : 'warn'))
          + self.card('锚点 / 外送', anc.present ? (sink.configured ? (sink.ok ? '外送正常' : (sink.ok === false ? '外送失败' : '待推送')) : '仅本地') : '未启用',
            (anc.ext ? '已配置外部锚点' : '仅数据目录内锚点')
            + (sink.configured ? ('；上次外送 ' + (sink.ts ? self.fmt(sink.ts) : '无') + ' #' + (sink.id || 0) + (sink.ok === false ? (' ' + (sink.err || '')) : '')) : ''),
            !anc.present ? 'warn' : (sink.configured ? (sink.ok === false ? 'bad' : 'ok') : ''))
          + '</div>';
        h += '<div class="tg-toolbar">'
          + '<button class="tg-btn tg-btn-primary" onclick="tg.verifyAudit()">校验审计链</button>'
          + '<button class="tg-btn" onclick="tg.archiveAudit()">归档旧审计</button>'
          + '<button class="tg-btn" onclick="tg.selfSeal()">重新封存自检清单</button>'
          + '<button class="tg-btn" onclick="tg.exportAnchor()">导出锚点</button>'
          + '<input class="tg-input tg-input-sm" id="tg_audit_kw" placeholder="按事件 / 路径 / 详情搜索" value="' + self.esc(self.auditState.kw) + '" onkeydown="if(event.keyCode===13)tg.auditSearch()">'
          + '<button class="tg-btn" onclick="tg.auditSearch()">搜索</button>'
          + '<span class="tg-hint">每条告警与关键操作写入 HMAC-SHA256 链；滚动校验逐行重算，归档段与锚点均带签名</span>'
          + '</div>';
        if (!self._audits.length) {
          h += '<div class="tg-empty">暂无审计记录</div>';
        } else {
          h += '<table class="tg-table"><colgroup><col style="width:56px"><col style="width:135px"><col style="width:150px"><col><col style="width:66px"><col style="width:110px"></colgroup>'
            + '<thead><tr><th>#</th><th>时间</th><th>事件</th><th>路径 / 详情</th><th>来源</th><th>HMAC</th></tr></thead><tbody>';
          for (var i = 0; i < self._audits.length; i++) {
            var a = self._audits[i];
            h += '<tr><td>' + a.id + '</td><td>' + self.fmt(a.ts) + '</td>'
              + '<td style="font-family:monospace">' + self.esc(a.event || '') + '</td>'
              + '<td>' + (a.path ? '<div style="font-weight:600">' + self.esc(a.path) + '</div>' : '')
              + '<div class="tg-muted">' + self.esc(a.detail || '') + '</div></td>'
              + '<td>' + self.esc(a.source || '') + '</td>'
              + '<td style="font-family:monospace" title="' + self.esc(a.mac || '') + '">' + self.esc(String(a.mac || '').substr(0, 12)) + '…</td></tr>';
          }
          h += '</tbody></table>';
        }
        h += self.pager(r, 'auditState', 'render_audit');
        $('#tg_body').html(h);
      });
    });
  },
  verifyAudit: function () {
    var self = this;
    this.api('verify_audit', {}, function (r) {
      if (r.status) self.msg(r.msg || '审计链校验通过', 1);
      self.render_audit();
    });
  },
  archiveAudit: function () {
    var self = this;
    layer.confirm('把在线审计表中最早的一批记录打包为带签名的归档段并压缩锚点（不删除任何证据，校验时仍会逐条重算）。确定继续？', { title: '确认归档', btn: ['确定', '取消'] }, function (idx) {
      layer.close(idx);
      self.api('archive_audit', {}, function (r) {
        if (r.status) self.msg(r.msg || '已归档', 1);
        self.render_audit();
      });
    }, function (idx) { layer.close(idx); });
  },
  selfSeal: function () {
    var self = this;
    layer.confirm('重新封存将以当前磁盘上的插件文件为准生成新的自检清单（升级或改代码后执行一次）。确定继续？', { title: '确认操作', btn: ['确定', '取消'] }, function (idx) {
      layer.close(idx);
      self.api('self_seal', {}, function (r) {
        if (r.status) self.msg(r.msg || '已封存', 1);
        self.render_audit();
      });
    }, function (idx) { layer.close(idx); });
  },
  exportAnchor: function () {
    var self = this;
    this.api('export_anchor', {}, function (r) {
      var text = (r.line || '（暂无锚点）') + '\n\n锚点文件: ' + (r.anchor_path || '') + '\n' + (r.hint || '');
      try {
        layer.open({ title: '审计锚点（请异地留存）', area: ['760px', '300px'], content: '<pre style="padding:14px;white-space:pre-wrap;word-break:break-all;font-size:12px">' + self.esc(text) + '</pre>' });
      } catch (e) { self.msg(r.line || '暂无锚点', 1); }
    });
  },
  auditSearch: function () {
    this.auditState.kw = $.trim($('#tg_audit_kw').val() || '');
    this.auditState.p = 1;
    this.render_audit();
  },

  /* ---------- 基线管理 ---------- */
  render_baseline: function () {
    var self = this;
    this.api('get_baseline', { p: this.baseState.p, rows: 15, kw: this.baseState.kw }, function (r) {
      self._baseline = r.data || [];
      if (r.page > r.pages && r.pages >= 1) { self.baseState.p = r.pages; return self.render_baseline(); }
      var m = r.meta || {};
      var h = '<div class="tg-toolbar">'
        + '<button class="tg-btn" onclick="tg.confirmTask(\'update_baseline\',\'更新基线\')">更新基线（信任当前文件）</button>'
        + '<button class="tg-btn tg-btn-danger" onclick="tg.confirmTask(\'rebuild_baseline\',\'重建基线\',\'重建将清空现有基线并以当前文件重新建立，请在确认系统干净时执行。\')">重建基线</button>'
        + '<button class="tg-btn tg-btn-primary" onclick="tg.runTask(\'scan_now\')">立即扫描</button>'
        + '<input class="tg-input tg-input-sm" id="tg_bl_kw" placeholder="按路径搜索" value="' + self.esc(self.baseState.kw) + '" onkeydown="if(event.keyCode===13)tg.baseSearch()">'
        + '<button class="tg-btn" onclick="tg.baseSearch()">搜索</button>'
        + '</div>';
      h += '<div class="tg-muted" style="margin-bottom:10px">基线文件 ' + (m.files || 0) + ' 个（共 ' + self.size(m.size) + '），备份副本 '
        + (m.vault_files || 0) + ' 个（' + self.size(m.vault_size) + '），建立时间：' + self.fmt(m.baseline_at) + '</div>';
      if (!self._baseline.length) {
        h += '<div class="tg-empty">暂无基线文件，请先执行「更新基线」或「重建基线」</div>';
      } else {
        h += '<table class="tg-table"><colgroup><col><col style="width:86px"><col style="width:170px"><col style="width:64px"><col style="width:70px"><col style="width:136px"></colgroup>'
          + '<thead><tr><th>路径</th><th>大小</th><th>SHA256</th><th>权限</th><th>属主</th><th>基线时间</th></tr></thead><tbody>';
        for (var i = 0; i < self._baseline.length; i++) {
          var f = self._baseline[i];
          h += '<tr><td>' + self.esc(f.path) + '</td><td>' + self.size(f.size) + '</td>'
            + '<td style="font-family:monospace" title="' + self.esc(f.sha256) + '">' + self.esc(String(f.sha256).substr(0, 16)) + '…</td>'
            + '<td>' + (Number(f.mode) || 0).toString(8) + '</td><td>' + f.uid + ':' + f.gid + '</td><td>' + self.fmt(f.updated_at) + '</td></tr>';
        }
        h += '</tbody></table>';
      }
      h += self.pager(r, 'baseState', 'render_baseline');
      $('#tg_body').html(h);
    });
  },
  baseSearch: function () {
    this.baseState.kw = $.trim($('#tg_bl_kw').val() || '');
    this.baseState.p = 1;
    this.render_baseline();
  },

  /* ---------- 保护目录与白名单 ---------- */
  render_dirs: function () {
    var self = this;
    this.api('get_dirs', {}, function (r) {
      self._dirs = r.data || [];
      self.api('get_excludes', {}, function (r2) {
        self._excludes = r2.data || [];
        var h = '<div class="tg-sec"><div class="tg-sec-title">保护目录</div>'
          + '<div class="tg-toolbar">'
          + '<input class="tg-input tg-input-sm" id="tg_add_dir" placeholder="绝对路径，如 /www/wwwroot/site.com" style="min-width:300px">'
          + '<button class="tg-btn tg-btn-primary" onclick="tg.addDir()">添加目录</button>'
          + '<button class="tg-btn" onclick="tg.importSites()">从宝塔站点导入</button>'
          + '<span class="tg-hint">目录下的脚本文件（.php/.jsp 等）会被实时监控并做 Webshell 检测</span>'
          + '</div>';
        if (!self._dirs.length) {
          h += '<div class="tg-empty">暂无保护目录</div>';
        } else {
          h += '<table class="tg-table"><colgroup><col><col style="width:100px"><col style="width:86px"><col style="width:160px"></colgroup>'
            + '<thead><tr><th>路径</th><th>状态</th><th>启用</th><th>操作</th></tr></thead><tbody>';
          for (var i = 0; i < self._dirs.length; i++) {
            var d = self._dirs[i];
            var st = d.exists
              ? (d.is_dir ? '<span class="tg-tag tg-tag-green">存在</span>' : '<span class="tg-tag tg-tag-blue">单文件</span>')
              : '<span class="tg-tag tg-tag-gray">不存在</span>';
            h += '<tr><td>' + self.esc(d.path) + '</td><td>' + st + '</td>'
              + '<td>' + (d.enabled ? '<span class="tg-tag tg-tag-green">已启用</span>' : '<span class="tg-tag tg-tag-gray">已停用</span>') + '</td>'
              + '<td><button class="tg-btn tg-btn-sm" onclick="tg.toggleDir(' + i + ')">' + (d.enabled ? '停用' : '启用') + '</button> '
              + '<button class="tg-btn tg-btn-sm tg-btn-danger" onclick="tg.delDir(' + i + ')">删除</button></td></tr>';
          }
          h += '</tbody></table>';
        }
        h += '</div>';

        h += '<div class="tg-sec"><div class="tg-sec-title">白名单（排除规则）</div>'
          + '<div class="tg-toolbar">'
          + '<input class="tg-input tg-input-sm" id="tg_add_ex" placeholder="如 */uploads/* 或 *.log（不含 / 时按路径分量匹配）" style="min-width:300px">'
          + '<button class="tg-btn tg-btn-primary" onclick="tg.addExclude()">添加规则</button>'
          + '<span class="tg-hint">白名单内文件不做完整性校验；上传目录仍参与 Webshell 内容检测</span>'
          + '</div>';
        if (!self._excludes.length) {
          h += '<div class="tg-empty">暂无白名单规则</div>';
        } else {
          h += '<table class="tg-table"><colgroup><col style="width:54%"><col style="width:100px"><col style="width:90px"></colgroup>'
            + '<thead><tr><th>规则</th><th>来源</th><th>操作</th></tr></thead><tbody>';
          for (var j = 0; j < self._excludes.length; j++) {
            var e = self._excludes[j];
            h += '<tr><td style="font-family:monospace">' + self.esc(e.pattern) + '</td><td>' + (e.note === 'default' ? '默认' : '手动') + '</td>'
              + '<td><button class="tg-btn tg-btn-sm tg-btn-danger" onclick="tg.delExclude(' + j + ')">删除</button></td></tr>';
          }
          h += '</tbody></table>';
        }
        h += '</div>';
        $('#tg_body').html(h);
      });
    });
  },
  addDir: function () {
    var self = this;
    var v = $.trim($('#tg_add_dir').val() || '');
    if (!v) { this.msg('请输入目录路径', 2); return; }
    this.api('add_dir', { path: v }, function (r) {
      if (r.status) {
        self.msg(r.msg || '已添加', 1);
        if (r.baseline_needed) self.runTask('update_baseline');
        self.render_dirs();
      }
    });
  },
  toggleDir: function (i) {
    var self = this, d = this._dirs[i];
    if (!d) return;
    this.api('toggle_dir', { id: d.id, enabled: d.enabled ? 0 : 1 }, function (r) {
      if (r.status) { self.msg(r.msg || '已更新', 1); self.render_dirs(); }
    });
  },
  delDir: function (i) {
    var self = this, d = this._dirs[i];
    if (!d) return;
    layer.confirm('确定删除保护目录？<br><span style="word-break:break-all;color:#6b7280">' + this.esc(d.path) + '</span>', { title: '确认操作', btn: ['确定', '取消'] }, function (idx) {
      layer.close(idx);
      self.api('del_dir', { id: d.id }, function (r) {
        if (r.status) { self.msg(r.msg || '已删除', 1); self.render_dirs(); }
      });
    }, function (idx) { layer.close(idx); });
  },
  importSites: function () {
    var self = this;
    this.api('import_sites', {}, function (r) {
      if (r.status) { self.msg(r.msg || '已导入', 1); self.render_dirs(); }
    });
  },
  addExclude: function () {
    var self = this;
    var v = $.trim($('#tg_add_ex').val() || '');
    if (!v) { this.msg('请输入白名单规则', 2); return; }
    this.api('add_exclude', { pattern: v }, function (r) {
      if (r.status) { self.msg(r.msg || '已添加', 1); self.render_dirs(); }
    });
  },
  delExclude: function (j) {
    var self = this, e = this._excludes[j];
    if (!e) return;
    this.api('del_exclude', { id: e.id }, function (r) {
      if (r.status) { self.msg(r.msg || '已删除', 1); self.render_dirs(); }
    });
  },

  /* ---------- 文件锁 ---------- */
  render_locks: function () {
    var self = this;
    this.api('get_locks', {}, function (r) {
      self._locks = r.data || [];
      var h = '<div class="tg-toolbar">'
        + '<input class="tg-input tg-input-sm" id="tg_lock_path" placeholder="要锁定文件的绝对路径，如 /www/wwwroot/site.com/index.php" style="min-width:360px">'
        + '<button class="tg-btn tg-btn-primary" onclick="tg.lockFile()">加锁（chattr +i）</button>'
        + '</div>'
        + '<div class="tg-muted" style="margin-bottom:10px;line-height:20px">加锁后的文件在任何进程（包括 root）执行 chattr -i 前都无法被修改、删除或重命名。仅支持普通文件，需 ext4/xfs 等支持不可变属性的本地文件系统；守护进程发现锁被移除会自动重新加锁并告警。</div>';
      if (!self._locks.length) {
        h += '<div class="tg-empty">暂无锁定文件</div>';
      } else {
        h += '<table class="tg-table"><colgroup><col><col style="width:145px"><col style="width:100px"><col style="width:150px"></colgroup>'
          + '<thead><tr><th>文件路径</th><th>加锁时间</th><th>状态</th><th>操作</th></tr></thead><tbody>';
        for (var i = 0; i < self._locks.length; i++) {
          var k = self._locks[i];
          var st = !k.exists ? '<span class="tg-tag tg-tag-gray">文件不存在</span>'
            : (k.immutable ? '<span class="tg-tag tg-tag-green">已锁</span>' : '<span class="tg-tag tg-tag-orange">属性已失</span>');
          h += '<tr><td>' + self.esc(k.path) + '</td><td>' + self.fmt(k.locked_at) + '</td><td>' + st + '</td>'
            + '<td><button class="tg-btn tg-btn-sm tg-btn-danger" onclick="tg.unlockFile(' + i + ')">解锁</button></td></tr>';
        }
        h += '</tbody></table>';
      }
      $('#tg_body').html(h);
    });
  },
  lockFile: function () {
    var self = this;
    var v = $.trim($('#tg_lock_path').val() || '');
    if (!v) { this.msg('请输入文件路径', 2); return; }
    this.api('lock_file', { path: v }, function (r) {
      if (r.status) { self.msg(r.msg || '已加锁', 1); self.render_locks(); }
    });
  },
  unlockFile: function (i) {
    var self = this, k = this._locks[i];
    if (!k) return;
    layer.confirm('确定解除文件锁？<br><span style="word-break:break-all;color:#6b7280">' + this.esc(k.path) + '</span>', { title: '确认操作', btn: ['确定', '取消'] }, function (idx) {
      layer.close(idx);
      self.api('unlock_file', { path: k.path }, function (r) {
        if (r.status) { self.msg(r.msg || '已解锁', 1); self.render_locks(); }
      });
    }, function (idx) { layer.close(idx); });
  },

  /* ---------- Webshell 查杀 ---------- */
  render_shell: function () {
    var self = this;
    this.api('get_webshells', { p: this.shellState.p, rows: 15, filter: this.shellState.filter }, function (r) {
      self._shells = r.data || [];
      if (r.page > r.pages && r.pages >= 1) { self.shellState.p = r.pages; return self.render_shell(); }
      var h = '<div class="tg-toolbar">'
        + '<button class="tg-btn tg-btn-primary" onclick="tg.runTask(\'webshell_scan\')">立即扫描 Webshell</button>'
        + '<div class="tg-filter-tabs">'
        + '<span class="' + (self.shellState.filter === 'all' ? 'on' : '') + '" onclick="tg.shellFilter(\'all\')">全部</span>'
        + '<span class="' + (self.shellState.filter === 'unhandled' ? 'on' : '') + '" onclick="tg.shellFilter(\'unhandled\')">未处理</span>'
        + '</div>'
        + '<span class="tg-hint">基于正则特征打分（eval / assert / 可变函数 / 解码链等），阈值在「设置」中调整</span>'
        + '</div>';
      if (!self._shells.length) {
        h += '<div class="tg-empty">暂无 Webshell 检测结果</div>';
      } else {
        h += '<table class="tg-table"><colgroup><col style="width:135px"><col><col style="width:50px"><col style="width:220px"><col style="width:78px"><col style="width:150px"></colgroup>'
          + '<thead><tr><th>时间</th><th>路径</th><th>评分</th><th>命中规则</th><th>状态</th><th>操作</th></tr></thead><tbody>';
        for (var i = 0; i < self._shells.length; i++) {
          var w = self._shells[i];
          var st = w.handled
            ? (w.quarantined ? '<span class="tg-tag tg-tag-green">已隔离</span>' : '<span class="tg-tag tg-tag-gray">已处理</span>')
            : '<span class="tg-tag tg-tag-red">待处理</span>';
          var ops = '';
          if (!w.handled) ops += '<button class="tg-btn tg-btn-sm" onclick="tg.shellOp(\'quarantine_webshell\',' + i + ')">隔离</button> ';
          ops += '<button class="tg-btn tg-btn-sm tg-btn-danger" onclick="tg.shellOp(\'remove_webshell\',' + i + ')">删除</button>';
          if (!w.handled) ops += ' <button class="tg-btn tg-btn-sm" onclick="tg.shellOp(\'ignore_webshell\',' + i + ')">忽略</button>';
          h += '<tr><td>' + self.fmt(w.ts) + '</td><td>' + self.esc(w.path) + '</td><td><b>' + w.score + '</b></td>'
            + '<td style="font-size:11px">' + self.esc(w.rules || '') + '</td><td>' + st + '</td><td>' + ops + '</td></tr>';
        }
        h += '</tbody></table>';
      }
      h += self.pager(r, 'shellState', 'render_shell');
      $('#tg_body').html(h);
    });
  },
  shellFilter: function (f) { this.shellState.filter = f; this.shellState.p = 1; this.render_shell(); },
  shellOp: function (method, i) {
    var self = this, w = this._shells[i];
    if (!w) return;
    var labels = { quarantine_webshell: '隔离该文件（移入隔离区，可恢复）', remove_webshell: '彻底删除该文件（不可恢复）', ignore_webshell: '忽略该检测结果' };
    layer.confirm('确定' + (labels[method] || '执行操作') + '？<br><span style="word-break:break-all;color:#6b7280">' + this.esc(w.path) + '</span>', { title: '确认操作', btn: ['确定', '取消'] }, function (idx) {
      layer.close(idx);
      self.api(method, { id: w.id }, function (r) {
        if (r.status) self.msg(r.msg || '操作成功', 1);
        self.render_shell();
      });
    }, function (idx) { layer.close(idx); });
  },

  /* ---------- 隔离区 ---------- */
  render_quarantine: function () {
    var self = this;
    this.api('get_quarantine', {}, function (r) {
      self._quarantine = r.data || [];
      var h = '<div class="tg-muted" style="margin-bottom:10px">隔离文件保存在服务器 /www/server/tamper_guard/quarantine/ 目录（按日期分目录），可恢复到原路径或彻底删除。</div>';
      if (!self._quarantine.length) {
        h += '<div class="tg-empty">隔离区为空</div>';
      } else {
        h += '<table class="tg-table"><colgroup><col style="width:135px"><col><col style="width:70px"><col style="width:170px"><col style="width:140px"></colgroup>'
          + '<thead><tr><th>时间</th><th>原路径 / 原因</th><th>大小</th><th>隔离文件</th><th>操作</th></tr></thead><tbody>';
        for (var i = 0; i < self._quarantine.length; i++) {
          var q = self._quarantine[i];
          var ops = '';
          if (!q.restored) ops += '<button class="tg-btn tg-btn-sm" onclick="tg.qOp(\'restore_quarantine\',' + i + ')">恢复</button> ';
          ops += '<button class="tg-btn tg-btn-sm tg-btn-danger" onclick="tg.qOp(\'delete_quarantine\',' + i + ')">删除</button>';
          h += '<tr><td>' + self.fmt(q.ts) + '</td><td><div style="font-weight:600">' + self.esc(q.orig_path) + '</div><div class="tg-muted">' + self.esc(q.reason || '') + '</div></td>'
            + '<td>' + self.size(q.size) + '</td><td style="font-size:11px">' + self.esc(String(q.qpath).split('/').pop()) + '</td>'
            + '<td>' + ops + (q.restored ? ' <span class="tg-tag tg-tag-gray">已恢复</span>' : '') + '</td></tr>';
        }
        h += '</tbody></table>';
      }
      $('#tg_body').html(h);
    });
  },
  qOp: function (method, i) {
    var self = this, q = this._quarantine[i];
    if (!q) return;
    var labels = { restore_quarantine: '把隔离文件恢复到原路径', delete_quarantine: '彻底删除隔离文件' };
    layer.confirm('确定' + (labels[method] || '执行操作') + '？<br><span style="word-break:break-all;color:#6b7280">' + this.esc(q.orig_path) + '</span>', { title: '确认操作', btn: ['确定', '取消'] }, function (idx) {
      layer.close(idx);
      self.api(method, { id: q.id }, function (r) {
        if (r.status) self.msg(r.msg || '操作成功', 1);
        self.render_quarantine();
      });
    }, function (idx) { layer.close(idx); });
  },

  /* ---------- 预拦截与请求检测 ---------- */
  render_defend: function () {
    var self = this;
    this.api('get_defend', {}, function (r) {
      self._defend = r.rules || [];
      var fan = r.fan || {};
      var fanOk = !!fan.available;
      self.api('get_rules', {}, function (rr) {
        var st = (rr && rr.status) || {};
        var rules = (rr && rr.rules) || [];
        var h = '<div class="tg-cards">'
          + self.card('预拦截引擎', fanOk ? 'fanotify' : 'inotify 降级', fanOk ? '事件带 pid/uid，可事前拒绝' : (fan.reason || '未启用 fanotify'), fanOk ? 'ok' : 'warn')
          + self.card('累计拦截', String(r.denied || 0), '拒绝 open/exec 次数')
          + self.card('防护规则', String(self._defend.length), '命中即拒绝（open / exec）')
          + self.card('规则文件', String(st.count || 0) + ' 条', '来源: ' + (st.source || 'builtin') + ' / 版本 ' + (st.version || '-'), st.sig_ok === false ? 'bad' : 'ok')
          + '</div>'
          + '<div class="tg-sec"><div class="tg-sec-title">预拦截规则（命中即拒绝，进程拿不到文件句柄）</div>'
          + '<div class="tg-toolbar"><input class="tg-input tg-input-sm" id="df_pattern" placeholder="如 */uploads/*.php" style="width:300px">'
          + '<select class="tg-input" id="df_kind" style="width:120px"><option value="open">open 拦截</option><option value="exec">exec 拦截</option><option value="both">两者都拦</option></select>'
          + '<input class="tg-input tg-input-sm" id="df_note" placeholder="备注" style="width:180px">'
          + '<button class="tg-btn tg-btn-primary" onclick="tg.defendAdd()">添加规则</button></div>';
        if (!self._defend.length) {
          h += '<div class="tg-empty">暂无防护规则</div>';
        } else {
          h += '<table class="tg-table"><thead><tr><th style="width:38%">模式</th><th style="width:12%">类型</th><th style="width:10%">状态</th><th>备注</th><th style="width:120px">操作</th></tr></thead><tbody>';
          for (var i = 0; i < self._defend.length; i++) {
            var d = self._defend[i];
            h += '<tr><td>' + self.esc(d.pattern) + '</td><td>' + self.esc(d.kind) + '</td><td>'
              + (d.enabled ? '<span class="tg-tag tg-tag-green">启用</span>' : '<span class="tg-tag tg-tag-gray">停用</span>')
              + '</td><td>' + self.esc(d.note || '') + '</td><td>'
              + '<button class="tg-btn tg-btn-sm" onclick="tg.defendToggle(' + d.id + ')">' + (d.enabled ? '停用' : '启用') + '</button> '
              + '<button class="tg-btn tg-btn-sm tg-btn-danger" onclick="tg.defendDel(' + d.id + ')">删除</button></td></tr>';
          }
          h += '</tbody></table>';
        }
        h += '</div>';
        h += '<div class="tg-sec"><div class="tg-sec-title">Webshell 规则文件（外置热更新，不随插件发版）</div>'
          + '<div class="tg-hint" style="margin-left:0;margin-bottom:6px">'
          + '路径 ' + self.esc(st.file || '') + '；签名 ' + (st.sig_ok === false ? '<span class="tg-tag tg-tag-red">校验失败</span>' : '<span class="tg-tag tg-tag-green">正常</span>')
          + '；sha256 ' + self.esc((st.sha256 || '').slice(0, 16)) + (st.error ? '；' + self.esc(st.error) : '') + '</div>'
          + '<textarea class="tg-input" id="df_rules_json" style="height:220px;font-family:Consolas,Menlo,monospace">' + self.esc(JSON.stringify(rules, null, 2)) + '</textarea>'
          + '<div class="tg-toolbar" style="margin-top:8px"><button class="tg-btn tg-btn-primary" onclick="tg.saveRules()">保存并签名</button>'
          + '<button class="tg-btn tg-btn-danger" onclick="tg.resetRules()">重置为内置规则</button></div></div>';
        self.api('get_yara', {}, function (yr) {
          var ys = (yr && yr.status) || {};
          var yh = '<div class="tg-sec"><div class="tg-sec-title">YARA 规则（可选增强，与正则规则叠加打分）</div>'
            + '<div class="tg-hint" style="margin-left:0;margin-bottom:6px">'
            + (ys.available
              ? ('引擎 yara-python ' + self.esc(ys.engine_version || '') + ' · 编译' + (ys.compiled ? '成功' : '失败')
                + ' · 规则 ' + (ys.count || 0) + ' 条 · ' + (ys.enabled ? '已启用' : '配置中已停用')
                + ' · 签名 ' + (ys.sig_ok === false ? '<span class="tg-tag tg-tag-red">校验失败</span>' : '<span class="tg-tag tg-tag-green">正常</span>'))
              : '未安装 yara-python，当前仅使用正则规则；安装后自动启用')
            + (ys.error ? ' · ' + self.esc(ys.error) : '') + '</div>'
            + '<textarea class="tg-input" id="df_yara_text" style="height:240px;font-family:Consolas,Menlo,monospace"' + (ys.available ? '' : ' disabled') + '>'
            + self.esc((yr && yr.text) || '') + '</textarea>'
            + '<div class="tg-toolbar" style="margin-top:8px">'
            + (ys.available
              ? '<button class="tg-btn tg-btn-primary" onclick="tg.saveYara()">保存并签名</button>'
              : '<span class="tg-hint">未安装 yara-python，无法保存 YARA 规则</span>')
            + '<button class="tg-btn tg-btn-danger" onclick="tg.resetYara()">重置为内置 YARA 规则</button></div></div>';
          h += '<div class="tg-sec"><div class="tg-sec-title">请求侧 Webshell 检测（访问日志）</div>'
            + '<div class="tg-hint" style="margin-left:0">对 nginx / apache 访问日志做 URL 解码后打分，命中 eval / system / php://input / 超长 base64 参数等即告警，可联动隔离对应脚本。</div></div>';
          self.api('get_access', { rows: 8 }, function (ra) {
          var logs = (ra && ra.logs) || [];
          var hits = (ra && ra.data) || [];
          var a = '<div class="tg-sec">'
            + '<div class="tg-form-row"><label>启用请求侧检测</label><div class="ctrl"><input type="checkbox" id="ac_enabled"' + (ra.enabled ? ' checked' : '') + '></div></div>'
            + '<div class="tg-form-row"><label>访问日志路径</label><div class="ctrl"><textarea class="tg-input" id="ac_paths" style="height:70px" placeholder="每行一个绝对路径，如 /www/wwwlogs/example.com.log">' + self.esc(ra.paths || '') + '</textarea>'
            + '<div class="tg-hint" style="margin-left:0">留空则关闭解析；当前探测到 ' + logs.length + ' 个候选日志：' + self.esc(logs.slice(0, 4).join('  ')) + (logs.length > 4 ? ' ...' : '') + '</div></div></div>'
            + '<div class="tg-form-row"><label>打分阈值</label><div class="ctrl"><input class="tg-input" id="ac_threshold" value="' + self.esc(ra.threshold) + '" style="width:120px"><span class="tg-hint">默认 6，越小越严格</span></div></div>'
            + '<div class="tg-form-row"><label>轮询间隔（秒）</label><div class="ctrl"><input class="tg-input" id="ac_interval" value="' + self.esc(ra.interval) + '" style="width:120px"></div></div>'
            + '<div class="tg-form-row"><label>联动隔离</label><div class="ctrl"><input type="checkbox" id="ac_auto"' + (ra.auto_quarantine ? ' checked' : '') + '><span class="tg-hint">命中请求对应脚本且内容规则也达阈值时自动隔离</span></div></div>'
            + '<div class="tg-toolbar"><button class="tg-btn tg-btn-primary" onclick="tg.saveAccess()">保存检测设置</button>'
            + '<button class="tg-btn" onclick="tg.detectLogs()">自动探测日志</button></div>'
            + '<div class="tg-muted" style="margin:8px 0">最近请求侧命中（' + (ra.total || 0) + ' 条）</div>';
          if (!hits.length) {
            a += '<div class="tg-empty">暂无命中记录</div>';
          } else {
            a += '<table class="tg-table"><thead><tr><th style="width:140px">时间</th><th style="width:110px">IP</th><th style="width:60px">方法</th><th style="width:60px">分</th><th>目标</th><th>规则</th></tr></thead><tbody>';
            for (var k = 0; k < hits.length; k++) {
              a += '<tr><td>' + self.fmt(hits[k].ts) + '</td><td>' + self.esc(hits[k].ip) + '</td><td>' + self.esc(hits[k].method) + '</td><td>'
                + self.esc(hits[k].score) + '</td><td>' + self.esc(hits[k].path) + '</td><td>' + self.esc(hits[k].rules || '') + '</td></tr>';
            }
            a += '</tbody></table>';
          }
          a += '</div>';
          $('#tg_body').html(h + yh + a);
          });
        });
      });
    });
  },
  defendAdd: function () {
    var self = this;
    var pat = $.trim($('#df_pattern').val() || '');
    if (!pat) { self.msg('请填写规则模式', 2); return; }
    this.api('add_defend', { pattern: pat, kind: $('#df_kind').val(), note: $.trim($('#df_note').val() || '') }, function (r) {
      if (r.status) { self.msg(r.msg || '已添加', 1); self.render_defend(); }
    });
  },
  defendDel: function (id) {
    var self = this;
    layer.confirm('删除该防护规则后，命中它的访问将不再被拦截，确定？', { title: '确认操作', btn: ['确定', '取消'] }, function (idx) {
      layer.close(idx);
      self.api('del_defend', { id: id }, function (r) { if (r.status) self.render_defend(); });
    }, function (idx) { layer.close(idx); });
  },
  defendToggle: function (id) {
    var self = this;
    this.api('toggle_defend', { id: id }, function (r) { if (r.status) self.render_defend(); });
  },
  saveRules: function () {
    var self = this;
    var txt = $('#df_rules_json').val() || '';
    try { JSON.parse(txt); } catch (e) { self.msg('规则 JSON 格式错误：' + e.message, 2); return; }
    this.api('save_rules', { rules: txt }, function (r) {
      if (r.status) { self.msg(r.msg || '规则已保存', 1); self.render_defend(); }
    });
  },
  resetRules: function () {
    var self = this;
    layer.confirm('将用内置规则覆盖当前规则文件，确定？', { title: '确认操作', btn: ['确定', '取消'] }, function (idx) {
      layer.close(idx);
      self.api('reset_rules', {}, function (r) { if (r.status) { self.msg(r.msg || '已重置', 1); self.render_defend(); } });
    }, function (idx) { layer.close(idx); });
  },
  saveYara: function () {
    var self = this;
    var txt = $('#df_yara_text').val() || '';
    if (!txt.trim()) { self.msg('YARA 规则内容不能为空', 2); return; }
    this.api('save_yara', { rules: txt }, function (r) {
      if (r.status) { self.msg(r.msg || 'YARA 规则已保存', 1); self.render_defend(); }
    });
  },
  resetYara: function () {
    var self = this;
    layer.confirm('将用内置默认 YARA 规则覆盖当前规则文件，确定？', { title: '确认操作', btn: ['确定', '取消'] }, function (idx) {
      layer.close(idx);
      self.api('reset_yara', {}, function (r) { if (r.status) { self.msg(r.msg || '已重置', 1); self.render_defend(); } });
    }, function (idx) { layer.close(idx); });
  },
  saveAccess: function () {
    var self = this;
    this.api('save_config', {
      access_log_enabled: $('#ac_enabled').prop('checked') ? 1 : 0,
      access_log_paths: $.trim($('#ac_paths').val() || ''),
      access_log_threshold: parseInt($('#ac_threshold').val(), 10),
      access_log_interval: parseInt($('#ac_interval').val(), 10),
      access_log_auto_quarantine: $('#ac_auto').prop('checked') ? 1 : 0
    }, function (r) { if (r.status) { self.msg(r.msg || '已保存', 1); self.render_defend(); } });
  },
  detectLogs: function () {
    var self = this;
    this.api('detect_access_logs', {}, function (r) {
      if (!r.status) return;
      var logs = r.logs || [];
      if (!logs.length) { self.msg('未探测到访问日志，请确认 Web 服务日志目录', 2); return; }
      $('#ac_paths').val(logs.join('\n'));
      self.msg('已填入 ' + logs.length + ' 个日志路径，点击「保存检测设置」生效', 1);
    });
  },

  /* ---------- 学习模式与放行窗口 ---------- */
  render_learn: function () {
    var self = this;
    this.api('get_learn', {}, function (r) {
      var st = r.learn || {}, cands = r.candidates || [], wins = r.windows || [];
      var h = '<div class="tg-cards">'
        + self.card('学习模式', st.active ? '进行中' : '未开启', st.active ? ('剩余 ' + Math.ceil((st.remaining || 0) / 3600) + ' 小时') : '开启后变更只记录不告警', st.active ? 'warn' : '')
        + self.card('学习期事件', String(st.total || 0), '近 24h: ' + (st.recent_24h || 0))
        + self.card('白名单候选', String(cands.length), '按目录/文件聚合')
        + self.card('放行窗口', String(st.windows || 0), '期内变更自动接受不告警')
        + '</div>'
        + '<div class="tg-sec"><div class="tg-sec-title">学习模式</div>'
        + '<div class="tg-toolbar">'
        + '<input class="tg-input tg-input-sm" id="ln_days" value="7" style="width:80px"><span class="tg-hint">天</span>'
        + '<button class="tg-btn tg-btn-primary" onclick="tg.learnStart()">开启学习</button>'
        + '<button class="tg-btn tg-btn-danger" onclick="tg.learnStop()">停止学习</button>'
        + '<span class="tg-hint">学习期内新增/修改/删除只入候选表，不产生告警；Webshell 与预拦截仍照常告警</span></div></div>';
      h += '<div class="tg-sec"><div class="tg-sec-title">候选白名单（勾选后应用）</div>';
      if (!cands.length) {
        h += '<div class="tg-empty">暂无候选；先开启学习模式并等待业务产生变更</div>';
      } else {
        h += '<table class="tg-table"><thead><tr><th style="width:36px"></th><th style="width:42%">模式</th><th style="width:70px">类型</th><th style="width:70px">次数</th><th style="width:80px">文件数</th><th>动作</th></tr></thead><tbody>';
        for (var i = 0; i < cands.length; i++) {
          var c = cands[i];
          h += '<tr><td><input type="checkbox" class="ln_cand" data-pattern="' + self.esc(c.pattern) + '"></td><td>' + self.esc(c.pattern) + '</td><td>'
            + (c.kind === 'dir' ? '目录' : '文件') + '</td><td>' + self.esc(c.hits) + '</td><td>' + self.esc(c.files) + '</td><td>' + self.esc(c.action || '') + '</td></tr>';
        }
        h += '</tbody></table>'
          + '<div class="tg-toolbar" style="margin-top:8px">'
          + '<input class="tg-input tg-input-sm" id="ln_ttl" value="7" style="width:70px"><span class="tg-hint">天（临时放行窗口有效期）</span>'
          + '<button class="tg-btn tg-btn-primary" onclick="tg.applyLearn(\'window\')">加入临时放行窗口</button>'
          + '<button class="tg-btn" onclick="tg.applyLearn(\'exclude\')">永久加入白名单</button></div>';
      }
      h += '</div>';
      h += '<div class="tg-sec"><div class="tg-sec-title">当前放行窗口</div>';
      if (!wins.length) {
        h += '<div class="tg-empty">暂无放行窗口</div>';
      } else {
        h += '<table class="tg-table"><thead><tr><th>模式</th><th style="width:120px">到期</th><th style="width:70px">命中</th><th style="width:90px">操作</th></tr></thead><tbody>';
        for (var j = 0; j < wins.length; j++) {
          var w = wins[j];
          h += '<tr><td>' + self.esc(w.pattern) + '</td><td>' + (w.expires_at ? self.fmt(w.expires_at) : '永久') + '</td><td>'
            + self.esc(w.hits) + '</td><td><button class="tg-btn tg-btn-sm tg-btn-danger" onclick="tg.delWindow(' + w.id + ')">删除</button></td></tr>';
        }
        h += '</tbody></table>';
      }
      h += '</div>';
      $('#tg_body').html(h);
    });
  },
  learnStart: function () {
    var self = this;
    this.api('start_learn', { days: parseInt($('#ln_days').val(), 10) || 7 }, function (r) {
      if (r.status) { self.msg(r.msg || '学习模式已开启', 1); self.render_learn(); }
    });
  },
  learnStop: function () {
    var self = this;
    this.api('stop_learn', {}, function (r) { if (r.status) { self.msg(r.msg || '已停止', 1); self.render_learn(); } });
  },
  applyLearn: function (mode) {
    var self = this;
    var pats = [];
    $('.ln_cand:checked').each(function () { pats.push($(this).data('pattern')); });
    if (!pats.length) { self.msg('请先勾选候选白名单', 2); return; }
    var text = (mode === 'window' ? '将把 ' + pats.length + ' 条候选加入临时放行窗口（期内这些路径的变更自动接受为新基线、不告警）。' : '将把 ' + pats.length + ' 条候选永久写入白名单（此后这些路径不再做完整性校验）。') + '确定？';
    layer.confirm(text, { title: '确认操作', btn: ['确定', '取消'] }, function (idx) {
      layer.close(idx);
      self.api('apply_learn', { patterns: pats.join(','), mode: mode, ttl_days: parseInt($('#ln_ttl').val(), 10) || 7 }, function (r) {
        if (r.status) { self.msg(r.msg || '已应用', 1); self.render_learn(); }
      });
    }, function (idx) { layer.close(idx); });
  },
  delWindow: function (id) {
    var self = this;
    this.api('del_window', { id: id }, function (r) { if (r.status) self.render_learn(); });
  },

  /* ---------- 设置 ---------- */
  render_settings: function () {
    var self = this;
    this.api('get_config', {}, function (r) {
      var c = r.config || {}, d = r.daemon || {};
      function mb(v) { return Math.round((Number(v) || 0) / 1048576); }
      function sel(v, cur) { return v === cur ? ' selected' : ''; }
      function chk(v) { return v ? ' checked' : ''; }
      var h = '<div class="tg-sec"><div class="tg-sec-title">防护策略</div>'
        + '<div class="tg-form-row"><label>防护模式</label><div class="ctrl"><select class="tg-input" id="cfg_mode">'
        + '<option value="restore"' + sel('restore', c.mode) + '>自动恢复（发现篡改 / 删除立即从备份还原）</option>'
        + '<option value="monitor"' + sel('monitor', c.mode) + '>仅告警（只记录不还原）</option>'
        + '</select><div class="tg-hint" style="margin-left:0;margin-top:4px">自动恢复模式下，人工修改受保护文件也会被还原：请先用「接受变更」或在运维窗口临时停止实时防护</div></div></div>'
        + '<div class="tg-form-row"><label>定时全量扫描间隔（秒）</label><div class="ctrl"><input class="tg-input" id="cfg_scan_interval" value="' + self.esc(c.scan_interval) + '"><div class="tg-hint" style="margin-left:0">inotify 实时监听之外的兜底巡检，0 表示不启用，范围 30 ~ 86400</div></div></div>'
        + '<div class="tg-form-row"><label>事件去抖（秒）</label><div class="ctrl"><input class="tg-input" id="cfg_debounce" value="' + self.esc(c.debounce) + '"><div class="tg-hint" style="margin-left:0">文件写入停止后再校验，避免大文件写入过程中误报，范围 0.1 ~ 10</div></div></div>'
        + '<div class="tg-form-row"><label>单文件基线大小上限（MB）</label><div class="ctrl"><input class="tg-input" id="cfg_hash_mb" value="' + mb(c.hash_max_size) + '"><div class="tg-hint" style="margin-left:0">超过该大小的文件不做完整性基线</div></div></div>'
        + '<div class="tg-form-row"><label>单文件备份大小上限（MB）</label><div class="ctrl"><input class="tg-input" id="cfg_vault_mb" value="' + mb(c.vault_max_size) + '"><div class="tg-hint" style="margin-left:0">超过该大小的文件仍做完整性校验，但不保存还原副本</div></div></div>'
        + '<div class="tg-form-row"><label>Webshell 判定阈值</label><div class="ctrl"><input class="tg-input" id="cfg_ws_threshold" value="' + self.esc(c.webshell_threshold) + '"><div class="tg-hint" style="margin-left:0">规则权重累加达到该值判定为 Webshell，默认 6，越小越严格</div></div></div>'
        + '<div class="tg-form-row"><label>告警去重窗口（秒）</label><div class="ctrl"><input class="tg-input" id="cfg_min_alert_interval" value="' + self.esc(c.min_alert_interval) + '"></div></div>'
        + '<div class="tg-form-row"><label>自动处置</label><div class="ctrl">'
        + '<label style="display:inline-block;width:auto;margin-right:16px"><input type="checkbox" id="cfg_auto_remove_new"' + chk(c.auto_remove_new) + '> 自动隔离新增文件</label>'
        + '<label style="display:inline-block;width:auto;margin-right:16px"><input type="checkbox" id="cfg_auto_lock_on_tamper"' + chk(c.auto_lock_on_tamper) + '> 恢复后自动 chattr +i 锁文件</label>'
        + '<label style="display:inline-block;width:auto"><input type="checkbox" id="cfg_ws_auto_q"' + chk(c.webshell_auto_quarantine) + '> 发现 Webshell 自动隔离</label>'
        + '<div class="tg-hint" style="margin-left:0">「自动隔离新增文件」较激进：新建的合法文件也会被移入隔离区，请配合白名单使用</div></div></div>'
        + '</div>';
      h += '<div class="tg-sec"><div class="tg-sec-title">自保护</div>'
        + '<div class="tg-form-row"><label>看门狗自动拉起</label><div class="ctrl"><input type="checkbox" id="cfg_watchdog_auto_restart"' + chk(c.watchdog_auto_restart) + '><div class="tg-hint" style="margin-left:0">cron 每分钟执行 watchdog：守护进程停止或心跳超时会自动重启（在面板手动「停止实时防护」时除外）</div></div></div>'
        + '<div class="tg-form-row"><label>心跳超时阈值（秒）</label><div class="ctrl"><input class="tg-input" id="cfg_heartbeat_stale" value="' + self.esc(c.heartbeat_stale) + '"><div class="tg-hint" style="margin-left:0">守护进程每 2 秒写一次带 HMAC 的心跳，超过该秒数未更新视为失联，范围 15 ~ 3600</div></div></div>'
        + '<div class="tg-form-row"><label>外部锚点文件</label><div class="ctrl"><input class="tg-input" id="cfg_anchor_path" placeholder="如 /data/anchors/tg.anchor（异盘 / NFS 挂载路径）" value="' + self.esc(c.anchor_path || '') + '"><div class="tg-hint" style="margin-left:0">除数据目录内的 audit.anchor 外，再向该绝对路径追加带签名的锚点行；挂到另一块盘或远端存储可抵御整机数据被删改</div></div></div>'
        + '<div class="tg-form-row"><label>锚点外送地址</label><div class="ctrl"><input class="tg-input" id="cfg_anchor_sink" placeholder="https://日志采集端/path" value="' + self.esc(c.anchor_sink || '') + '"><div class="tg-hint" style="margin-left:0">每次推送最新锚点行 JSON（含 host / id / mac / sig / keyfp），本机证据被整体清除后远端仍有最后链头可比对</div></div></div>'
        + '<div class="tg-form-row"><label>锚点外送间隔（秒）</label><div class="ctrl"><input class="tg-input" id="cfg_anchor_sink_interval" value="' + self.esc(c.anchor_sink_interval) + '"><div class="tg-hint" style="margin-left:0">两次外送的最小间隔，范围 10 ~ 3600</div></div></div>'
        + '<div class="tg-form-row"><label>审计归档阈值（行）</label><div class="ctrl"><input class="tg-input" id="cfg_audit_archive_rows" value="' + self.esc(c.audit_archive_rows) + '"><div class="tg-hint" style="margin-left:0">在线审计记录超过该行数时自动归档最早一批为带签名的 .jsonl.gz 并压缩锚点；0 表示关闭，范围 1000 ~ 100000000</div></div></div>'
        + '<div class="tg-form-row"><label>滚动校验每轮行数</label><div class="ctrl"><input class="tg-input" id="cfg_audit_rolling_rows" value="' + self.esc(c.audit_rolling_rows) + '"><div class="tg-hint" style="margin-left:0">每轮逐行重算这么多条审计记录（约 5.5 万行/秒）；默认 50000，一轮即可覆盖 5 万条以内的全表，范围 100 ~ 1000000</div></div></div>'
        + '<div class="tg-form-row"><label>滚动校验间隔（秒）</label><div class="ctrl"><input class="tg-input" id="cfg_audit_rolling_interval" value="' + self.esc(c.audit_rolling_interval) + '"><div class="tg-hint" style="margin-left:0">守护进程独立线程按该间隔执行滚动校验（不阻塞实时监听）；在线 N 条时检出延迟 ≈ ceil(N / 每轮行数) × 该值，默认 3 秒一轮，范围 1 ~ 3600</div></div></div>'
        + '</div>';
      h += '<div class="tg-sec"><div class="tg-sec-title">预拦截与告警聚合</div>'
        + '<div class="tg-form-row"><label>预拦截（fanotify）</label><div class="ctrl"><input type="checkbox" id="cfg_fanotify_enabled"' + chk(c.fanotify_enabled) + '>'
        + '<label style="display:inline-block;width:auto;margin-left:16px"><input type="checkbox" id="cfg_defend_enabled"' + chk(c.defend_enabled) + '> 命中规则返回 DENY</label>'
        + '<div class="tg-hint" style="margin-left:0">关闭后回退 inotify：仍能检测与还原，但没有事前拦截，告警也不带进程来源</div></div></div>'
        + '<div class="tg-form-row"><label>拦截放行 uid（逗号分隔）</label><div class="ctrl"><input class="tg-input" id="cfg_defend_allow_uids" value="' + self.esc(c.defend_allow_uids || '0') + '"><div class="tg-hint" style="margin-left:0">默认 0（root），避免阻塞面板与备份操作</div></div></div>'
        + '<div class="tg-form-row"><label>拦截放行 pid（逗号分隔）</label><div class="ctrl"><input class="tg-input" id="cfg_defend_allow_pids" value="' + self.esc(c.defend_allow_pids || '') + '"><div class="tg-hint" style="margin-left:0">应急调试用，留空即可</div></div></div>'
        + '<div class="tg-form-row"><label>告警聚合窗口（秒）</label><div class="ctrl"><input class="tg-input" id="cfg_agg_window" value="' + self.esc(c.agg_window) + '"><div class="tg-hint" style="margin-left:0">同一动作同一目录在该窗口内只通知一次并累计次数；0 关闭聚合</div></div></div>'
        + '<div class="tg-form-row"><label>聚合摘要推送间隔（秒）</label><div class="ctrl"><input class="tg-input" id="cfg_agg_digest_interval" value="' + self.esc(c.agg_digest_interval) + '"><div class="tg-hint" style="margin-left:0">按该间隔把合并后的事件汇总推送一条摘要</div></div></div>'
        + '</div>';
      h += '<div class="tg-sec"><div class="tg-sec-title">告警通知</div>'
        + '<div class="tg-form-row"><label>启用 Webhook 通知</label><div class="ctrl"><input type="checkbox" id="cfg_notify_enabled"' + chk(c.notify_enabled) + '></div></div>'
        + '<div class="tg-form-row"><label>通知类型</label><div class="ctrl"><select class="tg-input" id="cfg_notify_type">'
        + '<option value="generic"' + sel('generic', c.notify_type) + '>通用 JSON</option>'
        + '<option value="wecom"' + sel('wecom', c.notify_type) + '>企业微信群机器人</option>'
        + '<option value="dingtalk"' + sel('dingtalk', c.notify_type) + '>钉钉群机器人（安全关键词请设置为：防篡改）</option>'
        + '<option value="feishu"' + sel('feishu', c.notify_type) + '>飞书群机器人</option>'
        + '</select></div></div>'
        + '<div class="tg-form-row"><label>Webhook 地址</label><div class="ctrl"><input class="tg-input" id="cfg_notify_url" placeholder="https://..." value="' + self.esc(c.notify_url || '') + '"></div></div>'
        + '<div class="tg-toolbar"><button class="tg-btn tg-btn-primary" onclick="tg.saveCfg()">保存设置</button>'
        + '<button class="tg-btn" onclick="tg.testNotify()">发送测试通知</button></div></div>';
      h += '<div class="tg-sec"><div class="tg-sec-title">可选增强引擎（依赖缺失时自动降级，不影响主链路）</div>'
        + '<div class="tg-form-row"><label>Webshell 双引擎</label><div class="ctrl">'
        + '<label style="display:inline-block;width:auto;margin-right:16px"><input type="checkbox" id="cfg_yara_enabled"' + chk(c.yara_enabled) + '> 启用 YARA 规则引擎（需 yara-python）</label>'
        + '<label style="display:inline-block;width:auto"><input type="checkbox" id="cfg_fast_hash_enabled"' + chk(c.fast_hash_enabled) + '> 启用快速指纹预筛（blake3 / xxhash）</label>'
        + '<div class="tg-hint" style="margin-left:0">YARA 规则在「预拦截与请求检测」页编辑；快速指纹只用于判断文件内容是否变化，未变时免去 sha256 重算，写入基线的仍是 sha256</div></div></div>'
        + '<div id="cfg_deps_box" class="tg-muted" style="line-height:20px">正在读取依赖状态 ...</div>'
        + '</div>';
      h += '<div class="tg-sec"><div class="tg-sec-title">守护进程与日志</div>'
        + '<div class="tg-toolbar">'
        + (d.running
          ? '<button class="tg-btn tg-btn-danger" onclick="tg.daemonOp(\'stop\')">停止实时防护</button><button class="tg-btn" onclick="tg.daemonOp(\'restart\')">重启</button>'
          : '<button class="tg-btn tg-btn-success" onclick="tg.daemonOp(\'start\')">启动实时防护</button>')
        + '<button class="tg-btn" onclick="tg.loadLogs()">刷新日志</button>'
        + '<span class="tg-hint">状态：' + (d.running ? '运行中，PID ' + d.pid : '已停止') + '；日志：' + self.esc(r.log_file || '') + '</span>'
        + '</div><div class="tg-log" id="tg_logbox">点击「刷新日志」加载守护进程日志</div></div>';
      $('#tg_body').html(h);
      this.api('get_deps', {}, function (dr) {
        var box = $('#cfg_deps_box');
        if (!box.length) return;
        var deps = (dr && dr.deps) || {};
        var mods = deps.modules || {};
        var order = ['yara', 'blake3', 'xxhash', 'psutil', 'orjson'];
        var rows = '';
        for (var k = 0; k < order.length; k++) {
          var m = mods[order[k]];
          if (!m) continue;
          rows += '<tr><td>' + self.esc(m.pip || m.name) + '</td><td>'
            + (m.available ? '<span class="tg-tag tg-tag-green">已启用 ' + self.esc(m.version || '') + '</span>' : '<span class="tg-tag tg-tag-gray">未安装</span>')
            + '</td><td>' + self.esc(m.purpose || '') + '</td><td>' + self.esc(m.fallback || '') + '</td></tr>';
        }
        box.html('<table class="tg-table"><thead><tr><th style="width:120px">依赖</th><th style="width:120px">状态</th><th>用途</th><th style="width:220px">缺失时降级为</th></tr></thead><tbody>'
          + rows + '</tbody></table>'
          + '<div class="tg-hint" style="margin-left:0;margin-top:6px">当前 Python ' + self.esc(deps.python || '')
          + '；可选依赖独立装在 ' + self.esc(deps.lib_path || '') + '，不污染面板环境。安装参考：' + self.esc(deps.install_hint || '') + '</div>');
      });
    });
  },
  saveCfg: function () {
    var self = this;
    var data = {
      mode: $('#cfg_mode').val(),
      scan_interval: parseInt($('#cfg_scan_interval').val(), 10),
      debounce: parseFloat($('#cfg_debounce').val()),
      hash_max_size: Math.round((parseFloat($('#cfg_hash_mb').val()) || 0) * 1048576),
      vault_max_size: Math.round((parseFloat($('#cfg_vault_mb').val()) || 0) * 1048576),
      webshell_threshold: parseInt($('#cfg_ws_threshold').val(), 10),
      min_alert_interval: parseInt($('#cfg_min_alert_interval').val(), 10),
      auto_remove_new: $('#cfg_auto_remove_new').prop('checked') ? 1 : 0,
      auto_lock_on_tamper: $('#cfg_auto_lock_on_tamper').prop('checked') ? 1 : 0,
      webshell_auto_quarantine: $('#cfg_ws_auto_q').prop('checked') ? 1 : 0,
      notify_enabled: $('#cfg_notify_enabled').prop('checked') ? 1 : 0,
      notify_type: $('#cfg_notify_type').val(),
      notify_url: $.trim($('#cfg_notify_url').val() || ''),
      watchdog_auto_restart: $('#cfg_watchdog_auto_restart').prop('checked') ? 1 : 0,
      heartbeat_stale: parseInt($('#cfg_heartbeat_stale').val(), 10),
      anchor_path: $.trim($('#cfg_anchor_path').val() || ''),
      anchor_sink: $.trim($('#cfg_anchor_sink').val() || ''),
      anchor_sink_interval: parseInt($('#cfg_anchor_sink_interval').val(), 10),
      audit_archive_rows: parseInt($('#cfg_audit_archive_rows').val(), 10),
      audit_rolling_rows: parseInt($('#cfg_audit_rolling_rows').val(), 10),
      audit_rolling_interval: parseInt($('#cfg_audit_rolling_interval').val(), 10),
      fanotify_enabled: $('#cfg_fanotify_enabled').prop('checked') ? 1 : 0,
      defend_enabled: $('#cfg_defend_enabled').prop('checked') ? 1 : 0,
      defend_allow_uids: $.trim($('#cfg_defend_allow_uids').val() || ''),
      defend_allow_pids: $.trim($('#cfg_defend_allow_pids').val() || ''),
      agg_window: parseInt($('#cfg_agg_window').val(), 10),
      agg_digest_interval: parseInt($('#cfg_agg_digest_interval').val(), 10),
      yara_enabled: $('#cfg_yara_enabled').prop('checked') ? 1 : 0,
      fast_hash_enabled: $('#cfg_fast_hash_enabled').prop('checked') ? 1 : 0
    };
    this.api('save_config', data, function (r) {
      if (r.status) {
        self.msg('设置已保存', 1);
        self.render_settings();
      }
    });
  },
  testNotify: function () {
    var self = this;
    this.api('test_notify', {}, function (r) {
      if (r.status) self.msg(r.msg || '测试通知已发送', 1);
    });
  },
  daemonOp: function (op) {
    var self = this;
    this.api('daemon_control', { op: op }, function (r) {
      if (r.status) self.msg(r.msg || '操作成功', 1);
      setTimeout(function () { self.tab(self.cur); }, 400);
    });
  },
  loadLogs: function () {
    this.api('get_logs', { lines: 120 }, function (r) {
      var box = $('#tg_logbox');
      if (box.length) box.text((r && r.data) || '（无日志）');
    });
  },

  init: function () {
    try { $('.layui-layer-page').css({ 'width': '1040px' }); } catch (e) { /* ignore */ }
    this.tab('overview');
  }
};

tg.init();
