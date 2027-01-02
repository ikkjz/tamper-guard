/*
 * Tamper Guard 数据库防篡改前端片段（原生 ES5 JS，沿用面板 .tg-* 组件与 #20a53a 主色）
 * 集成：index.html 添加菜单 <p data-tab="dbg" onclick="tg.tab('dbg')">数据库防篡改</p>，
 * 并在 main.js 之后引入 /tamper_guard/static/css/dbg.css 与 /tamper_guard/static/js/dbg.js。
 */
(function () {
  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  function fmtTime(ts) {
    ts = parseInt(ts || 0, 10);
    if (!ts) return '-';
    var d = new Date(ts * 1000);
    function p(n) { return n < 10 ? '0' + n : '' + n; }
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' +
      p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds());
  }

  function tag(text, type) {
    return '<span class="dbg-tag-' + (type || 'pass') + '">' + esc(text) + '</span>';
  }

  function verdictTag(v) {
    if (v === 'blocked' || v === 'block') return tag('已拦截', 'block');
    if (v === 'restored') return tag('已恢复', 'pass');
    if (v === 'audit') return tag('仅审计', 'audit');
    if (v === 'snapshot') return tag('快照基线', 'pass');
    if (v === 'allow') return tag('放行', 'pass');
    return tag('已告警', 'audit');
  }

  function openModal(title, html, width, okText, okFn) {
    var okCb = okFn;
    if (typeof layer !== 'undefined' && layer.open) {
      return layer.open({
        type: 1, title: title, area: [width || '680px', 'auto'],
        content: html,
        btn: okFn ? [okText || '保存', '取消'] : ['关闭'],
        yes: function (index) { if (okCb) okCb(); layer.close(index); return true; }
      });
    }
    // 离线预览环境无 layer 时的弹窗兜底
    var wrap = document.createElement('div');
    wrap.className = 'dbg-preview-modal';
    wrap.style.cssText = 'position:fixed;left:0;top:0;right:0;bottom:0;background:rgba(15,23,42,.38);z-index:99999;';
    wrap.innerHTML = '<div style="background:#fff;width:' + (width || '680px') + ';max-width:94vw;max-height:88vh;overflow:auto;margin:4vh auto;border-radius:5px;box-shadow:0 16px 40px rgba(0,0,0,.2)">'
      + '<div style="padding:11px 16px;border-bottom:1px solid #e5e7eb;font-weight:600;display:flex;justify-content:space-between">'
      + '<span>' + esc(title) + '</span><span style="cursor:pointer;color:#9ca3af" class="dbg-m-x">✕</span></div>'
      + '<div class="dbg-body">' + html + '</div>'
      + '<div style="padding:10px 16px;border-top:1px solid #e5e7eb;text-align:right">'
      + (okFn ? '<button class="tg-btn tg-btn-primary dbg-m-ok" style="margin-right:8px">' + esc(okText || '保存') + '</button>' : '')
      + '<button class="tg-btn dbg-m-close">关闭</button></div></div>';
    document.body.appendChild(wrap);
    function close() { if (wrap.parentNode) document.body.removeChild(wrap); }
    wrap.querySelector('.dbg-m-x').onclick = close;
    wrap.querySelector('.dbg-m-close').onclick = close;
    if (okFn) {
      wrap.querySelector('.dbg-m-ok').onclick = function () { okCb(); close(); };
    }
    window._dbgCloseModal = close;
    return wrap;
  }

  function swHtml(id, checked) {
    return '<label class="dbg-switch"><input type="checkbox" id="' + id + '"' + (checked ? ' checked' : '') + '><span></span></label>';
  }

  function val(id) {
    var el = document.getElementById(id);
    return el ? el.value : '';
  }
  function chk(id) {
    var el = document.getElementById(id);
    return !!(el && el.checked);
  }

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () {
        if (typeof tg !== 'undefined') tg.msg('已复制到剪贴板', 1);
      }, function () {});
    } else {
      var ta = document.createElement('textarea');
      ta.value = text; document.body.appendChild(ta); ta.select();
      try { document.execCommand('copy'); } catch (e) {}
      document.body.removeChild(ta);
      if (typeof tg !== 'undefined') tg.msg('已复制到剪贴板', 1);
    }
  }

  var LOG_TYPE_LABELS = {
    sql_block: 'SQL 拦截', sql_audit: 'SQL 审计', baseline_diff: '数据基线差异',
    content_threat: '内容挂马/暗链', priv_change: '账号权限变更', object_diff: '结构/触发器变更', restore: '自动恢复'
  };

  var MODE_LABELS = { monitor: '仅告警不恢复', restore: '篡改自动恢复', strict_rows: '严格基线模式' };

  var tgDbg = {
    _dbgSub: 'board',
    _dbgStatus: null,
    _dbgSources: [],
    _dbgPolicies: [],
    _dbgLog: { log_type: '', p: 1, limit: 20, source_id: '', keyword: '', handled: 'all', verdict: '' },
    _dbgMeta: { db_name: '', tables: [], databases: [], columns: [], table_name: '' },

    openDbg: function (sub) {
      this._dbgSub = sub || 'board';
      this.tab('dbg');
    },

    dbgSub: function (sub) {
      this._dbgSub = sub;
      this.tab('dbg');
    },

    render_dbg: function () {
      var self = this;
      this.api('get_db_guard_status', {}, function (st) {
        if (!st || st.status === false) {
          if (st && st.msg && st.msg.indexOf('No module') !== -1) {
            self._dbgMount(self._dbgErrHtml('数据库防篡改模块尚未正确部署或重启宝塔面板服务：' + st.msg));
          } else {
            self._dbgMount(self._dbgErrHtml((st && st.msg) || '加载数据库防护状态失败'));
          }
          return;
        }
        self._dbgStatus = st;
        self._dbgMount(self._dbgFrame(st));
        self._dbgRenderSub(st);
      });
    },

    _dbgMount: function (html) {
      var el = document.getElementById('tg_body');
      if (el) el.innerHTML = html;
      else if (typeof $ !== 'undefined') $('#tg_body').html(html);
    },

    _dbgSubHtml: function (html) {
      var el = document.getElementById('dbg_sub');
      if (el) el.innerHTML = html;
    },

    _dbgErrHtml: function (msg) {
      return '<div class="dbg-banner err"><div><b>数据库防篡改功能提示：</b>' + esc(msg) +
        '<br><span>请确认已通过 install.sh 或 apply_upgrade.py 完成数据库防篡改补丁集成，并已重启面板与守护进程。</span></div></div>';
    },

    _dbgFrame: function (st) {
      var drv = st.drivers || {};
      var myOk = drv.mysql && drv.mysql.installed;
      var pgOk = drv.postgres && drv.postgres.installed;
      var bannerCls = st.running_proxies > 0 || st.enabled_policies > 0 ? 'ok' : 'info';
      var bannerTxt = st.running_proxies > 0 || st.enabled_policies > 0
        ? ('数据库防护正在运行：SQL 防火墙代理已启动 ' + st.running_proxies + ' 个，数据/权限/结构巡检策略启用 ' + st.enabled_policies + ' 条（已建基线快照 ' + st.snapshot_ready + ' 条）。')
        : '尚未开启 SQL 拦截代理或数据表保护策略。建议先在「实例与 SQL 拦截」开启本地代理，再为网站配置库添加关键表基线快照。';
      var h = '<div class="dbg-banner ' + bannerCls + '"><div><b>MySQL / PostgreSQL 双层防篡改</b><br>' + esc(bannerTxt) +
        '<br>巡检驱动状态：MySQL <b>' + (myOk ? 'pymysql 已就绪' : '未装 pymysql') + '</b>　PostgreSQL <b>' + (pgOk ? '已就绪 (' + esc(drv.postgres.driver) + ')' : '未装 psycopg2') + '</b>　' +
        '<a href="javascript:;" onclick="tg.dbgInstallDriver(\'mysql\')" style="color:#20a53a;margin-left:6px">安装MySQL驱动</a>' +
        '<a href="javascript:;" onclick="tg.dbgInstallDriver(\'postgres\')" style="color:#20a53a;margin-left:8px">安装PG驱动</a>' +
        '</div><div style="white-space:nowrap">' +
        '<button class="tg-btn tg-btn-sm" onclick="tg.dbgToggleGlobal()">' + (st.cfg_enabled ? '暂停 SQL 防火墙' : '启用 SQL 防火墙') + '</button> ' +
        '<button class="tg-btn tg-btn-sm" onclick="tg.tab(\'dbg\')">刷新</button></div></div>';

      var tabs = [
        ['board', '防护统计看板'], ['sources', '实例与 SQL 拦截'], ['policies', '数据保护与快照恢复'],
        ['rules', 'SQL 防火墙规则'], ['logs', '防护日志'], ['sim', '模拟攻击测试']
      ];
      h += '<div class="dbg-subbar"><div class="tg-filter-tabs">';
      for (var i = 0; i < tabs.length; i++) {
        h += '<span class="' + (this._dbgSub === tabs[i][0] ? 'on' : '') + '" onclick="tg.dbgSub(\'' + tabs[i][0] + '\')">' + tabs[i][1] + '</span>';
      }
      h += '</div></div><div id="dbg_sub"></div>';
      return h;
    },

    dbgToggleGlobal: function () {
      var self = this;
      this.api('save_db_guard_config', { enabled: !(self._dbgStatus && self._dbgStatus.cfg_enabled) }, function () {
        self.msg('已更新 SQL 防火墙总开关', 1);
        self.render_dbg();
      });
    },

    dbgInstallDriver: function (engine) {
      var self = this;
      self.msg('正在后台安装数据库连接驱动（约 10~30 秒）…', 16);
      this.api('install_db_driver', { engine: engine }, function (r) {
        if (r && r.status !== false) {
          self.msg('驱动安装成功', 1);
          self.render_dbg();
        }
      });
    },

    _dbgRenderSub: function (st) {
      var s = this._dbgSub;
      if (s === 'board') this._dbgRenderBoard(st);
      else if (s === 'sources') this._dbgRenderSources();
      else if (s === 'policies') this._dbgRenderPolicies();
      else if (s === 'rules') this._dbgRenderRules();
      else if (s === 'logs') this._dbgRenderLogs();
      else if (s === 'sim') this._dbgRenderSim();
    },

    /* ================= 1. 看板 ================= */
    _dbgRenderBoard: function (st) {
      var s = st.stats || {};
      var h = '<div class="dbg-cards">' +
        '<div class="dbg-card accent"><div class="t">24 小时 SQL 拦截总量</div><div class="v">' + (s.sql_blocks_24h || 0) + '</div><div class="s">历史累计拦截 ' + (s.sql_blocks_total || 0) + ' 次（在 SQL 到达数据库前阻断）</div></div>' +
        '<div class="dbg-card red"><div class="t">24 小时数据/结构篡改检出</div><div class="v">' + (s.tamper_24h || 0) + '</div><div class="s">含行级基线差异、结构与触发器变更</div></div>' +
        '<div class="dbg-card accent"><div class="t">24 小时自动恢复次数</div><div class="v">' + (s.restores_24h || 0) + '</div><div class="s">从 HMAC 签名快照恢复被篡改数据</div></div>' +
        '<div class="dbg-card orange"><div class="t">24 小时内容挂马威胁</div><div class="v">' + (s.threats_24h || 0) + '</div><div class="s">相对基线新注入的脚本 / iframe 暗链</div></div></div>';

      // SVG 双折线趋势
      var tr = st.trend || [];
      var w = 680, hh = 210, padL = 36, padB = 30, padT = 20;
      var maxV = 5;
      tr.forEach(function (p) { maxV = Math.max(maxV, p.blocks, p.tamper); });
      var pw = (w - padL - 20) / Math.max(1, tr.length - 1);
      var ph = hh - padT - padB;
      var p1 = [], p2 = [];
      for (var i = 0; i < tr.length; i++) {
        var x = padL + i * pw;
        var y1 = padT + ph - (tr[i].blocks / maxV) * ph;
        var y2 = padT + ph - (tr[i].tamper / maxV) * ph;
        p1.push(x.toFixed(1) + ',' + y1.toFixed(1));
        p2.push(x.toFixed(1) + ',' + y2.toFixed(1));
      }
      var svg = '<svg viewBox="0 0 ' + w + ' ' + hh + '" style="width:100%;height:auto;display:block">';
      for (var g = 0; g <= 3; g++) {
        var gy = padT + (ph / 3) * g;
        svg += '<line x1="' + padL + '" y1="' + gy + '" x2="' + (w - 20) + '" y2="' + gy + '" stroke="#f1f5f9"/>';
      }
      svg += '<polyline fill="none" stroke="#20a53a" stroke-width="2.2" points="' + p1.join(' ') + '"/>';
      svg += '<polyline fill="none" stroke="#dc2626" stroke-width="2.2" points="' + p2.join(' ') + '"/>';
      for (var k = 0; k < tr.length; k += 2) {
        svg += '<text x="' + (padL + k * pw) + '" y="' + (hh - 8) + '" font-size="10" fill="#94a3b8" text-anchor="middle">' + esc(tr[k].label) + '</text>';
      }
      svg += '</svg>';

      h += '<div class="dbg-charts"><div class="dbg-sec"><div class="dbg-sec-title">近 12 小时拦截与篡改趋势　<span style="font-weight:normal;color:#20a53a">━ SQL拦截</span>　<span style="font-weight:normal;color:#dc2626">━ 篡改检出</span></div>' + svg + '</div>' +
        '<div class="dbg-sec"><div class="dbg-sec-title">双层防护工作机制</div>' +
        '<div style="font-size:13px;line-height:1.85;color:#4b5563">' +
        '<p><b style="color:#20a53a">第一层 · SQL 代理事中拦截（零窗口）</b><br>业务连接本地代理端口（如 127.0.0.1:13306），危险 SQL 在发往 MySQL/PG 之前被直接拒绝，写库操作根本不会发生。</p>' +
        '<p><b style="color:#20a53a">第二层 · 行级基线与快照恢复（兜底）</b><br>定时比对核心表指定行/账号权限/表结构触发器指纹，发现改行、删行、暗链挂马时按可信快照精准回滚。未走代理端口的直连 SQL 也由这层兜底。</p>' +
        '<p style="color:#9ca3af;font-size:12px;margin:0">提示：使用「仅告警」模式的动态业务表不会被自动改动，可放心保护带订单/评论的生产库。</p>' +
        '</div></div></div>';
      this._dbgSubHtml(h);
    },

    /* ================= 2. 实例与 SQL 拦截 ================= */
    _dbgRenderSources: function () {
      var self = this;
      this.api('get_db_sources', {}, function (r) {
        var list = (r && r.list) || [];
        self._dbgSources = list;
        var h = '<div class="dbg-toolbar">' +
          '<button class="tg-btn tg-btn-primary" onclick="tg.dbgEditSource(0)">+ 添加数据库实例</button>' +
          '<button class="tg-btn" onclick="tg.dbgImportBt()">从宝塔数据库列表导入</button>' +
          '<span style="color:#6b7280;font-size:12px;margin-left:8px">代理只监听本机回环 127.0.0.1，不接触明文密码；改回原端口即可秒级回退直连。</span></div>';
        if (!list.length) {
          h += '<div class="dbg-empty">尚未添加数据库实例。可点击「从宝塔数据库列表导入」一键导入站点数据库（密码由服务端直接读取，不经过浏览器明文传输）。</div>';
          self._dbgSubHtml(h);
          return;
        }
        h += '<table class="tg-table"><tr><th>实例名称</th><th>类型 / 真实地址</th><th>SQL 防火墙代理</th><th>最近状态</th><th style="width:310px">操作</th></tr>';
        list.forEach(function (s) {
          var proxyCell = s.proxy_enabled
            ? tag(s.proxy_running ? '运行中' : '已开启待同步', s.proxy_running ? 'pass' : 'audit') + ' <span class="dbg-mono">' + esc(s.proxy_listen_host + ':' + s.proxy_port) + '</span>'
            : tag('未开启', 'audit');
          h += '<tr><td><b>' + esc(s.name) + '</b><br><span style="color:#9ca3af;font-size:12px">账号 ' + esc(s.username) + ' @ 默认库 ' + esc(s.dbname || '-') + '</span></td>' +
            '<td>' + (s.engine === 'postgres' ? tag('PostgreSQL', 'pass') : tag('MySQL', 'audit')) + ' <span class="dbg-mono">' + esc(s.host + ':' + s.port) + '</span></td>' +
            '<td>' + proxyCell + '</td>' +
            '<td style="font-size:12px;max-width:220px;color:#6b7280">' + esc(s.last_status || '未测试') + '</td>' +
            '<td>' +
            '<button class="tg-btn tg-btn-sm" onclick="tg.dbgTestSource(' + s.id + ')">测试连接</button> ' +
            (s.proxy_enabled
              ? '<button class="tg-btn tg-btn-sm" style="color:#b45309" onclick="tg.dbgProxyGuide(' + s.id + ')">接入指引</button> ' +
                '<button class="tg-btn tg-btn-sm" onclick="tg.dbgToggleProxy(' + s.id + ',0)">关闭代理</button> '
              : '<button class="tg-btn tg-btn-sm tg-btn-primary" onclick="tg.dbgToggleProxy(' + s.id + ',1)">开启 SQL 拦截</button> ') +
            '<button class="tg-btn tg-btn-sm" onclick="tg.dbgEditSource(' + s.id + ')">编辑</button> ' +
            '<button class="tg-btn tg-btn-sm" style="color:#dc2626" onclick="tg.dbgDelSource(' + s.id + ')">删除</button>' +
            '</td></tr>';
        });
        h += '</table>';
        self._dbgSubHtml(h);
      });
    },

    dbgEditSource: function (id) {
      var self = this;
      var s = null;
      if (id) {
        for (var i = 0; i < self._dbgSources.length; i++) {
          if (self._dbgSources[i].id === id) { s = self._dbgSources[i]; break; }
        }
      }
      s = s || { engine: 'mysql', host: '127.0.0.1', port: 3306, name: '', username: '', dbname: '', proxy_port: 0, proxy_enabled: 0 };
      var isNew = !id;
      var html = '<div class="dbg-form-row"><label>实例名称</label><div class="ctrl"><input id="dgs_name" class="tg-input" value="' + esc(s.name) + '" placeholder="如：官网 WordPress 库"></div></div>' +
        '<div class="dbg-form-row"><label>数据库类型</label><div class="ctrl"><select id="dgs_engine" class="tg-input" onchange="tg.dbgEnginePortHint()">' +
        '<option value="mysql"' + (s.engine === 'mysql' ? ' selected' : '') + '>MySQL / MariaDB</option>' +
        '<option value="postgres"' + (s.engine === 'postgres' ? ' selected' : '') + '>PostgreSQL</option></select></div></div>' +
        '<div class="dbg-grid2"><div class="dbg-form-row"><label>数据库地址</label><div class="ctrl"><input id="dgs_host" class="tg-input" value="' + esc(s.host) + '"></div></div>' +
        '<div class="dbg-form-row"><label>真实端口</label><div class="ctrl"><input id="dgs_port" class="tg-input" value="' + esc(s.port) + '"></div></div></div>' +
        '<div class="dbg-grid2"><div class="dbg-form-row"><label>数据库账号</label><div class="ctrl"><input id="dgs_user" class="tg-input" value="' + esc(s.username) + '" placeholder="如 wordpress 业务账号"></div></div>' +
        '<div class="dbg-form-row"><label>连接密码</label><div class="ctrl"><input id="dgs_pass" type="password" class="tg-input" value="" placeholder="' + (isNew ? '请输入密码' : '留空则不修改原密码') + '"></div></div></div>' +
        '<div class="dbg-grid2"><div class="dbg-form-row"><label>默认数据库名</label><div class="ctrl"><input id="dgs_db" class="tg-input" value="' + esc(s.dbname || '') + '" placeholder="如 wp_blog"></div></div>' +
        '<div class="dbg-form-row"><label>代理监听端口</label><div class="ctrl"><input id="dgs_pport" class="tg-input" value="' + esc(s.proxy_port || (s.engine === 'postgres' ? 15432 : 13306)) + '"><span class="dbg-hint">代理固定监听 127.0.0.1，勿与真实端口相同</span></div></div></div>';

      openModal(isNew ? '添加数据库实例' : '编辑数据库实例', html, '680px', '保存', function () {
        var d = {
          id: id || undefined, name: val('dgs_name'), engine: val('dgs_engine'), host: val('dgs_host'),
          port: parseInt(val('dgs_port'), 10), username: val('dgs_user'), password: val('dgs_pass'),
          dbname: val('dgs_db'), proxy_port: parseInt(val('dgs_pport'), 10) || 0
        };
        self.api('save_db_source', d, function (r) {
          if (r && r.status !== false) {
            self.msg(r.msg || '已保存', 1);
            self._dbgRenderSources();
          }
        });
      });
    },

    dbgEnginePortHint: function () {
      var eng = val('dgs_engine');
      var p = document.getElementById('dgs_port');
      var pp = document.getElementById('dgs_pport');
      if (p && (p.value === '3306' || p.value === '5432')) p.value = eng === 'postgres' ? '5432' : '3306';
      if (pp && (pp.value === '13306' || pp.value === '15432')) pp.value = eng === 'postgres' ? '15432' : '13306';
    },

    dbgTestSource: function (id) {
      this.msg('正在连接数据库测试（最长 6 秒）…', 16);
      this.api('test_db_source', { id: id }, function (r) {
        if (r && r.status !== false && r.result) {
          this.msg('连接成功：版本 ' + (r.result.version || '') + '，当前用户 ' + (r.result.current_user || ''), 1);
        }
      });
    },

    dbgToggleProxy: function (id, enable) {
      var self = this;
      self.api('toggle_db_source_proxy', { id: id, enable: enable }, function (r) {
        if (r && r.status !== false) {
          self.msg(r.msg, 1);
          setTimeout(function () { self._dbgRenderSources(); }, 1500);
          if (enable) setTimeout(function () { self.dbgProxyGuide(id); }, 1200);
        }
      });
    },

    dbgProxyGuide: function (id) {
      var s = null;
      for (var i = 0; i < this._dbgSources.length; i++) {
        if (this._dbgSources[i].id === id) { s = this._dbgSources[i]; break; }
      }
      if (!s) { this._dbgRenderSources(); return; }
      var codeTxt = s.guide ? (s.guide.wp_config || s.guide.jdbc || s.guide.general) : '';
      var html = '<div style="font-size:13px;line-height:1.8">' +
        '<div class="dbg-banner ok">SQL 防火墙代理正在监听 <b>127.0.0.1:' + esc(s.proxy_port) + '</b>（守护自动热同步，拦截实时生效并写日志）</div>' +
        '<p><b>1. 让网站流量经过防火墙（二选一）</b></p>' +
        '<p>① WordPress：编辑站点根目录 <code>wp-config.php</code>，将数据库连接地址改为：</p>' +
        '<div class="dbg-guide"><pre>' + esc(codeTxt) + '</pre><button class="tg-btn tg-btn-sm" onclick="tg.dbgCopy(\'' + esc(codeTxt).replace(/\\/g, '\\\\') + '\')">复制配置</button></div>' +
        '<p>② 其他 PHP / Java / Python 程序：把配置文件中的数据库 host 保持 <code>127.0.0.1</code>，端口由 <code>' + esc(s.port) + '</code> 改为 <code>' + esc(s.proxy_port) + '</code>（PostgreSQL 默认 ' + esc(s.proxy_port) + '）。</p>' +
        '<p><b>2. 如何回退直连（紧急故障时）</b><br>把上面改过的端口<b>改回 ' + esc(s.port) + '</b> 即立刻绕过代理直连数据库。代理只是转发器，不在磁盘存数据，关掉代理不会丢失任何业务数据。</p>' +
        '<p style="color:#d97706"><b>注意：</b>没改端口的业务直连 ' + esc(s.port) + ' 时，其 SQL 不会经过 SQL 代理拦截（此时由「数据保护与快照恢复」巡检兜底），连接池程序修改配置后请重载/重启 Web 服务使新连接生效。</p>' +
        '</div>';
      openModal('业务接入 SQL 拦截防火墙指引', html, '680px', null, null);
    },

    dbgCopy: function (t) { copyText(t); },

    dbgDelSource: function (id) {
      var self = this;
      if (!confirm('确定删除该实例及其关联防护策略？\n（只删除本面板配置，不会删除数据库里的任何数据）')) return;
      this.api('del_db_source', { id: id }, function (r) {
        if (r && r.status !== false) { self.msg('实例已删除', 1); self._dbgRenderSources(); }
      });
    },

    dbgImportBt: function () {
      var self = this;
      this.api('list_bt_databases', {}, function (r) {
        var list = (r && r.list) || [];
        if (!list.length) {
          self.msg((r && r.msg) || '未检测到宝塔数据库列表', 0);
          return;
        }
        var html = '<div style="font-size:13px;margin-bottom:8px;color:#4b5563">从宝塔面板只读读取以下数据库（密码在服务端加密保存，不返回给浏览器）：</div>';
        list.forEach(function (it) {
          html += '<label style="display:block;padding:7px 10px;border:1px solid #eef2f6;border-radius:4px;margin-bottom:6px;cursor:pointer">' +
            '<input type="checkbox" class="dbg-bt-chk" value="' + esc(it.key_id) + '" checked> <b>' + esc(it.name) + '</b>　<span style="color:#6b7280">账号 ' + esc(it.username) + ' · ' + esc(it.ps || '') + '</span></label>';
        });
        openModal('从宝塔数据库列表导入 MySQL 实例', html, '620px', '导入选中项', function () {
          var chks = document.querySelectorAll('.dbg-bt-chk');
          var keys = [];
          for (var i = 0; i < chks.length; i++) if (chks[i].checked) keys.push(chks[i].value);
          self.api('import_bt_databases', { key_ids: keys.join(',') }, function (res) {
            if (res && res.status !== false) {
              self.msg(res.msg, 1);
              self._dbgRenderSources();
            }
          });
        });
      });
    },

    /* ================= 3. 策略与快照 ================= */
    _dbgRenderPolicies: function () {
      var self = this;
      this.api('get_db_sources', {}, function (sr) {
        self._dbgSources = (sr && sr.list) || [];
        self.api('get_db_policies', {}, function (r) {
          var list = (r && r.list) || [];
          self._dbgPolicies = list;
          var h = '<div class="dbg-toolbar">' +
            '<button class="tg-btn tg-btn-primary" onclick="tg.dbgEditPolicy(0)">+ 新增数据保护策略</button>' +
            '<span style="color:#6b7280;font-size:12px;margin-left:6px">支持只保护指定主键行（如官网首页 ID=1），用户正常新增订单/评论完全不会被当成篡改。</span></div>';
          if (!list.length) {
            h += '<div class="dbg-empty">尚未配置数据保护策略。支持三种粒度：① 指定关键表/页面行的内容基线（可自动恢复）② 数据库账号与权限基线 ③ 表结构/触发器/存储过程基线。</div>';
            self._dbgSubHtml(h);
            return;
          }
          h += '<table class="tg-table"><tr><th>策略 / 保护目标</th><th>行范围与模式</th><th>基线快照</th><th>最近巡检</th><th style="width:360px">操作</th></tr>';
          list.forEach(function (p) {
            var target = p.kind === 'table' ? (esc(p.db_name + '.' + p.table_name) + '<br><span style="color:#9ca3af;font-size:12px">主键字段: ' + esc(p.pk_column) + '</span>')
              : (p.kind === 'account' ? '数据库账号与权限基线' : esc(p.db_name + '.' + p.table_name + '（结构与触发器）'));
            var wlCount = 0;
            if (p.pk_whitelist) {
              try { var pa = JSON.parse(p.pk_whitelist); wlCount = pa && pa.length ? pa.length : 0; } catch (e) {
                wlCount = String(p.pk_whitelist).split(/[,，\s]+/).filter(function (x) { return x; }).length;
              }
            }
            var wl = wlCount ? ('指定 ' + wlCount + ' 个主键') : (p.where_filter ? '条件范围' : '整个表范围');
            var modeCls = p.mode === 'restore' ? 'pass' : (p.mode === 'strict_rows' ? 'block' : 'audit');
            var stCls = p.last_status === '正常' ? 'pass' : (p.last_status === '已自动恢复' ? 'pass' : (p.last_status ? 'block' : 'audit'));
            var snapTxt = p.snapshot_at ? ('已建 (' + (p.row_count || 0) + ' 对象)<br><span style="font-size:11px;color:#9ca3af">' + fmtTime(p.snapshot_at) + '</span>') : tag('未建立（首次巡检自动建）', 'audit');
            h += '<tr><td><b>' + esc(p.name) + '</b><br>' + target + '<br><span style="font-size:11px;color:#6b7280">实例: ' + esc(p.source_name || p.source_id) + ' · 每 ' + p.interval_sec + 's 巡检</span></td>' +
              '<td style="font-size:12px">' + wl + (p.where_filter ? '<br><code>' + esc(p.where_filter) + '</code>' : '') + '<br><br>' + tag(MODE_LABELS[p.mode] || p.mode, modeCls) + (p.enabled ? '' : ' ' + tag('已停用', 'audit')) + '</td>' +
              '<td style="font-size:12px">' + snapTxt + '</td>' +
              '<td style="font-size:12px;max-width:200px">' + tag(p.last_status || '未巡检', stCls) + '<br><span style="color:#6b7280">' + esc(p.last_diff || '') + '</span><br><span style="color:#9ca3af;font-size:11px">' + fmtTime(p.last_check_at) + '</span></td>' +
              '<td>' +
              '<button class="tg-btn tg-btn-sm" onclick="tg.dbgCheckNow(' + p.id + ')">立即巡检</button> ' +
              '<button class="tg-btn tg-btn-sm" onclick="tg.dbgSnapshot(' + p.id + ')">更新快照</button> ' +
              (p.kind === 'table' ? '<button class="tg-btn tg-btn-sm" style="color:#20a53a" onclick="tg.dbgRestore(' + p.id + ')">一键恢复</button> ' : '') +
              '<button class="tg-btn tg-btn-sm" onclick="tg.dbgTogglePolicy(' + p.id + ')">' + (p.enabled ? '停用' : '启用') + '</button> ' +
              '<button class="tg-btn tg-btn-sm" onclick="tg.dbgEditPolicy(' + p.id + ')">编辑</button> ' +
              '<button class="tg-btn tg-btn-sm" style="color:#dc2626" onclick="tg.dbgDelPolicy(' + p.id + ')">删除</button>' +
              '</td></tr>';
          });
          h += '</table>';
          self._dbgSubHtml(h);
        });
      });
    },

    dbgEditPolicy: function (id) {
      var self = this;
      var p = null;
      if (id) {
        for (var i = 0; i < self._dbgPolicies.length; i++) if (self._dbgPolicies[i].id === id) p = self._dbgPolicies[i];
      }
      if (!self._dbgSources.length) {
        self.msg('请先添加至少一个数据库实例', 0);
        self.dbgSub('sources');
        return;
      }
      p = p || { source_id: self._dbgSources[0].id, kind: 'table', mode: 'monitor', db_name: self._dbgSources[0].dbname || '',
        table_name: '', pk_column: '', pk_whitelist: '', where_filter: '', interval_sec: 60, enable_content_scan: 1, auto_purge_added: 0 };

      var srcOpts = '';
      self._dbgSources.forEach(function (s) {
        srcOpts += '<option value="' + s.id + '"' + (parseInt(p.source_id, 10) === s.id ? ' selected' : '') + '>' + esc(s.name) + ' (' + esc(s.engine) + ')</option>';
      });

      var html = '<div class="dbg-form-row"><label>策略名称</label><div class="ctrl"><input id="dgp_name" class="tg-input" value="' + esc(p.name || '') + '" placeholder="留空自动按表名命名"></div></div>' +
        '<div class="dbg-form-row"><label>所属实例</label><div class="ctrl"><select id="dgp_sid" class="tg-input" onchange="tg.dbgPolLoadDbs(true)">' + srcOpts + '</select></div></div>' +
        '<div class="dbg-form-row"><label>保护粒度</label><div class="ctrl"><select id="dgp_kind" class="tg-input" onchange="tg.dbgPolKindToggle()">' +
        '<option value="table"' + (p.kind === 'table' ? ' selected' : '') + '>数据表行级保护（防篡改正文/配置，可自动恢复）</option>' +
        '<option value="account"' + (p.kind === 'account' ? ' selected' : '') + '>账号与权限基线（防新增后门账号、提权授权）</option>' +
        '<option value="object"' + (p.kind === 'object' ? ' selected' : '') + '>表结构与触发器基线（防删列、加恶意触发器）</option></select></div></div>' +
        '<div id="dgp_table_fields">' +
        '<div class="dbg-form-row"><label>目标库 / 表</label><div class="ctrl">' +
        '<select id="dgp_db" class="tg-input" style="width:44%;display:inline-block" onchange="tg.dbgPolLoadTables()"><option value="' + esc(p.db_name) + '">' + esc(p.db_name || '正在加载库…') + '</option></select> ' +
        '<select id="dgp_table" class="tg-input" style="width:48%;display:inline-block" onchange="tg.dbgPolLoadCols()"><option value="' + esc(p.table_name) + '">' + esc(p.table_name || '请先选库') + '</option></select>' +
        '<button type="button" class="tg-btn tg-btn-sm" style="margin-left:6px" onclick="tg.dbgPolLoadDbs(false)">刷新库表</button>' +
        '<span class="dbg-hint">可直接下拉选择（需要已安装对应驱动并能连通数据库），也可手动输入库名表名</span></div></div>' +
        '<div class="dbg-grid2"><div class="dbg-form-row"><label>主键字段</label><div class="ctrl"><input id="dgp_pk" class="tg-input" value="' + esc(p.pk_column || 'id') + '" placeholder="如 id / ID / option_id"></div></div>' +
        '<div class="dbg-form-row"><label>巡检间隔(秒)</label><div class="ctrl"><input id="dgp_interval" class="tg-input" value="' + esc(p.interval_sec || 60) + '"></div></div></div>' +
        '<div class="dbg-form-row"><label>保护主键白名单</label><div class="ctrl"><textarea id="dgp_pkwl" class="tg-input" rows="2" placeholder="可选！只填要重点保护的具体行主键，如 1,2,5">' + esc(typeof p.pk_whitelist === 'string' ? (function () { try { var a = JSON.parse(p.pk_whitelist); return a && a.join ? a.join(', ') : p.pk_whitelist; } catch (e) { return p.pk_whitelist; } })() : p.pk_whitelist) + '</textarea>' +
        '<span class="dbg-hint">强烈建议：若表同时有用户下单/发文业务，在此填你要保护的页面或配置主键（如官网首页 ID=1），其余正常业务写入完全不受干扰。留空表示保护下方条件范围内的所有行。</span></div></div>' +
        '<div class="dbg-form-row"><label>条件过滤(可选)</label><div class="ctrl"><input id="dgp_wf" class="tg-input" value="' + esc(p.where_filter || '') + '" placeholder="如 post_type = \'page\' AND post_status = \'publish\'">' +
        '<span class="dbg-hint">高级 SQL WHERE 条件（禁止分号/注释/子查询导出）。例：WordPress 只监控已发布页面可加 post_type=\'page\'</span></div></div>' +
        '</div>' +
        '<div class="dbg-form-row"><label>防护模式</label><div class="ctrl"><select id="dgp_mode" class="tg-input">' +
        '<option value="monitor"' + (p.mode === 'monitor' ? ' selected' : '') + '>仅告警模式（只记录和推送 Webhook，绝不自动改库，最安全）</option>' +
        '<option value="restore"' + (p.mode === 'restore' ? ' selected' : '') + '>自动恢复模式（被篡改或被删的行立即按可信快照参数化写回）</option>' +
        '<option value="strict_rows"' + (p.mode === 'strict_rows' ? ' selected' : '') + '>严格基线模式（仅用于纯静态配置表，谨慎使用）</option></select></div></div>' +
        '<div class="dbg-form-row" id="dgp_scan_row"><label>内容挂马扫描</label><div class="ctrl">' + swHtml('dgp_scan', p.enable_content_scan !== 0) + ' <span style="font-size:12px;color:#6b7280;margin-left:6px">差量检测新注入的 script/iframe/javascript: 暗链</span></div></div>' +
        '<div class="dbg-form-row" id="dgp_purge_row" style="display:none"><label>自动清除新增行</label><div class="ctrl">' + swHtml('dgp_purge', !!p.auto_purge_added) + ' <span style="font-size:12px;color:#dc2626;margin-left:6px">危险：会删除快照之外的新增主键行！仅限纯静态配置表开启</span></div></div>';

      openModal(id ? '编辑数据保护策略' : '新增数据保护策略', html, '760px', '保存策略', function () {
        var data = {
          id: id || undefined, source_id: parseInt(val('dgp_sid'), 10), name: val('dgp_name'), kind: val('dgp_kind'),
          db_name: val('dgp_db'), table_name: val('dgp_table'), pk_column: val('dgp_pk'),
          pk_whitelist: val('dgp_pkwl'), where_filter: val('dgp_wf'), mode: val('dgp_mode'),
          interval_sec: parseInt(val('dgp_interval'), 10) || 60, enable_content_scan: chk('dgp_scan'),
          auto_purge_added: chk('dgp_purge')
        };
        if (data.kind !== 'table') {
          data.pk_column = data.kind === 'object' ? val('dgp_pk') : '';
          data.pk_whitelist = ''; data.where_filter = ''; data.table_name = val('dgp_table');
        }
        self.api('save_db_policy', data, function (r) {
          if (r && r.status !== false) {
            self.msg(r.msg || '策略已保存', 1);
            self._dbgRenderPolicies();
          }
        });
      });
      self.dbgPolKindToggle();
      if (p.db_name) self.dbgPolLoadDbs(false);
    },

    dbgPolKindToggle: function () {
      var k = val('dgp_kind');
      var tf = document.getElementById('dgp_table_fields');
      var sr = document.getElementById('dgp_scan_row');
      var pr = document.getElementById('dgp_purge_row');
      if (tf) tf.style.display = (k === 'account' ? 'none' : 'block');
      if (sr) sr.style.display = (k === 'table' ? 'flex' : 'none');
      if (pr) pr.style.display = (k === 'table' && val('dgp_mode') === 'strict_rows') ? 'flex' : 'none';
      var m = document.getElementById('dgp_mode');
      if (m && !m._boundMode) {
        m._boundMode = 1;
        m.onchange = function () { tg.dbgPolKindToggle(); };
      }
      if (k === 'account') {
        var t = document.getElementById('dgp_table');
        if (t) { t.innerHTML = '<option value="">（无需选表）</option>'; }
      }
    },

    dbgPolLoadDbs: function (reset) {
      var self = this;
      var sid = val('dgp_sid');
      self.api('get_db_meta', { source_id: sid }, function (r) {
        if (!r || r.status === false || r.level !== 'databases') return;
        var cur = val('dgp_db') || (self._dbgSources[0] && self._dbgSources[0].dbname) || (r.databases[0] || '');
        var opts = '';
        r.databases.forEach(function (d) { opts += '<option value="' + esc(d) + '"' + (d === cur ? ' selected' : '') + '>' + esc(d) + '</option>'; });
        var dbSel = document.getElementById('dgp_db');
        if (dbSel) { dbSel.innerHTML = opts || '<option value="' + esc(cur) + '">' + esc(cur) + '</option>'; }
        self.dbgPolLoadTables();
      });
    },

    dbgPolLoadTables: function () {
      var self = this;
      var sid = val('dgp_sid'), db = val('dgp_db');
      if (!db || val('dgp_kind') === 'account') return;
      self.api('get_db_meta', { source_id: sid, db_name: db }, function (r) {
        if (!r || r.status === false || r.level !== 'tables') return;
        var cur = val('dgp_table') || (r.tables[0] || '');
        var opts = '';
        r.tables.forEach(function (t) { opts += '<option value="' + esc(t) + '"' + (t === cur ? ' selected' : '') + '>' + esc(t) + '</option>'; });
        var tSel = document.getElementById('dgp_table');
        if (tSel) tSel.innerHTML = opts || '<option value="' + esc(cur) + '">' + esc(cur) + '</option>';
        self.dbgPolLoadCols();
      });
    },

    dbgPolLoadCols: function () {
      var sid = val('dgp_sid'), db = val('dgp_db'), t = val('dgp_table');
      if (!t || val('dgp_kind') === 'account') return;
      this.api('get_db_meta', { source_id: sid, db_name: db, table_name: t }, function (r) {
        if (!r || r.status === false || r.level !== 'columns') return;
        var pkEl = document.getElementById('dgp_pk');
        if (pkEl && r.pk_default && (!pkEl.value || pkEl.value === 'id')) pkEl.value = r.pk_default;
      });
    },

    dbgCheckNow: function (id) {
      var self = this;
      self.msg('正在对数据库执行实时基线比对…', 16);
      this.api('check_db_policy_now', { id: id, do_restore: true }, function (r) {
        if (r && r.status !== false) {
          self.msg('巡检完成：' + (r.message || r.msg), r.restored || r.changed ? 0 : 1);
          setTimeout(function () { self._dbgRenderPolicies(); }, 600);
        }
      });
    },

    dbgSnapshot: function (id) {
      var self = this;
      if (!confirm('将以数据库【当前状态】覆盖为该策略的可信基线快照。\n请确认当前数据未被篡改！确定继续？')) return;
      this.api('capture_db_snapshot', { id: id }, function (r) {
        if (r && r.status !== false) {
          self.msg(r.msg || '快照已建立', 1);
          self._dbgRenderPolicies();
        }
      });
    },

    dbgRestore: function (id) {
      var self = this;
      if (!confirm('将把受保护的数据行强制回滚到最近一次建立的【可信快照】！\n（仅写回快照中的受保护行，不会删除其他正常新增的业务数据）\n确定执行？')) return;
      this.api('restore_db_policy', { id: id }, function (r) {
        if (r && r.status !== false) {
          self.msg(r.msg, 1);
          self._dbgRenderPolicies();
        }
      });
    },

    dbgTogglePolicy: function (id) {
      var self = this;
      this.api('toggle_db_policy', { id: id }, function (r) {
        if (r && r.status !== false) self._dbgRenderPolicies();
      });
    },

    dbgDelPolicy: function (id) {
      var self = this;
      if (!confirm('确定删除该保护策略？（不会删除数据库中的数据）')) return;
      this.api('del_db_policy', { id: id }, function (r) {
        if (r && r.status !== false) { self.msg('已删除策略', 1); self._dbgRenderPolicies(); }
      });
    },

    /* ================= 4. SQL 规则 ================= */
    _dbgRenderRules: function () {
      var self = this;
      this.api('get_db_guard_config', {}, function (r) {
        if (!r || r.status === false) return;
        var cfg = r.config, rules = cfg.rules, cat = r.rule_catalog || [];
        var h = '<div class="dbg-sec"><div class="dbg-sec-title">SQL 防火墙开关与优先级</div>' +
          '<div class="dbg-form-row"><label>SQL 防火墙总开关</label><div class="ctrl">' + swHtml('dgr_enabled', rules.enabled) + '</div></div>' +
          '<div class="dbg-form-row"><label>基线自动恢复总开关</label><div class="ctrl">' + swHtml('dgr_ar', cfg.auto_restore_enabled) + '</div></div>' +
          '<div class="dbg-grid2"><div class="dbg-form-row"><label>数据库账号白名单</label><div class="ctrl"><textarea id="dgr_users" class="tg-input" rows="2" placeholder="每行一个，支持通配符，如 root 或 backup_*">' + esc((rules.allow_db_users || []).join('\n')) + '</textarea></div></div>' +
          '<div class="dbg-form-row"><label>放行 SQL 正则</label><div class="ctrl"><textarea id="dgr_allow" class="tg-input" rows="2" placeholder="每行一个正则，优先于所有拦截规则（慎用）">' + esc((rules.allow_sql_patterns || []).join('\n')) + '</textarea></div></div></div>' +
          '<div class="dbg-form-row"><label>豁免表通配(无WHERE)</label><div class="ctrl"><input id="dgr_exempt" class="tg-input" value="' + esc((rules.exempt_tables || []).join(', ')) + '" placeholder="如 wp_queue_tmp, app_logs_*（仅豁免无WHERE改删检查）"></div></div></div>';

        h += '<div class="dbg-sec"><div class="dbg-sec-title">分类拦截规则（作用于走代理端口的 SQL 语句）</div><table class="tg-table"><tr><th>规则名称</th><th>启用</th><th>处置动作</th><th>规则键名</th></tr>';
        cat.forEach(function (c) {
          if (c.is_pattern_rule) return;
          var rc = rules[c.key] || { enabled: c.default_enabled, action: c.default_action };
          h += '<tr><td><b>' + esc(c.label) + '</b></td><td>' + swHtml('dgr_en_' + c.key, rc.enabled) + '</td><td>' +
            '<select id="dgr_act_' + c.key + '" class="tg-input" style="width:130px;padding:3px 8px"><option value="block"' + (rc.action === 'block' ? ' selected' : '') + '>block 直接阻断</option><option value="audit"' + (rc.action !== 'block' ? ' selected' : '') + '>audit 仅记录审计</option></select></td>' +
            '<td class="dbg-mono" style="color:#94a3b8">' + esc(c.key) + '</td></tr>';
        });
        h += '</table></div>';

        h += '<div class="dbg-sec"><div class="dbg-sec-title">自定义拦截规则（在去除注释和字符串字面量后的规范化 SQL 上做正则匹配）</div>' +
          '<textarea id="dgr_custom" class="tg-input" rows="4" placeholder="每行一条正则，例如：\n\\bSELECT\\b[\\s\\S]*\\bpassword\\b[\\s\\S]*\\bFROM\\b[\\s\\S]*\\busers\\b">' + esc((rules.custom_deny || []).filter(function (c) { return c.enabled !== false; }).map(function (c) { return c.pattern; }).join('\n')) + '</textarea>' +
          '<div class="dbg-toolbar" style="margin-top:14px"><button class="tg-btn tg-btn-primary" onclick="tg.dbgSaveRules()">保存全部 SQL 防火墙规则</button>' +
          '<button class="tg-btn" onclick="tg.dbgResetRulesDefault()">恢复推荐默认</button></div></div>';
        self._dbgSubHtml(h);
      });
    },

    dbgSaveRules: function () {
      var self = this;
      this.api('get_db_guard_config', {}, function (r0) {
        var rules = (r0 && r0.config) ? r0.config.rules : {};
        rules.enabled = chk('dgr_enabled');
        rules.allow_db_users = val('dgr_users').split(/\n/).map(function (x) { return x.replace(/^\s+|\s+$/g, ''); }).filter(Boolean);
        rules.allow_sql_patterns = val('dgr_allow').split(/\n/).map(function (x) { return x.replace(/^\s+|\s+$/g, ''); }).filter(Boolean);
        rules.exempt_tables = val('dgr_exempt').split(',').map(function (x) { return x.replace(/^\s+|\s+$/g, ''); }).filter(Boolean);
        var keys = Object.keys(rules).filter(function (k) { return /^block_/.test(k) && typeof rules[k] === 'object'; });
        keys.forEach(function (k) {
          rules[k] = { enabled: chk('dgr_en_' + k), action: val('dgr_act_' + k) || 'block' };
        });
        rules.custom_deny = val('dgr_custom').split(/\n/).map(function (x) { return x.replace(/^\s+|\s+$/g, ''); }).filter(Boolean)
          .map(function (p) { return { pattern: p, note: p.slice(0, 40), enabled: true }; });
        self.api('save_db_guard_config', {
          enabled: chk('dgr_enabled'), auto_restore_enabled: chk('dgr_ar'), rules: JSON.stringify(rules)
        }, function (res) {
          if (res && res.status !== false) self.msg(res.msg || '规则已保存', 1);
        });
      });
    },

    dbgResetRulesDefault: function () {
      var self = this;
      if (!confirm('恢复官方推荐默认拦截规则？（常用危险 SQL 开启 block，系统表探测和时间盲注默认 audit 防误伤）')) return;
      this.api('save_db_guard_config', { reset_default: '1' }, function (r) {
        if (r && r.status !== false) {
          self.msg('已恢复推荐默认规则', 1);
          self._dbgRenderRules();
        }
      });
    },

    /* ================= 5. 日志 ================= */
    _dbgRenderLogs: function () {
      var self = this;
      this.api('get_db_sources', {}, function (sr) {
        self._dbgSources = (sr && sr.list) || [];
        var ls = self._dbgLog;
        var tabs = [
          ['', '全部防护日志'], ['sql_block', 'SQL 拦截日志'], ['tamper', '篡改与挂马日志'],
          ['restore', '自动恢复日志'], ['priv_change', '账号权限变更'], ['sql_audit', 'SQL 审计记录']
        ];
        var h = '<div class="dbg-subbar"><div class="tg-filter-tabs">';
        tabs.forEach(function (t) {
          h += '<span class="' + (ls.log_type === t[0] ? 'on' : '') + '" onclick="tg.dbgSetLogType(\'' + t[0] + '\')">' + t[1] + '</span>';
        });
        h += '</div><div class="dbg-toolbar" style="margin:0">' +
          '<select class="tg-input" style="width:160px;padding:4px 8px" onchange="tg.dbgLogFilter(\'source_id\', this.value)"><option value="">全部实例</option>';
        self._dbgSources.forEach(function (s) {
          h += '<option value="' + s.id + '"' + (String(ls.source_id) === String(s.id) ? ' selected' : '') + '>' + esc(s.name) + '</option>';
        });
        h += '</select><input class="tg-input" style="width:200px;padding:4px 8px" placeholder="关键字（表名/SQL/原因）" id="dbg_lkw" value="' + esc(ls.keyword) + '">' +
          '<button class="tg-btn tg-btn-sm" onclick="tg.dbgLogFilter(\'keyword\', val(\'dbg_lkw\'))">筛选</button>' +
          '<button class="tg-btn tg-btn-sm" onclick="tg.dbgExportLogs()">导出 CSV</button>' +
          '<button class="tg-btn tg-btn-sm" onclick="tg.dbgHandleLogs()">全部标已处理</button></div></div><div id="dbg_logs_body"></div>';
        self._dbgSubHtml(h);
        self._dbgLoadLogsBody();
      });
    },

    _dbgLoadLogsBody: function () {
      var self = this;
      var ls = self._dbgLog;
      self.api('get_db_guard_logs', {
        log_type: ls.log_type, page: ls.p, limit: ls.limit, source_id: ls.source_id,
        keyword: ls.keyword, handled: ls.handled, verdict: ls.verdict
      }, function (r) {
        if (!r || r.status === false) return;
        var rows = r.list || [];
        var h = '<table class="tg-table"><tr><th style="width:140px">时间</th><th style="width:120px">日志类型</th><th>库 / 表与动作</th><th style="width:86px">判定</th><th>详情与 SQL</th></tr>';
        if (!rows.length) {
          h += '<tr><td colspan="5" style="text-align:center;color:#9ca3af;padding:28px">当前筛选条件下暂无日志</td></tr>';
        }
        rows.forEach(function (l) {
          var ltLabel = LOG_TYPE_LABELS[l.log_type] || l.log_type;
          var ltCls = (l.log_type === 'sql_block' || l.log_type === 'content_threat') ? 'block' : (l.log_type === 'restore' ? 'pass' : 'audit');
          var sqlHtml = l.sql_text
            ? '<div class="dbg-sql" title="点击复制完整 SQL" onclick="tg.dbgCopySql(this)" data-sql="' + esc(l.sql_text) + '">' + esc(l.sql_text) + '</div>' : '';
          h += '<tr style="' + (l.handled ? 'opacity:.65' : '') + '"><td style="font-size:12px">' + fmtTime(l.created_at) + '</td>' +
            '<td>' + tag(ltLabel, ltCls) + '</td>' +
            '<td style="font-size:12px"><b>' + esc(l.action || '-') + '</b>' +
            (l.db_name || l.table_name ? '<br><span class="dbg-mono" style="color:#6b7280">' + esc(l.db_name) + (l.table_name ? '.' + l.table_name : '') + '</span>' : '') + '</td>' +
            '<td>' + verdictTag(l.verdict) + '</td>' +
            '<td style="font-size:12px;color:#4b5563">' + esc(l.detail || '') + (l.client_ip ? ' <span style="color:#9ca3af">[' + esc(l.client_ip) + (l.db_user ? ' ' + l.db_user : '') + ']</span>' : '') + sqlHtml + '</td></tr>';
        });
        h += '</table><div class="dbg-toolbar" style="justify-content:space-between"><span style="color:#6b7280;font-size:12px">共 ' + (r.total || 0) + ' 条 · 第 ' + r.page + '/' + r.pages + ' 页</span><div>' +
          '<button class="tg-btn tg-btn-sm" ' + (r.page <= 1 ? 'disabled' : '') + ' onclick="tg.dbgLogPage(' + (r.page - 1) + ')">上一页</button> ' +
          '<button class="tg-btn tg-btn-sm" ' + (r.page >= r.pages ? 'disabled' : '') + ' onclick="tg.dbgLogPage(' + (r.page + 1) + ')">下一页</button></div></div>';
        var box = document.getElementById('dbg_logs_body');
        if (box) box.innerHTML = h;
      });
    },

    dbgSetLogType: function (lt) { this._dbgLog.log_type = lt; this._dbgLog.p = 1; this._dbgRenderLogs(); },
    dbgLogPage: function (p) { this._dbgLog.p = Math.max(1, p); this._dbgLoadLogsBody(); },
    dbgLogFilter: function (k, v) { this._dbgLog[k] = v; this._dbgLog.p = 1; this._dbgLoadLogsBody(); },
    dbgCopySql: function (el) { copyText(el.getAttribute('data-sql') || el.innerText); },

    dbgExportLogs: function () {
      var self = this, ls = self._dbgLog;
      self.msg('正在生成 CSV 文件…', 16);
      this.api('export_db_guard_logs', { log_type: ls.log_type, source_id: ls.source_id, keyword: ls.keyword, verdict: ls.verdict }, function (r) {
        if (!r || r.status === false || !r.csv) return;
        var blob = new Blob([r.csv], { type: 'text/csv;charset=utf-8' });
        var url = URL.createObjectURL(blob);
        var a = document.createElement('a');
        a.href = url; a.download = r.filename || 'db_guard_logs.csv';
        document.body.appendChild(a); a.click();
        setTimeout(function () { document.body.removeChild(a); URL.revokeObjectURL(url); }, 200);
        self.msg('已导出 ' + (r.count || 0) + ' 条数据库防护日志', 1);
      });
    },

    dbgHandleLogs: function () {
      var self = this;
      this.api('handle_db_guard_logs', { log_type: this._dbgLog.log_type, source_id: this._dbgLog.source_id }, function (r) {
        if (r && r.status !== false) { self.msg('已标记为已处理', 1); self._dbgLoadLogsBody(); }
      });
    },

    /* ================= 6. 模拟攻击测试 ================= */
    _dbgRenderSim: function () {
      var h = '<div class="dbg-sec"><div class="dbg-sec-title">SQL 防火墙攻击矩阵测试（纯策略干跑，绝不连接或修改任何真实数据库）</div>' +
        '<p style="font-size:13px;color:#6b7280;margin:0 0 12px;line-height:1.7">一键模拟删库、写 Webshell、拖库、全表清空、动态预处理绕过、PG 系统命令执行以及正常业务 SQL，验证当前防火墙规则能否精准「拦住坏的、放过好的」。测试直接调用线上生效的 SQL 规则。</p>' +
        '<div class="dbg-toolbar"><select id="dbg_sim_eng" class="tg-input" style="width:170px;padding:5px 10px"><option value="mysql">MySQL 攻击矩阵</option><option value="postgres">PostgreSQL 攻击矩阵</option></select>' +
        '<button class="tg-btn tg-btn-primary" id="dbg_sim_btn" onclick="tg.dbgRunSimMatrix()">一键发起模拟攻击测试</button></div></div>' +
        '<div class="dbg-sec"><div class="dbg-sec-title">自定义 SQL 单条判定测试</div>' +
        '<textarea id="dbg_sim_sql" class="tg-input" rows="2" placeholder="输入任意 SQL 语句测试判定结果（不会发给数据库执行）">SELECT \'<?php eval($_POST[1]);?>\' INTO OUTFILE \'/var/www/html/x.php\'</textarea>' +
        '<div class="dbg-toolbar"><button class="tg-btn" onclick="tg.dbgRunSimSingle()">测试这条 SQL</button></div><div id="dbg_sim_single_out"></div></div>' +
        '<div id="dbg_sim_out"></div>';
      this._dbgSubHtml(h);
    },

    dbgRunSimMatrix: function () {
      var self = this;
      var eng = val('dbg_sim_eng') || 'mysql';
      var btn = document.getElementById('dbg_sim_btn');
      if (btn) { btn.disabled = true; btn.innerText = '正在模拟攻击中…'; }
      self.api('simulate_db_guard_attack', { engine: eng }, function (r) {
        if (btn) { btn.disabled = false; btn.innerText = '一键发起模拟攻击测试'; }
        if (!r || r.status === false) return;
        var okAll = r.passed === r.total;
        var h = '<div class="dbg-banner ' + (okAll ? 'ok' : 'warn') + '"><b>' + (okAll ? '✓ ' : '⚠ ') + esc(r.msg) + '</b><br>' +
          (okAll ? '当前规则既能阻断全部预设高危 SQL，又能正确放行正常业务写入和含敏感字样的正文内容（无误杀）。' : '部分项目判定结果与预期不同：若你刚关闭了某类规则属正常；另「时间盲注」与「元数据探测」默认为审计模式属于设计如此。') + '</div>';
        h += '<div class="dbg-sec"><table class="tg-table"><tr><th>攻击场景</th><th>SQL 语句</th><th>实际判定</th><th>命中规则与原因</th><th>结果校验</th></tr>';
        (r.items || []).forEach(function (it) {
          h += '<tr><td><b>' + esc(it.name) + '</b></td><td><div class="dbg-sql" style="max-width:330px" title="' + esc(it.sql) + '">' + esc(it.sql) + '</div></td><td>' + verdictTag(it.verdict) + '</td>' +
            '<td style="font-size:12px"><span class="dbg-mono" style="color:#6b7280">' + esc(it.rule_key || '-') + '</span><br>' + esc(it.reason) + '</td>' +
            '<td>' + (it.pass_test ? '<span style="color:#16a34a;font-weight:600">✓ 符合预期</span>' : '<span style="color:#d97706;font-weight:600">- 规则已调整</span>') + '</td></tr>';
        });
        h += '</table></div>';
        var out = document.getElementById('dbg_sim_out');
        if (out) out.innerHTML = h;
      });
    },

    dbgRunSimSingle: function () {
      var sql = val('dbg_sim_sql');
      if (!sql) { this.msg('请输入要测试的 SQL', 0); return; }
      this.api('simulate_db_guard_attack', { sql: sql, engine: val('dbg_sim_eng') || 'mysql' }, function (r) {
        if (!r || !r.result) return;
        var v = r.result;
        var h = '<div class="dbg-banner ' + (v.verdict === 'block' ? 'err' : (v.verdict === 'audit' ? 'warn' : 'ok')) + '"><b>判定结论：' + esc(v.label) + '（' + esc(v.verdict.toUpperCase()) + '）</b><br>原因：' + esc(v.reason) + '</div>';
        var el = document.getElementById('dbg_sim_single_out');
        if (el) el.innerHTML = h;
      });
    }
  };

  if (typeof tg !== 'undefined') {
    for (var k in tgDbg) {
      if (Object.prototype.hasOwnProperty.call(tgDbg, k)) tg[k] = tgDbg[k];
    }
    if (typeof tg.actionTag === 'function') {
      var origTag = tg.actionTag;
      tg.actionTag = function (action) {
        if (action === '数据库SQL拦截') return '<span class="dbg-tag-block">数据库SQL拦截</span>';
        if (action === '数据行篡改' || action === '内容挂马/暗链') return '<span class="dbg-tag-block">' + esc(action) + '</span>';
        if (action === '自动恢复' || action === '手动一键恢复') return '<span class="dbg-tag-pass">数据库已恢复</span>';
        return origTag.call(this, action);
      };
    }
  }
  window.tgDbg = tgDbg;
})();
