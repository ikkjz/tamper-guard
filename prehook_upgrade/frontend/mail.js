/*
 * Tamper Guard 邮件通知前端片段（原生 ES5，沿用面板 .tg-* 组件与 #20a53a 主色）
 * 集成：index.html 添加菜单 <p data-tab="mail" onclick="tg.tab('mail')">邮件通知</p>，
 * 并在 main.js 之后引入 /tamper_guard/static/css/mail.css 与 /tamper_guard/static/js/mail.js。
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
  function val(id) {
    var el = document.getElementById(id);
    return el ? el.value : '';
  }
  function checked(id) {
    var el = document.getElementById(id);
    return !!(el && el.checked);
  }
  function setVal(id, v) {
    var el = document.getElementById(id);
    if (el) el.value = v == null ? '' : v;
  }
  function setChecked(id, v) {
    var el = document.getElementById(id);
    if (el) el.checked = !!v;
  }

  var tgMail = {
    _mailState: { status: '', keyword: '', page: 1, size: 20 },
    _mailCfg: null,
    _mailPresets: [],

    render_mail: function () {
      var self = this;
      this.api('get_mail_config', {}, function (r) {
        if (!r || r.status === false) {
          self._mailMount('<div class="ml-banner err">加载邮件通知配置失败：' + esc((r && r.msg) || '未知错误') + '</div>');
          return;
        }
        self._mailCfg = r.config || {};
        self._mailPresets = r.presets || [];
        self._mailMount(self._mailFrame(r));
        self.mailLoadLogs();
      });
    },

    _mailMount: function (html) {
      var el = document.getElementById('tg_body');
      if (el) el.innerHTML = html;
      else if (typeof $ !== 'undefined') $('#tg_body').html(html);
    },

    _mailFrame: function (r) {
      var c = r.config || {}, st = r.stats || {};
      var presets = '<option value="">自定义 SMTP 服务器…</option>';
      (r.presets || []).forEach(function (p, i) {
        presets += '<option value="' + i + '">' + esc(p.name) + '（' + esc(p.host) + ':' + p.port + '）</option>';
      });
      var h = '<div class="ml-wrap">' +
        '<div class="ml-banner ' + (c.mail_enabled ? 'ok' : 'info') + '">' +
          '<b>' + (c.mail_enabled ? '✓ 邮件提醒已启用' : '○ 邮件提醒未启用') + '</b>' +
          '<div>网站文件被篡改、前置拦截拒绝非法写入、MySQL/PostgreSQL 高危 SQL 被拦截或核心数据基线被恢复时，自动发送邮件到你指定的邮箱。' +
          '共用原插件告警通道，无需重复配置；发送记录：成功 ' + esc(st.ok || 0) + ' 条 / 失败 ' + esc(st.failed || 0) + ' 条。</div></div>' +

        '<div class="ml-sec"><div class="ml-sec-title">SMTP 服务器配置</div>' +
        '<div class="ml-form-row"><label>一键预设</label><div><select id="ml_preset" class="tg-input" onchange="tg.mailApplyPreset()">' + presets + '</select>' +
          '<span class="ml-hint">选择常见邮箱后会自动填入服务器与端口，再填账号与授权码即可</span></div></div>' +
        '<div class="ml-form-row"><label>启用邮件提醒</label><div><label class="ml-switch"><input type="checkbox" id="ml_enabled" ' + (c.mail_enabled ? 'checked' : '') + '> 开启（关闭后仅保留面板与 Webhook 告警）</label></div></div>' +
        '<div class="ml-grid">' +
          '<div class="ml-form-row"><label>SMTP 服务器</label><input id="ml_host" class="tg-input" placeholder="如 smtp.qq.com" value="' + esc(c.mail_host) + '"></div>' +
          '<div class="ml-form-row"><label>端口</label><input id="ml_port" class="tg-input" type="number" min="1" max="65535" value="' + esc(c.mail_port) + '"></div>' +
          '<div class="ml-form-row"><label>加密方式</label><select id="ml_security" class="tg-input">' +
            '<option value="ssl"' + (c.mail_security === 'ssl' ? ' selected' : '') + '>SSL/TLS（465 推荐）</option>' +
            '<option value="starttls"' + (c.mail_security === 'starttls' ? ' selected' : '') + '>STARTTLS（587）</option>' +
            '<option value="none"' + (c.mail_security === 'none' ? ' selected' : '') + '>无加密（本机 25）</option></select></div>' +
          '<div class="ml-form-row"><label>发件人邮箱</label><input id="ml_from" class="tg-input" placeholder="留空则使用 SMTP 账号" value="' + esc(c.mail_from) + '"></div>' +
          '<div class="ml-form-row"><label>SMTP 账号</label><input id="ml_user" class="tg-input" placeholder="完整邮箱地址" value="' + esc(c.mail_user) + '"></div>' +
          '<div class="ml-form-row"><label>SMTP 密码 / 授权码</label><input id="ml_password" class="tg-input" type="password" autocomplete="new-password" placeholder="' + (c.has_password ? '已保存，留空表示不修改' : '填写授权码或客户端专用密码') + '"></div>' +
        '</div>' +
        '<div class="ml-form-row"><label>已保存密码</label><div>' +
          (c.has_password ? '<span class="ml-tag ok">已加密保存</span> <label class="ml-inline"><input type="checkbox" id="ml_clear_pwd"> 清除已保存密码</label>'
                          : '<span class="ml-tag warn">未设置</span>') +
          '<span class="ml-hint">密码使用本机机器密钥加密后存 config.json，接口与日志绝不返回明文或密文</span></div></div>' +
        '</div>' +

        '<div class="ml-sec"><div class="ml-sec-title">收件人与推送策略</div>' +
        '<div class="ml-grid">' +
          '<div class="ml-form-row"><label>收件人（必填）</label><input id="ml_to" class="tg-input" placeholder="admin@example.com, ops@example.com" value="' + esc(c.mail_to) + '"></div>' +
          '<div class="ml-form-row"><label>抄送（选填）</label><input id="ml_cc" class="tg-input" placeholder="多个邮箱用逗号分隔" value="' + esc(c.mail_cc) + '"></div>' +
          '<div class="ml-form-row"><label>标题前缀</label><input id="ml_prefix" class="tg-input" value="' + esc(c.mail_subject_prefix) + '"></div>' +
          '<div class="ml-form-row"><label>最低告警级别</label><select id="ml_level" class="tg-input">' +
            '<option value="low"' + (c.mail_min_level === 'low' ? ' selected' : '') + '>全部（含低危）</option>' +
            '<option value="medium"' + (c.mail_min_level === 'medium' ? ' selected' : '') + '>中危及以上（推荐）</option>' +
            '<option value="high"' + (c.mail_min_level === 'high' ? ' selected' : '') + '>仅高危（篡改确认/拦截）</option></select></div>' +
          '<div class="ml-form-row"><label>最小发送间隔（秒）</label><input id="ml_interval" class="tg-input" type="number" min="0" max="86400" value="' + esc(c.mail_min_interval) + '"><span class="ml-hint">批量篡改时防刷屏，0 为不限制</span></div>' +
          '<div class="ml-form-row"><label>超时（秒）</label><input id="ml_timeout" class="tg-input" type="number" min="2" max="30" value="' + esc(c.mail_timeout) + '"></div>' +
        '</div>' +
        '<div class="ml-form-row"><label>证书校验</label><div><label class="ml-switch"><input type="checkbox" id="ml_verify" ' + (c.mail_verify_tls ? 'checked' : '') + '> 验证 TLS 证书（自签证书或内网 MTA 可关闭）</label></div></div>' +
        '<div class="ml-toolbar"><button class="tg-btn tg-btn-primary" onclick="tg.mailSave()">保存设置</button>' +
          '<button class="tg-btn" onclick="tg.mailTest()">发送测试邮件</button>' +
          '<span class="ml-hint">QQ/163 邮箱需在网页版开启 SMTP，并使用「授权码」而不是登录密码</span></div>' +
        '</div>' +

        '<div class="ml-sec"><div class="ml-sec-title">邮件发送记录</div>' +
          '<div class="ml-toolbar"><select id="ml_log_status" class="tg-input" style="width:130px;padding:5px 10px" onchange="tg.mailLoadLogs(1)">' +
            '<option value="">全部状态</option><option value="ok">发送成功</option><option value="failed">发送失败</option><option value="test">测试邮件</option></select>' +
            '<input id="ml_log_kw" class="tg-input" style="width:220px;padding:5px 10px" placeholder="搜索路径 / 动作 / 错误" onkeydown="if(event.keyCode==13)tg.mailLoadLogs(1)">' +
            '<button class="tg-btn" onclick="tg.mailLoadLogs(1)">查询</button>' +
            '<button class="tg-btn" onclick="tg.mailClearLogs()">清空记录</button></div>' +
          '<div id="ml_logs"></div></div>' +
        '</div>';
      return h;
    },

    mailApplyPreset: function () {
      var i = val('ml_preset');
      if (i === '' || !this._mailPresets[i]) return;
      var p = this._mailPresets[i];
      setVal('ml_host', p.host);
      setVal('ml_port', p.port);
      setVal('ml_security', p.security);
      if (this.msg) this.msg('已填入 ' + p.name + ' 配置：' + p.note, 1);
    },

    _mailCollect: function () {
      return {
        mail_enabled: checked('ml_enabled'),
        mail_host: val('ml_host'),
        mail_port: val('ml_port'),
        mail_security: val('ml_security'),
        mail_user: val('ml_user'),
        mail_from: val('ml_from'),
        mail_to: val('ml_to'),
        mail_cc: val('ml_cc'),
        mail_subject_prefix: val('ml_prefix'),
        mail_min_level: val('ml_level'),
        mail_min_interval: val('ml_interval'),
        mail_timeout: val('ml_timeout'),
        mail_verify_tls: checked('ml_verify'),
        mail_password: val('ml_password'),
        clear_password: checked('ml_clear_pwd')
      };
    },

    mailSave: function () {
      var self = this;
      var data = this._mailCollect();
      this.api('save_mail_config', data, function (r) {
        if (!r || r.status === false) { if (self.msg) self.msg((r && r.msg) || '保存失败', 0); return; }
        setVal('ml_password', '');
        var cp = document.getElementById('ml_clear_pwd');
        if (cp) cp.checked = false;
        if (self.msg) self.msg(r.msg, 1);
        self.render_mail();
      });
    },

    mailTest: function () {
      var self = this;
      var data = this._mailCollect();
      var btn = document.querySelector('button[onclick="tg.mailTest()"]');
      if (btn) { btn.disabled = true; btn.innerText = '正在发送…'; }
      this.api('test_mail_notify', data, function (r) {
        if (btn) { btn.disabled = false; btn.innerText = '发送测试邮件'; }
        if (self.msg) self.msg((r && r.msg) || '测试完成', r && r.status !== false ? 1 : 0);
        self.mailLoadLogs();
      });
    },

    mailLoadLogs: function (page) {
      var self = this;
      if (page) this._mailState.page = page;
      this.api('get_mail_logs', {
        status: val('ml_log_status'), keyword: val('ml_log_kw'),
        page: this._mailState.page, size: this._mailState.size
      }, function (r) {
        if (!r || r.status === false) return;
        var logs = r.logs || [], total = r.total || 0, page = r.page || 1, size = r.size || 20;
        var pages = Math.max(1, Math.ceil(total / size));
        var h = '<div style="font-size:12px;color:#6b7280;margin-bottom:8px">共 ' + total + ' 条记录</div>';
        if (!logs.length) {
          h += '<div class="ml-empty">暂无发送记录。保存配置后点「发送测试邮件」验证邮箱能否正常收信。</div>';
        } else {
          h += '<table class="tg-table"><tr><th>时间</th><th>级别</th><th>动作</th><th>路径</th><th>收件人</th><th>状态</th><th>说明 / 错误</th></tr>';
          logs.forEach(function (it) {
            h += '<tr><td>' + esc(fmtTime(it.ts)) + '</td><td>' + esc(it.level || '-') + '</td><td>' + esc(it.action || '-') + '</td>' +
              '<td style="max-width:220px;word-break:break-all">' + esc(it.path || '-') + '</td>' +
              '<td style="max-width:170px;word-break:break-all">' + esc(it.recipients || '-') + '</td>' +
              '<td>' + (it.status === 'ok' ? '<span class="ml-tag ok">成功</span>' : '<span class="ml-tag err">失败</span>') + '</td>' +
              '<td style="max-width:260px;word-break:break-all;color:' + (it.status === 'ok' ? '#16a34a' : '#dc2626') + '">' +
              esc(it.status === 'ok' ? '已投递' : (it.error || '-')) + '</td></tr>';
          });
          h += '</table>';
          h += '<div class="ml-pager"><button class="tg-btn tg-btn-sm" ' + (page <= 1 ? 'disabled' : '') + ' onclick="tg.mailLoadLogs(' + (page - 1) + ')">上一页</button>' +
            ' <span>' + page + ' / ' + pages + '</span> ' +
            '<button class="tg-btn tg-btn-sm" ' + (page >= pages ? 'disabled' : '') + ' onclick="tg.mailLoadLogs(' + (page + 1) + ')">下一页</button></div>';
        }
        var box = document.getElementById('ml_logs');
        if (box) box.innerHTML = h;
      });
    },

    mailClearLogs: function () {
      var self = this;
      this.api('clear_mail_logs', {}, function (r) {
        if (self.msg) self.msg((r && r.msg) || '已清空', r && r.status !== false ? 1 : 0);
        self.mailLoadLogs(1);
      });
    }
  };

  if (typeof tg !== 'undefined') {
    for (var k in tgMail) {
      if (Object.prototype.hasOwnProperty.call(tgMail, k)) tg[k] = tgMail[k];
    }
  }
  window.tgMail = tgMail;
})();
