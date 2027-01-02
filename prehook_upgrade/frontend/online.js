/*
 * Tamper Guard 在线更新与补丁中心前端片段（原生 ES5，沿用宝塔 .tg-* 与 #20a53a 主色）
 * 首次使用强制弹出隐私协议，未同意前拦截其余面板 API 请求。
 * 集成：index.html 菜单加 <p data-tab="online" onclick="tg.tab('online')">在线更新与补丁</p>，
 * 并在 main.js 之后引入 /tamper_guard/static/css/online.css 与 /tamper_guard/static/js/online.js。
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
  function val(id) { var e = document.getElementById(id); return e ? e.value : ''; }
  function checked(id) { var e = document.getElementById(id); return !!(e && e.checked); }
  function setVal(id, v) { var e = document.getElementById(id); if (e) e.value = v == null ? '' : v; }

  var tgOnline = {
    _onSub: 'update',
    _onState: { accepted: false, privacy: null, config: null, stats: null, version: '' },
    _patches: [],
    _updateInfo: null,
    _logType: 'patch',
    _logPage: 1,

    /* ============ 首次使用隐私协议门禁 ============ */
    installPrivacyGate: function () {
      if (typeof tg === 'undefined') return;
      if (tg._privacyGateInstalled) return;
      tg._privacyGateInstalled = true;
      var origApi = tg.api;
      var self = this;
      var pending = [];
      tg.api = function (method, args, cb) {
        if (method === 'get_privacy_state' || method === 'accept_privacy' ||
            self._onState.accepted === true) {
          return origApi.call(this, method, args, cb);
        }
        if (self._onState.privacy === null) {
          // 协议状态尚未返回，先排队，避免抢先发出任何业务请求
          pending.push({ method: method, args: args, cb: cb, ctx: this });
          return;
        }
        pending.push({ method: method, args: args, cb: cb, ctx: this });
        self.showPrivacyModal(true);
        return;
      };
      function flush() {
        var q = pending.splice(0, pending.length);
        q.forEach(function (it) { origApi.call(it.ctx, it.method, it.args, it.cb); });
      }
      this._privacyFlush = flush;
      origApi.call(tg, 'get_privacy_state', {}, function (r) {
        if (!r || !r.privacy) {
          self._onState.accepted = true; // 后端异常时不锁死面板
          flush();
          return;
        }
        self._onState.privacy = r.privacy;
        self._onState.accepted = !!r.privacy.accepted;
        if (!self._onState.accepted) {
          self.showPrivacyModal(true);
        } else {
          flush();
        }
      });
    },

    showPrivacyModal: function (mandatory) {
      var self = this;
      var p = this._onState.privacy || {};
      var old = document.getElementById('tg_privacy_modal');
      if (old && old.parentNode) old.parentNode.removeChild(old);
      var wrap = document.createElement('div');
      wrap.id = 'tg_privacy_modal';
      wrap.className = 'on-privacy-mask';
      wrap.innerHTML = '<div class="on-privacy-box">' +
        '<div class="on-privacy-head"><b>' + esc(p.title || 'Tamper Guard 隐私与使用协议') +
        '</b>' + (mandatory ? '<span class="on-privacy-req">首次使用需确认</span>' : '') + '</div>' +
        '<div class="on-privacy-body">' + esc(p.text || '').replace(/\n/g, '<br>') + '</div>' +
        '<div class="on-privacy-foot">' +
        (mandatory ? '<span class="on-privacy-tip">请先阅读并同意协议后继续使用面板</span>' : '') +
        (mandatory ? '' : '<button class="tg-btn" id="on_privacy_close">关闭</button>') +
        '<button class="tg-btn tg-btn-primary" id="on_privacy_ok">我已阅读并同意</button></div></div>';
      document.body.appendChild(wrap);
      document.getElementById('on_privacy_ok').onclick = function () {
        var btn = this;
        btn.disabled = true;
        btn.innerText = '提交中…';
        tg.api('accept_privacy', { version: p.version || '1.0' }, function (r) {
          if (!r || r.status === false) {
            btn.disabled = false; btn.innerText = '我已阅读并同意';
            if (tg.msg) tg.msg((r && r.msg) || '提交失败', 0);
            return;
          }
          self._onState.privacy = r.privacy || p;
          self._onState.accepted = true;
          if (wrap.parentNode) wrap.parentNode.removeChild(wrap);
          if (self._privacyFlush) self._privacyFlush();
          if (tg.msg) tg.msg('已同意隐私协议 v' + (p.version || '1.0'), 1);
          if (tg.cur) tg.tab(tg.cur);
        });
      };
      var cb = document.getElementById('on_privacy_close');
      if (cb) cb.onclick = function () { if (wrap.parentNode) wrap.parentNode.removeChild(wrap); };
    },

    /* ============ 在线中心主页面 ============ */
    render_online: function () {
      var self = this;
      tg.api('get_online_config', {}, function (r) {
        if (!r || r.status === false) {
          self._onMount('<div class="on-banner err">加载在线中心配置失败：' + esc((r && r.msg) || '未知错误') + '</div>');
          return;
        }
        self._onState.config = r.config || {};
        self._onState.stats = r.stats || {};
        self._onState.version = r.local_version || '';
        self._onState.privacy = r.privacy || self._onState.privacy;
        self._onState.accepted = !!(r.privacy && r.privacy.accepted);
        self._onMount(self._onFrame(r));
        self._onRenderSub();
      });
    },

    _onMount: function (html) {
      var el = document.getElementById('tg_body');
      if (el) el.innerHTML = html;
      else if (typeof $ !== 'undefined') $('#tg_body').html(html);
    },

    onSub: function (sub) { this._onSub = sub; this.render_online(); },

    _onFrame: function (r) {
      var c = r.config || {}, st = r.stats || {}, p = r.privacy || {};
      var h = '<div class="on-wrap">' +
        '<div class="on-banner ' + (c.online_enabled ? 'ok' : 'info') + '">' +
          '<b>' + (c.online_enabled ? '● 在线功能已启用' : '○ 在线功能已关闭') +
          '　<span class="on-ver">本地版本 v' + esc(r.local_version || '-') + '</span></b>' +
          '<div>可从 GitHub 指定目录拉取补丁预检/应用/回滚，也可一键检查并升级插件；所有在线操作前均会自动备份。' +
          '隐私协议：' + (p.accepted ? '<span style="color:#15803d">已同意 v' + esc(p.accepted_version || p.version) + '</span>' : '<span style="color:#b91c1c">未同意</span>') +
          '　<button class="tg-btn tg-btn-sm" onclick="tg.showPrivacyModal(false)">查看隐私协议</button></div></div>' +

        '<div class="on-tabs">' +
          '<span class="' + (this._onSub === 'update' ? 'on' : '') + '" onclick="tg.onSub(\'update\')">在线更新</span>' +
          '<span class="' + (this._onSub === 'patches' ? 'on' : '') + '" onclick="tg.onSub(\'patches\')">GitHub 补丁中心</span>' +
          '<span class="' + (this._onSub === 'logs' ? 'on' : '') + '" onclick="tg.onSub(\'logs\')">操作日志</span></div>' +
        '<div id="on_sub"></div></div>';
      return h;
    },

    _onSubHtml: function (html) {
      var el = document.getElementById('on_sub');
      if (el) el.innerHTML = html;
    },

    _onRenderSub: function () {
      if (this._onSub === 'patches') this.onRenderPatches();
      else if (this._onSub === 'logs') this.onLoadLogs(1);
      else this.onRenderUpdate();
    },

    _onConfigHtml: function () {
      var c = this._onState.config || {};
      return '<div class="on-sec"><div class="on-sec-title">GitHub 源与凭据</div>' +
        '<div class="on-form-row"><label>启用在线功能</label><div><label class="on-switch">' +
          '<input type="checkbox" id="on_enabled" ' + (c.online_enabled ? 'checked' : '') + '> 允许检查更新与拉取补丁</label>' +
          '<span class="on-hint">关闭后任何在线请求都不会发出</span></div></div>' +
        '<div class="on-grid">' +
          '<div class="on-form-row"><label>GitHub 仓库</label><input id="on_repo" class="tg-input" value="' + esc(c.online_repo) + '" placeholder="owner/repo"></div>' +
          '<div class="on-form-row"><label>分支 / 标签</label><input id="on_branch" class="tg-input" value="' + esc(c.online_branch) + '" placeholder="main"></div>' +
          '<div class="on-form-row"><label>补丁目录</label><input id="on_pdir" class="tg-input" value="' + esc(c.online_patch_dir) + '" placeholder="prehook_upgrade/patches"><span class="on-hint">仅拉取该目录下 .diff / .patch</span></div>' +
          '<div class="on-form-row"><label>Token（可选）</label><input id="on_token" class="tg-input" type="password" autocomplete="new-password" placeholder="' + (c.has_token ? '已加密保存，留空不修改' : '公开仓库留空即可') + '"></div>' +
        '</div>' +
        '<div class="on-form-row"><label>已保存 Token</label><div>' +
          (c.has_token ? '<span class="on-tag ok">已加密保存</span> <label class="on-inline"><input type="checkbox" id="on_clear_token"> 清除</label>'
                       : '<span class="on-tag warn">未设置</span>') +
          '<span class="on-hint">仅私有仓库需要；经本机机器密钥加密，接口不回传明文或密文</span></div></div>' +
        '<div class="on-toolbar"><button class="tg-btn tg-btn-primary" onclick="tg.onSaveConfig()">保存配置</button></div></div>';
    },

    _onCollectConfig: function () {
      return {
        online_enabled: checked('on_enabled'),
        online_repo: val('on_repo'), online_branch: val('on_branch'),
        online_patch_dir: val('on_pdir'), online_token: val('on_token'),
        clear_token: checked('on_clear_token')
      };
    },

    onSaveConfig: function () {
      var self = this;
      tg.api('save_online_config', this._onCollectConfig(), function (r) {
        if (tg.msg) tg.msg((r && r.msg) || '保存失败', r && r.status !== false ? 1 : 0);
        if (r && r.status !== false) { setVal('on_token', ''); self.render_online(); }
      });
    },

    /* ---- 在线更新 ---- */
    onRenderUpdate: function () {
      var st = this._onState.stats || {};
      var h = this._onConfigHtml() +
        '<div class="on-sec"><div class="on-sec-title">检查与升级</div>' +
        '<div class="on-toolbar"><button class="tg-btn" onclick="tg.onCheckUpdate()">检查最新版本</button>' +
        '<button class="tg-btn tg-btn-primary" onclick="tg.onDoUpdate(false)">一键在线更新</button>' +
        '<button class="tg-btn" onclick="tg.onDoUpdate(true)">更新预检</button>' +
        (st.last_backup ? '<button class="tg-btn" onclick="tg.onRollbackUpdate()">回滚到更新前备份</button>' : '') +
        '</div><div id="on_update_out"></div>' +
        (st.last_backup ? '<div class="on-hint" style="margin-top:8px">最近更新备份：' + esc(st.last_backup) +
          '（' + esc(fmtTime(st.last_backup_at)) + '）</div>' : '') +
        '</div>' +
        this._onCmdHtml();
      this._onSubHtml(h);
      if (this._updateInfo) this._onShowUpdateInfo(this._updateInfo);
    },

    /* ---- 命令行更新指令（与面板共用同一引擎、配置与数据库） ---- */
    _onCmdHtml: function () {
      var c = this._onState.config || {};
      var repo = esc(c.online_repo || 'ikkjz/tamper-guard');
      var branch = esc(c.online_branch || 'main');
      var pluginDir = esc(c.plugin_dir || '/www/server/panel/plugin/tamper_guard');
      var cmds = [
        ['一键更新面板（SSH 执行，自动定位插件目录）',
         'curl -fsSL https://raw.githubusercontent.com/' + repo + '/' + branch + '/update.sh | sudo bash'],
        ['面板内更新指令（等效于上方「一键在线更新」）',
         'python3 ' + pluginDir + '/tg_ctl.py update'],
        ['只检查远端版本 / 列出 GitHub 补丁',
         'python3 ' + pluginDir + '/tg_ctl.py update check --json'],
        ['拉取并应用指定补丁（含 SHA256 校验与自动备份）',
         'python3 ' + pluginDir + '/tg_ctl.py update patch ' + esc(c.online_patch_dir || 'prehook_upgrade/patches') + '/xxx.diff --sha256 <hex>'],
        ['回滚到最近一次更新前备份',
         'python3 ' + pluginDir + '/tg_ctl.py update rollback'],
        ['非交互首次同意隐私协议（自动化脚本用）',
         'python3 ' + pluginDir + '/tg_ctl.py update privacy --accept']
      ];
      var rows = '';
      for (var i = 0; i < cmds.length; i++) {
        rows += '<div class="on-cmd-row"><div class="on-cmd-label">' + cmds[i][0] + '</div>' +
          '<div class="on-cmd-line"><code id="on_cmd_' + i + '">' + cmds[i][1] + '</code>' +
          '<button type="button" class="tg-btn on-cmd-copy" data-cmd="on_cmd_' + i + '" onclick="tg.onCopyCmd(this)">复制</button>' +
          '</div></div>';
      }
      return '<div class="on-sec"><div class="on-sec-title">命令行更新指令</div>' +
        '<div class="on-hint" style="margin:0 0 12px 0">支持 SSH / 宝塔终端 / 定时任务调用，与面板共用同一套更新引擎、加密配置与隐私协议状态；' +
        '执行前自动备份，命令参数详见 <code>update.sh --help</code>。</div>' + rows + '</div>';
    },

    onCopyCmd: function (btn) {
      var el = document.getElementById(btn.getAttribute('data-cmd'));
      var text = el ? el.innerText || el.textContent : '';
      function done() {
        var old = btn.innerText;
        btn.innerText = '已复制';
        setTimeout(function () { btn.innerText = old; }, 1600);
      }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(done, function () { fallback(); });
      } else fallback();
      function fallback() {
        var ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        try { document.execCommand('copy'); done(); } catch (e) {}
        document.body.removeChild(ta);
      }
    },

    onCheckUpdate: function () {
      var self = this;
      var btn = document.querySelector('button[onclick="tg.onCheckUpdate()"]');
      if (btn) { btn.disabled = true; btn.innerText = '检查中…'; }
      tg.api('check_online_update', {}, function (r) {
        if (btn) { btn.disabled = false; btn.innerText = '检查最新版本'; }
        if (!r || r.status === false) { if (tg.msg) tg.msg((r && r.msg) || '检查失败', 0); return; }
        self._updateInfo = r.update || {};
        self._onShowUpdateInfo(self._updateInfo);
      });
    },

    _onShowUpdateInfo: function (u) {
      var el = document.getElementById('on_update_out');
      if (!el) return;
      var h = '<div class="on-banner ' + (u.update_available ? 'info' : 'ok') + '"><b>' +
        (u.update_available ? '发现新版本 / 新提交' : '当前已是最新') + '</b>' +
        '<div>本地版本：v' + esc(u.local_version || '-') + '　远端引用：' + esc(u.ref || '-') +
        '　来源：' + (u.channel === 'release' ? 'GitHub Release' : '分支最新提交') +
        (u.published_at ? '　时间：' + esc(u.published_at) : '') + '</div>' +
        (u.name ? '<div>说明：' + esc(u.name) + '</div>' : '') +
        (u.notes ? '<pre class="on-diff">' + esc(u.notes) + '</pre>' : '') +
        (u.html_url ? '<div><a href="' + esc(u.html_url) + '" target="_blank" rel="noopener">查看远端详情 ↗</a></div>' : '') +
        '</div>';
      el.innerHTML = h;
    },

    onDoUpdate: function (dry) {
      if (!dry && !window.confirm('在线更新会先备份当前插件目录，然后同步 GitHub 源码并重放增量补丁、重启守护。确认继续？')) return;
      var btn = document.querySelector('button[onclick^="tg.onDoUpdate("]');
      if (btn) { btn.disabled = true; }
      tg.api('do_online_update', { dry_run: dry ? '1' : '0' }, function (r) {
        if (btn) btn.disabled = false;
        if (tg.msg) tg.msg((r && r.msg) || '操作完成', r && r.status !== false ? 1 : 0);
        var el = document.getElementById('on_update_out');
        if (el) el.innerHTML = '<div class="on-banner ' + (r && r.status !== false ? 'ok' : 'err') + '"><b>' +
          (dry ? '更新预检结果' : '在线更新结果') + '</b><div>' + esc((r && r.msg) || '') + '</div></div>';
        if (!dry && r && r.status !== false) tg.render_online();
      });
    },

    onRollbackUpdate: function () {
      var st = this._onState.stats || {};
      if (!st.last_backup) return;
      if (!window.confirm('确认回滚到更新前备份 ' + st.last_backup + '？')) return;
      tg.api('rollback_online_update', { backup_path: st.last_backup }, function (r) {
        if (tg.msg) tg.msg((r && r.msg) || '回滚完成', r && r.status !== false ? 1 : 0);
        if (r && r.status !== false) tg.render_online();
      });
    },

    /* ---- GitHub 补丁中心 ---- */
    onRenderPatches: function () {
      var c = this._onState.config || {};
      var h = '<div class="on-sec"><div class="on-sec-title">从 GitHub 目录拉取补丁</div>' +
        '<div class="on-toolbar"><button class="tg-btn tg-btn-primary" onclick="tg.onLoadPatches()">拉取补丁列表</button>' +
        '<span class="on-hint">当前目录：<code>' + esc(c.online_repo) + ' / ' + esc(c.online_patch_dir) + ' @ ' + esc(c.online_branch) + '</code></span></div>' +
        '<div id="on_patch_out"></div><div id="on_patch_result"></div></div>';
      this._onSubHtml(h);
    },

    onLoadPatches: function () {
      var self = this;
      var btn = document.querySelector('button[onclick="tg.onLoadPatches()"]');
      if (btn) { btn.disabled = true; btn.innerText = '拉取中…'; }
      tg.api('list_online_patches', {}, function (r) {
        if (btn) { btn.disabled = false; btn.innerText = '拉取补丁列表'; }
        var el = document.getElementById('on_patch_out');
        if (!el) return;
        if (!r || r.status === false) {
          el.innerHTML = '<div class="on-banner err">' + esc((r && r.msg) || '拉取失败') + '</div>';
          return;
        }
        self._patches = r.patches || [];
        if (!self._patches.length) {
          el.innerHTML = '<div class="on-empty">该目录下没有找到 .diff / .patch 文件。</div>';
          return;
        }
        var h = '<div class="on-banner ok"><b>已拉取 ' + self._patches.length + ' 个补丁</b><div>应用前会自动预检并备份被修改文件；仅允许修改插件内白名单路径。</div></div>' +
          '<table class="tg-table"><tr><th>补丁文件</th><th>SHA256</th><th>大小</th><th>预览</th><th>操作</th></tr>';
        self._patches.forEach(function (p, idx) {
          h += '<tr><td><b>' + esc(p.name) + '</b><br><span class="on-muted">' + esc(p.path) + '</span></td>' +
            '<td class="on-mono">' + esc((p.sha256 || '').slice(0, 16) || '-') + '</td>' +
            '<td>' + esc(p.size || 0) + ' B</td>' +
            '<td><pre class="on-diff">' + esc(p.preview || p.error || '') + '</pre></td>' +
            '<td>' + (p.error ? '<span class="on-tag err">读取失败</span>' :
              '<button class="tg-btn tg-btn-sm" onclick="tg.onPatchAction(' + idx + ',\'preview\')">预检</button> ' +
              '<button class="tg-btn tg-btn-sm tg-btn-primary" onclick="tg.onPatchAction(' + idx + ',\'apply\')">应用</button> ' +
              '<button class="tg-btn tg-btn-sm" onclick="tg.onPatchAction(' + idx + ',\'view\')">查看全文</button>') +
            '</td></tr>';
        });
        h += '</table>';
        el.innerHTML = h;
      });
    },

    onPatchAction: function (idx, action) {
      var p = this._patches[idx];
      if (!p) return;
      if (action === 'view') {
        var w = window.open('', '_blank');
        if (w) w.document.write('<pre style="font:12px/1.6 Consolas,monospace">' + esc(p.content || '') + '</pre>');
        return;
      }
      if (action === 'apply' && !window.confirm('确认应用补丁 ' + p.name + '？应用前会自动备份原文件。')) return;
      var self = this;
      tg.api('apply_online_patch', {
        path: p.path, name: p.name, sha256: p.sha256,
        content: p.content || '', dry_run: action === 'preview' ? '1' : '0'
      }, function (r) {
        if (tg.msg) tg.msg((r && r.msg) || '完成', r && r.status !== false ? 1 : 0);
        var el = document.getElementById('on_patch_result');
        if (el) el.innerHTML = '<div class="on-banner ' + (r && r.status !== false ? 'ok' : 'err') + '"><b>' +
          (action === 'preview' ? '预检结果' : '应用结果') + '</b><div>' + esc((r && r.msg) || '') + '</div>' +
          (r && r.backup_dir ? '<div>备份目录：<code>' + esc(r.backup_dir) + '</code> <button class="tg-btn tg-btn-sm" onclick="tg.onRollbackPatch(\'' + esc(r.backup_dir) + '\')">回滚此补丁</button></div>' : '') +
          '</div>';
        if (action === 'apply' && r && r.status !== false) self.onLoadPatches();
      });
    },

    onRollbackPatch: function (dir) {
      if (!window.confirm('确认从备份目录恢复：' + dir + '？')) return;
      tg.api('rollback_online_patch', { backup_dir: dir }, function (r) {
        if (tg.msg) tg.msg((r && r.msg) || '回滚完成', r && r.status !== false ? 1 : 0);
      });
    },

    /* ---- 操作日志 ---- */
    onLoadLogs: function (page) {
      if (page) this._logPage = page;
      var self = this;
      tg.api('get_online_logs', { type: this._logType, page: this._logPage, size: 20 }, function (r) {
        if (!r || r.status === false) return;
        var logs = r.logs || [], total = r.total || 0, p = r.page || 1;
        var pages = Math.max(1, Math.ceil(total / (r.size || 20)));
        var h = '<div class="on-sec"><div class="on-sec-title">在线操作日志</div>' +
          '<div class="on-toolbar"><select id="on_log_type" class="tg-input" style="width:150px;padding:5px 10px" onchange="tg._logType=this.value;tg.onLoadLogs(1)">' +
            '<option value="patch"' + (self._logType === 'patch' ? ' selected' : '') + '>补丁操作</option>' +
            '<option value="update"' + (self._logType === 'update' ? ' selected' : '') + '>在线更新</option></select>' +
          '<span class="on-hint">共 ' + total + ' 条</span></div>';
        if (!logs.length) h += '<div class="on-empty">暂无记录</div>';
        else {
          h += '<table class="tg-table"><tr><th>时间</th><th>对象</th><th>动作</th><th>状态</th><th>详情</th><th>备份</th></tr>';
          logs.forEach(function (it) {
            h += '<tr><td>' + esc(fmtTime(it.ts)) + '</td><td>' + esc(it.patch_name || it.ref || '-') + '</td>' +
              '<td>' + esc(it.action || '-') + '</td><td>' +
              (it.status === 'ok' ? '<span class="on-tag ok">成功</span>' : '<span class="on-tag err">失败</span>') + '</td>' +
              '<td style="max-width:320px;word-break:break-all">' + esc(it.detail || '') + '</td>' +
              '<td style="max-width:180px;word-break:break-all">' + esc(it.backup_dir || it.backup_path || '-') + '</td></tr>';
          });
          h += '</table><div class="on-pager"><button class="tg-btn tg-btn-sm" ' + (p <= 1 ? 'disabled' : '') +
            ' onclick="tg.onLoadLogs(' + (p - 1) + ')">上一页</button> <span>' + p + ' / ' + pages +
            '</span> <button class="tg-btn tg-btn-sm" ' + (p >= pages ? 'disabled' : '') +
            ' onclick="tg.onLoadLogs(' + (p + 1) + ')">下一页</button></div>';
        }
        h += '</div>';
        self._onSubHtml(h);
      });
    }
  };

  if (typeof tg !== 'undefined') {
    for (var k in tgOnline) {
      if (Object.prototype.hasOwnProperty.call(tgOnline, k)) tg[k] = tgOnline[k];
    }
    tgOnline.installPrivacyGate();
  }
  window.tgOnline = tgOnline;
})();
