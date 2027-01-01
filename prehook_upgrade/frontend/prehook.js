/*
 * 前置拦截模式前端页面片段（原生 ES5 JS，与现有 main.js 完全同风格，无第三方图表库）
 * =============================================================================
 * 集成方式（main.js 无需任何改动）：
 *   1. index.html 左侧 .bt-w-menu 内添加：
 *        <p data-tab="prehook" onclick="tg.tab('prehook')">前置拦截模式</p>
 *   2. index.html 的 main.js 引用之后添加：
 *        <link rel="stylesheet" href="/tamper_guard/prehook/prehook.css">
 *        <script type="text/javascript" src="/tamper_guard/prehook/prehook.js"></script>
 *   3. 原 tg.tab(name) 内部会调用 this['render_' + name]，本文件把 render_prehook 等方法挂到 tg 上即自动生效。
 *      如需直达某个子页：tg.openPrehook('logs')（可选 board / config / whitelist / windows / logs / sim）。
 */
(function () {
  var PH_ACT = [
    { key: 'create_file', label: '创建文件', sub: 'inode_create' },
    { key: 'modify_file', label: '修改文件', sub: 'file_open 写打开' },
    { key: 'delete_file', label: '删除文件', sub: 'inode_unlink' },
    { key: 'mkdir', label: '新建文件夹', sub: 'inode_mkdir' },
    { key: 'rmdir', label: '删除文件夹', sub: 'inode_rmdir' },
    { key: 'rename', label: '重命名', sub: 'inode_rename' },
    { key: 'symlink', label: '创建软链接', sub: 'inode_symlink' },
    { key: 'chmod', label: '修改权限', sub: 'inode_setattr (MODE)' },
    { key: 'chown', label: '修改所有者', sub: 'inode_setattr (UID/GID)' }
  ];
  var PH_ACT_MAP = {};
  for (var i = 0; i < PH_ACT.length; i++) PH_ACT_MAP[PH_ACT[i].key] = PH_ACT[i].label;

  var PIE_COLORS = ['#20a53a', '#2563eb', '#d97706', '#dc2626', '#7c3aed', '#0891b2', '#db2777', '#65a30d', '#4b5563'];

  var WL_TABS = [
    { key: 'process', label: '进程白名单', ph: '如 nginx 或 /usr/bin/php*（支持通配符）' },
    { key: 'user', label: '用户白名单', ph: '如 www 或 UID 1000' },
    { key: 'group', label: '用户组白名单', ph: '如 www 或 GID 1001' },
    { key: 'exclude_dir', label: '排除目录', ph: '如 /www/wwwroot/site/public/uploads 或 */cache/*' },
    { key: 'file', label: '单文件白名单', ph: '如 /www/wwwroot/site/config.php' }
  ];

  function phEsc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  function phLayerOpen(title, html, area, btnText, yesFn) {
    if (typeof layer !== 'undefined' && layer.open) {
      var idx = layer.open({
        type: 1, title: title, area: area || ['620px', 'auto'],
        content: html, btn: btnText ? [btnText, '取消'] : undefined,
        yes: function (index) { yesFn(index); return true; },
        btn2: function (index) { layer.close(index); return true; }
      });
      return idx;
    }
    // 预览环境无 layer 时的简易弹窗兜底
    var wrap = document.createElement('div');
    wrap.className = 'ph-preview-modal';
    wrap.style.cssText = 'position:fixed;left:0;top:0;right:0;bottom:0;background:rgba(0,0,0,.35);z-index:9999;';
    wrap.innerHTML = '<div style="background:#fff;width:' + (area ? area[0] : '620px') + ';max-height:88vh;overflow:auto;margin:5vh auto;border-radius:4px;box-shadow:0 8px 30px rgba(0,0,0,.18)">'
      + '<div style="padding:10px 16px;border-bottom:1px solid #eee;font-weight:600">' + phEsc(title) + '</div>'
      + '<div class="ph-m-body">' + html + '</div>'
      + '<div style="padding:10px 16px;border-top:1px solid #eee;text-align:right">'
      + (btnText ? '<button class="tg-btn tg-btn-primary" id="ph_pv_ok">' + phEsc(btnText) + '</button> ' : '')
      + '<button class="tg-btn" id="ph_pv_cancel">取消</button></div></div>';
    document.body.appendChild(wrap);
    wrap.querySelector('#ph_pv_cancel').onclick = function () { document.body.removeChild(wrap); };
    if (btnText) {
      wrap.querySelector('#ph_pv_ok').onclick = function () {
        window._phModalOk && window._phModalOk(wrap);
        document.body.removeChild(wrap);
      };
      window._phModalOk = yesFn;
    }
    return 1;
  }

  function closeLayer(index) {
    if (typeof layer !== 'undefined' && layer.close) layer.close(index);
  }

  function switchHtml(id, checked) {
    return '<label class="ph-switch"><input type="checkbox" id="' + id + '" ' + (checked ? 'checked' : '') + '><span></span></label>';
  }

  function phTag(text, cls) {
    return '<span class="tg-tag ' + (cls || 'tg-tag-gray') + '">' + phEsc(text) + '</span>';
  }

  var tgPrehook = {
    _phSub: 'board',
    _phWlKind: 'process',
    _phLog: { log_type: 'prehook', action: '', kw: '', range: 'today', p: 1, rows: 20 },
    _phDirCache: [],
    _phWlCache: [],
    _phCfg: null,
    _phTimer: null,

    openPrehook: function (sub) {
      this._phSub = sub || 'board';
      this.tab('prehook');
    },

    render_prehook: function () {
      var self = this;
      this.api('get_prehook_status', {}, function (st) {
        if (!st || st.status === false) return;
        var curSub = self._phSub || 'board';
        self._phStatus = st;
        var h = self._phBanner(st);
        var tabs = [
          ['board', '拦截统计看板'], ['config', '全局配置与保护目录'], ['whitelist', '白名单管理'],
          ['windows', '临时放行任务'], ['logs', '拦截日志'], ['sim', '模拟攻击测试']
        ];
        h += '<div class="ph-subbar"><div class="tg-filter-tabs">';
        for (var i = 0; i < tabs.length; i++) {
          h += '<span class="' + (curSub === tabs[i][0] ? 'on' : '') + '" onclick="tg.phSub(\'' + tabs[i][0] + '\')">'
            + tabs[i][1] + '</span>';
        }
        h += '</div><div>'
          + '<button class="tg-btn tg-btn-sm" onclick="tg.phEnvCheck()">检测运行环境</button> '
          + '<button class="tg-btn tg-btn-sm" onclick="tg.tab(\'prehook\')">刷新</button></div></div>';
        h += '<div id="tg_ph_sub"></div>';
        self.html(h);
        if (curSub === 'board') self._phRenderBoard(st);
        else if (curSub === 'config') self._phRenderConfig(st);
        else if (curSub === 'whitelist') self._phRenderWhitelist(st);
        else if (curSub === 'windows') self._phRenderWindows(st);
        else if (curSub === 'logs') self._phRenderLogs(st);
        else if (curSub === 'sim') self._phRenderSim(st);
      });
    },

    html: function (h) {
      if (typeof $ !== 'undefined') $('#tg_body').html(h);
      else document.getElementById('tg_body').innerHTML = h;
    },
    subHtml: function (h) {
      var el = document.getElementById('tg_ph_sub');
      if (el) el.innerHTML = h;
    },

    _phBanner: function (st) {
      var env = st.env || {};
      var h = '';
      if (st.active) {
        h += '<div class="ph-banner ok"><div><b>前置拦截模式运行中</b>　引擎：' + phEsc(st.backend_label || st.backend)
          + '　内核在文件写入/删除落地前同步拒绝（-EPERM）；原有事件监听与事后恢复保留为兜底。'
          + '</div><div class="ph-btns"><button class="tg-btn tg-btn-sm" onclick="tg.phQuickToggle(0)">切换回旧模式</button></div></div>';
      } else if (st.enabled && st.fallback) {
        h += '<div class="ph-banner err"><div><b>前置拦截已自动禁用，当前回退旧模式（事件监听 + 事后恢复）</b><br>'
          + phEsc(st.fallback_reason || st.prompt || '当前环境不支持前置拦截')
          + '</div><div class="ph-btns"><button class="tg-btn tg-btn-sm tg-btn-primary" onclick="tg.phRetry()">重新检测并开启</button></div></div>';
      } else if (st.enabled && !st.active) {
        h += '<div class="ph-banner warn"><div><b>前置拦截开启中，正在下发策略或等待后台守护进程启动钩子…</b><br>'
          + phEsc(st.prompt || '') + '</div><div class="ph-btns"><button class="tg-btn tg-btn-sm" onclick="tg.tab(\'prehook\')">刷新状态</button></div></div>';
      } else {
        h += '<div class="ph-banner info"><div><b>当前处于【旧模式：文件事件监听 + 哈希基线事后恢复】</b><br>'
          + '开启前置拦截后，文件写入/删除等操作在落地前即被内核拦截，消除篡改窗口；环境不支持时自动回到旧模式。'
          + '</div><div class="ph-btns"><button class="tg-btn tg-btn-sm tg-btn-primary" onclick="tg.phQuickToggle(1)">开启前置拦截</button></div></div>';
      }
      // AppArmor 粒度受限提示（当 eBPF 不可用而回退 AppArmor 时显著展示）
      var eb = env.backends && env.backends.ebpf;
      if (st.active && st.backend === 'apparmor') {
        h += '<div class="ph-inline-note">已启用次选方案 AppArmor（eBPF 未就绪原因：' + phEsc(eb && eb.reasons ? eb.reasons.join('；') : '') + '）。'
          + '注意：AppArmor 按可执行程序 profile 生效，创建/删除/重命名共用写权限粒度，且不支持按用户 UID 白名单放行。建议安装 clang/libbpf-dev/bpftool 编译 eBPF 后获得完整粒度。</div>';
      }
      return h;
    },

    phSub: function (sub) { this._phSub = sub; this.render_prehook(); },

    phQuickToggle: function (enable) {
      var self = this;
      this.api('save_prehook_config', { enabled: enable ? 1 : 0 }, function (r) {
        if (r && r.status) {
          self.msg(r.msg || '已提交', 1);
          setTimeout(function () { self.render_prehook(); }, 1200);
        }
      });
    },

    phRetry: function () {
      var self = this;
      this.api('retry_prehook_service', {}, function (r) {
        if (r && r.status) {
          self.msg(r.msg, 1);
          setTimeout(function () { self.render_prehook(); }, 2500);
        }
      });
    },

    phEnvCheck: function () {
      var self = this;
      this.msg('正在执行 eBPF 真实加载自检与 AppArmor 检查…', 16);
      this.api('check_prehook_env', { deep: 1 }, function (r) {
        if (!r || !r.env) return;
        var env = r.env;
        var eb = env.backends.ebpf, aa = env.backends.apparmor;
        var html = '<div class="ph-mform" style="line-height:20px">'
          + '<div class="row"><label>内核版本</label><div class="val">' + phEsc(env.kernel || '-') + '</div></div>'
          + '<div class="row"><label>eBPF (BPF LSM)</label><div class="val">'
          + (eb.available ? phTag('可用（已检测）', 'tg-tag-green') : phTag('不可用', 'tg-tag-red'))
          + (eb.compiled ? phTag('产物已编译', 'tg-tag-blue') : phTag('产物未编译', 'tg-tag-orange'))
          + (eb.reasons && eb.reasons.length ? '<div style="color:#b91c1c;margin-top:4px">' + phEsc(eb.reasons.join('\n')).replace(/\n/g, '<br>') + '</div>' : '')
          + '</div></div>'
          + '<div class="row"><label>AppArmor</label><div class="val">'
          + (aa.available ? phTag('可用（次选）', 'tg-tag-green') : phTag('不可用', 'tg-tag-red'))
          + (aa.reasons && aa.reasons.length ? ' <span class="tg-muted">' + phEsc(aa.reasons.join('；')) + '</span>' : '')
          + '</div></div>'
          + '<div class="row"><label>本次选定</label><div class="val">' + phEsc(env.selected || '无（回退原有模式）') + '</div></div>'
          + '<div class="ph-inline-note" style="margin-top:10px">说明：真实拦截能力以 Linux 目标机内核为准；未编译产物时请在插件 prehook_kit/ebpf 目录执行 bash build.sh。</div>'
          + '</div>';
        phLayerOpen('拦截环境兼容性检测结果', html, ['640px', 'auto'], null, function () {});
        if (self._phStatus) { self._phStatus.env = env; }
      });
    },

    /* ================= 1. 拦截统计看板 ================= */
    _phRenderBoard: function (st) {
      var self = this;
      var days = self._phDays || 7;
      this.api('get_prehook_stats', { days: days }, function (r) {
        if (!r || r.status === false) return;
        var h = '<div class="tg-cards">'
          + self.card('前置拦截总量', r.total_blocks || 0, '内核在落地前拒绝次数', 'bad')
          + self.card('今日拦截', r.today_blocks || 0, '今日 00:00 起累计', 'ok')
          + self.card('旧模式累计恢复', r.total_restores || 0, '事件监听+事后恢复兜底次数', '')
          + self.card('进行中临时放行', st.active_windows || 0, '到期自动失效任务数', st.active_windows ? 'warn' : '')
          + '</div>';
        var dtab = '<div class="tg-filter-tabs" style="font-weight:normal">';
        [7, 14, 30].forEach(function (d) {
          dtab += '<span class="' + (d === days ? 'on' : '') + '" onclick="tg._phDays=' + d + ';tg._phRenderBoard(tg._phStatus)">' + d + '天</span>';
        });
        dtab += '</div>';
        h += '<div class="ph-charts">'
          + '<div class="ph-chart-box"><div class="ph-chart-title"><span>拦截趋势（前置拦截 vs 旧模式恢复）</span><div class="tg-toolbar" style="margin:0;gap:10px"><div class="ph-legend"><span><i style="background:#20a53a"></i>前置拦截</span><span><i style="background:#3b82f6"></i>事后恢复</span></div>' + dtab + '</div></div>'
          + self._phLineChart(r.labels || [], r.pre_series || [], r.res_series || [])
          + '</div>'
          + '<div class="ph-chart-box pie"><div class="ph-chart-title"><span>拦截类型占比</span></div>'
          + self._phPieChart(r.by_action || [])
          + '</div></div>';

        // 最近拦截明细
        self.api('get_prehook_logs', { log_type: 'prehook', p: 1, rows: 10 }, function (lr) {
          h += '<div class="tg-sec"><div class="tg-sec-title">最近拦截记录（前置拦截日志）</div>';
          if (!lr || !lr.rows || !lr.rows.length) {
            h += '<div class="tg-empty">暂无前置拦截记录。可在「模拟攻击测试」页验证拦截链路。</div></div>';
          } else {
            h += '<table class="tg-table"><colgroup><col style="width:160px"><col style="width:110px"><col style="width:90px"><col><col style="width:150px"></colgroup>'
              + '<tr><th>时间</th><th>动作</th><th>引擎</th><th>被拦截路径</th><th>进程</th></tr>';
            lr.rows.forEach(function (it) {
              h += '<tr><td>' + phEsc(self.fmt(it.ts)) + '</td><td>' + phTag(it.action_label || it.action, 'tg-tag-red')
                + '</td><td>' + phEsc(it.backend) + '</td><td class="ph-mono">' + phEsc(it.path) + '</td><td>'
                + phEsc((it.comm || '-') + (it.pid ? ' (' + it.pid + ')' : '')) + '</td></tr>';
            });
            h += '</table>';
          }
          h += '<div style="margin-top:8px;text-align:right"><button class="tg-btn tg-btn-sm" onclick="tg.phSub(\'logs\')">查看全部拦截日志 →</button></div></div>';
          self.subHtml(h);
        });
        self.subHtml(h);
      });
    },

    _phLineChart: function (labels, s1, s2) {
      var w = 720, h = 220, pl = 42, pr = 16, pt = 14, pb = 30;
      var maxV = 5;
      labels.forEach(function (_, i) { maxV = Math.max(maxV, Number(s1[i]) || 0, Number(s2[i]) || 0); });
      maxV = Math.ceil(maxV * 1.15);
      var iw = w - pl - pr, ih = h - pt - pb, n = labels.length;
      function ptAt(i, val) {
        var x = pl + (n <= 1 ? iw / 2 : (i * iw / (n - 1)));
        var y = pt + ih - (Number(val) || 0) * ih / maxV;
        return x.toFixed(1) + ',' + y.toFixed(1);
      }
      function poly(arr, color) {
        var p = [], dots = '';
        for (var i = 0; i < n; i++) {
          var xy = ptAt(i, arr[i]).split(',');
          p.push(xy[0] + ',' + xy[1]);
          dots += '<circle cx="' + xy[0] + '" cy="' + xy[1] + '" r="3" fill="' + color + '"><title>' + phEsc(labels[i] || '') + ': ' + (arr[i] || 0) + '</title></circle>';
        }
        return '<polyline fill="none" stroke="' + color + '" stroke-width="2" points="' + p.join(' ') + '"/>' + dots;
      }
      var svg = '<svg viewBox="0 0 ' + w + ' ' + h + '" style="width:100%;height:auto;min-height:190px">';
      for (var g = 0; g <= 4; g++) {
        var y = pt + ih - g * ih / 4;
        var val = Math.round(maxV * g / 4);
        svg += '<line x1="' + pl + '" y1="' + y + '" x2="' + (w - pr) + '" y2="' + y + '" stroke="#f1f5f9"/>'
          + '<text x="' + (pl - 8) + '" y="' + (y + 4) + '" text-anchor="end" font-size="11" fill="#94a3b8">' + val + '</text>';
      }
      for (var i = 0; i < n; i++) {
        if (n > 10 && i % 2 === 1 && i < n - 1) continue;
        var lx = pl + (n <= 1 ? iw / 2 : i * iw / (n - 1));
        svg += '<text x="' + lx + '" y="' + (h - 8) + '" text-anchor="middle" font-size="11" fill="#94a3b8">' + phEsc(labels[i] || '') + '</text>';
      }
      svg += poly(s1, '#20a53a') + poly(s2, '#3b82f6') + '</svg>';
      return svg;
    },

    _phPieChart: function (byAction) {
      var total = 0;
      byAction.forEach(function (b) { total += Number(b.count) || 0; });
      if (!total) {
        return '<div style="display:flex;align-items:center;gap:20px"><div style="font-size:12px;color:#9ca3af;padding:30px 10px">暂无拦截数据<br>各类动作拦截占比将在有拦截后显示</div></div>';
      }
      var cx = 95, cy = 95, r = 76, ir = 46, a0 = -Math.PI / 2, paths = '', rows = '';
      byAction.forEach(function (b, i) {
        var cnt = Number(b.count) || 0;
        var frac = cnt / total;
        var col = PIE_COLORS[i % PIE_COLORS.length];
        if (cnt > 0) {
          var a1 = a0 + frac * Math.PI * 2;
          var large = (a1 - a0) > Math.PI ? 1 : 0;
          function pt(rad, ang) { return (cx + rad * Math.cos(ang)).toFixed(2) + ' ' + (cy + rad * Math.sin(ang)).toFixed(2); }
          if (cnt === total) {
            paths += '<circle cx="' + cx + '" cy="' + cy + '" r="' + r + '" fill="none" stroke="' + col + '" stroke-width="' + (r - ir) + '"/>';
          } else {
            paths += '<path d="M ' + pt(r, a0) + ' A ' + r + ' ' + r + ' 0 ' + large + ' 1 ' + pt(r, a1)
              + ' L ' + pt(ir, a1) + ' A ' + ir + ' ' + ir + ' 0 ' + large + ' 0 ' + pt(ir, a0) + ' Z" fill="' + col + '"/>';
          }
          a0 = a1;
        }
        rows += '<div class="ph-pie-row"><span><i style="background:' + col + '"></i>' + phEsc(b.label) + '</span><span>' + cnt + '（' + (frac * 100).toFixed(1) + '%）</span></div>';
      });
      return '<div style="display:flex;flex-wrap:wrap;align-items:center;gap:12px">'
        + '<svg viewBox="0 0 190 190" style="width:175px;height:175px;flex:none">' + paths
        + '<text x="95" y="92" text-anchor="middle" font-size="12" fill="#6b7280">总拦截</text>'
        + '<text x="95" y="112" text-anchor="middle" font-size="16" font-weight="600" fill="#111827">' + total + '</text></svg>'
        + '<div style="flex:1;min-width:170px">' + rows + '</div></div>';
    },

    /* ================= 2. 全局拦截配置与保护目录 ================= */
    _phRenderConfig: function (st) {
      var self = this;
      this.api('get_prehook_config', {}, function (cr) {
        self.api('get_prehook_dirs', {}, function (dr) {
          if (!cr || !cr.config) return;
          var cfg = cr.config;
          self._phCfg = cfg;
          var h = '<div class="tg-sec"><div class="tg-sec-title">全局拦截配置（单条目录独立配置优先于此全局配置）</div>'
            + '<div class="tg-form-row"><label>前置拦截总开关</label><div class="ctrl">' + switchHtml('ph_cfg_enabled', cfg.enabled)
            + '<span class="tg-hint">开启后进入前置拦截模式；关闭立即回到旧的事件监听+事后恢复模式</span></div></div>'
            + '<div class="tg-form-row"><label>拦截方案选择</label><div class="ctrl"><select id="ph_cfg_backend" class="tg-input tg-input-sm">'
            + '<option value="auto"' + (cfg.backend === 'auto' ? ' selected' : '') + '>自动（优先 eBPF → 其次 AppArmor → 旧模式兜底）</option>'
            + '<option value="ebpf"' + (cfg.backend === 'ebpf' ? ' selected' : '') + '>仅使用 eBPF (BPF LSM)</option>'
            + '<option value="apparmor"' + (cfg.backend === 'apparmor' ? ' selected' : '') + '>仅使用 AppArmor（次选）</option></select></div></div>'
            + '<div class="tg-form-row"><label>默认拦截动作（9 类）</label><div class="ctrl"><div class="ph-grid9">';
          PH_ACT.forEach(function (a) {
            var on = cfg.actions && cfg.actions[a.key];
            h += '<div class="ph-act-item"><div class="lbl">' + a.label + '<span class="sub">' + a.sub + '</span></div>'
              + switchHtml('ph_gact_' + a.key, on !== false) + '</div>';
          });
          h += '</div><div class="tg-hint" style="margin-left:0">可单独开关每一类拦截动作；未勾选的动作由旧模式基线校验兜底</div></div></div>'
            + '<div class="tg-form-row"><label>默认后缀筛选</label><div class="ctrl"><input id="ph_cfg_ext" class="tg-input" style="max-width:420px" value="'
            + phEsc(cfg.ext_filter || '') + '" placeholder="如：php,html,js,.htaccess（留空表示不限制后缀）"><span class="tg-hint">仅拦截指定后缀的文件操作；重命名源或目标任一后缀命中即纳入</span></div></div>'
            + '<div class="tg-form-row"><label>保护范围联动</label><div class="ctrl"><label style="line-height:22px;margin-right:18px"><input type="checkbox" id="ph_cfg_sitedirs" '
            + (cfg.include_site_dirs ? 'checked' : '') + '> 自动保护现有「保护目录」列表中的目录（走全局配置）</label>'
            + '<label style="line-height:22px"><input type="checkbox" id="ph_cfg_syncalerts" ' + (cfg.sync_alerts !== false ? 'checked' : '') + '> 拦截同时写入告警摘要</label></div></div>'
            + '<div class="tg-toolbar" style="margin-top:8px"><button class="tg-btn tg-btn-primary" onclick="tg.phSaveGlobal()">保存全局配置</button></div></div>';

          h += '<div class="tg-sec"><div class="tg-sec-title">保护目录独立规则（优先级高于全局配置）</div>'
            + '<div class="tg-toolbar"><input id="ph_new_dir" class="tg-input tg-input-sm" placeholder="输入绝对目录，如 /www/wwwroot/example.com">'
            + '<button class="tg-btn tg-btn-primary" onclick="tg.phAddDir()">添加保护目录</button>'
            + '<span class="tg-hint" style="margin-left:0">支持多条保护目录；点击「独立配置」可单独设置 9 类动作与后缀筛选</span></div>';
          var rows = (dr && dr.rows || []).concat(dr && dr.site_rows || []);
          self._phDirCache = rows;
          if (!rows.length) {
            h += '<div class="tg-empty">尚未配置保护目录（若上方勾选了自动联动保护目录，现有保护目录会自动生效）</div>';
          } else {
            h += '<table class="tg-table"><colgroup><col style="width:24%"><col style="width:12%"><col style="width:19%"><col style="width:15%"><col style="width:8%"><col style="width:22%"></colgroup>'
              + '<tr><th>保护目录</th><th>来源</th><th>拦截动作配置</th><th>后缀筛选</th><th>优先级</th><th>操作</th></tr>';
            rows.forEach(function (d, idx) {
              var actText = d.use_global || !d.actions_map ? '跟随全局配置' : self._countActs(d.actions_map) + ' / 9 项开启（独立）';
              var extText = d.use_global ? '全局：' + (self._phCfg.ext_filter || '不限') : (d.ext_filter || '不限后缀');
              h += '<tr><td class="ph-mono">' + phEsc(d.path) + (d.enabled ? '' : ' ' + phTag('已停用', 'tg-tag-gray')) + '</td>'
                + '<td>' + (d.is_site || d.source === 'site' ? phTag('站点/保护目录', 'tg-tag-blue') : phTag('自定义', 'tg-tag-gray')) + '</td>'
                + '<td>' + phEsc(actText) + '</td><td class="ph-mono">' + phEsc(extText) + '</td><td>' + (d.priority || 100) + '</td>'
                + '<td><button class="tg-btn tg-btn-sm" onclick="tg.phEditDir(' + idx + ')">' + (d.use_global ? '独立配置' : '编辑配置') + '</button> ';
              if (!d.virtual && d.id) {
                h += '<button class="tg-btn tg-btn-sm tg-btn-danger" onclick="tg.phDelDir(' + d.id + ')">移除覆盖</button>';
              }
              h += '</td></tr>';
            });
            h += '</table>';
          }
          h += '</div>';
          self.subHtml(h);
        });
      });
    },

    _countActs: function (m) {
      var n = 0;
      for (var k in m) { if (Object.prototype.hasOwnProperty.call(m, k) && m[k]) n++; }
      return n;
    },

    phSaveGlobal: function () {
      var self = this;
      var acts = {};
      PH_ACT.forEach(function (a) {
        acts[a.key] = document.getElementById('ph_gact_' + a.key).checked ? 1 : 0;
      });
      var data = {
        enabled: document.getElementById('ph_cfg_enabled').checked ? 1 : 0,
        backend: document.getElementById('ph_cfg_backend').value,
        actions: JSON.stringify(acts),
        ext_filter: document.getElementById('ph_cfg_ext').value,
        include_site_dirs: document.getElementById('ph_cfg_sitedirs').checked ? 1 : 0,
        sync_alerts: document.getElementById('ph_cfg_syncalerts').checked ? 1 : 0
      };
      this.api('save_prehook_config', data, function (r) {
        if (r && r.status) {
          self.msg(r.msg, 1);
          setTimeout(function () { self.render_prehook(); }, 1500);
        }
      });
    },

    phAddDir: function () {
      var p = document.getElementById('ph_new_dir').value;
      if (!p) { this.msg('请输入保护目录绝对路径', 2); return; }
      this.api('save_prehook_dir', { path: p, use_global: 1, enabled: 1 }, function (r) {
        if (r && r.status) { tg.msg('已添加保护目录', 1); tg._phRenderConfig(tg._phStatus); }
      });
    },

    phDelDir: function (id) {
      var self = this;
      var fn = function (idx) { closeLayer(idx); self.api('del_prehook_dir', { id: id }, function (r) { if (r && r.status) { self.msg(r.msg, 1); self._phRenderConfig(self._phStatus); } }); };
      if (typeof layer !== 'undefined' && layer.confirm) {
        layer.confirm('移除该目录的独立配置后，若它仍在全局保护范围内，将按全局配置保护。确定继续？', { title: '确认操作' }, fn);
      } else fn();
    },

    phEditDir: function (idx) {
      var d = this._phDirCache[idx];
      if (!d) return;
      var acts = d.actions_map;
      if (!acts) {
        // 初始勾选跟随当前全局配置
        acts = {};
        PH_ACT.forEach(function (a) { acts[a.key] = tg._phCfg && tg._phCfg.actions ? tg._phCfg.actions[a.key] !== false : true; });
      }
      var id = 'phd_' + idx + '_';
      var h = '<div class="ph-mform"><input type="hidden" id="' + id + 'idx" value="' + idx + '">'
        + '<div class="row"><label>保护目录</label><div class="val"><input id="' + id + 'path" class="tg-input" value="' + phEsc(d.path) + '"></div></div>'
        + '<div class="row"><label>配置继承</label><div class="val"><label><input type="checkbox" id="' + id + 'ug" ' + (d.use_global ? 'checked' : '') + ' onchange="tg.phToggleDirUg(\'' + id + '\')"> 继承全局动作与后缀筛选（取消勾选后下方独立配置生效）</label></div></div>'
        + '<div id="' + id + 'custom" style="' + (d.use_global ? 'display:none' : '') + '">'
        + '<div class="row"><label>独立动作开关</label><div class="val"><div class="ph-checks">';
      PH_ACT.forEach(function (a) {
        h += '<label><input type="checkbox" id="' + id + 'act_' + a.key + '" ' + (acts[a.key] ? 'checked' : '') + '> ' + a.label + '</label>';
      });
      h += '</div></div></div>'
        + '<div class="row"><label>独立后缀筛选</label><div class="val"><input id="' + id + 'ext" class="tg-input" value="' + phEsc(d.ext_filter || '') + '" placeholder="留空=不限制后缀；如 php,html"></div></div>'
        + '<div class="row"><label>优先级 / 状态</label><div class="val">优先级 <input id="' + id + 'prio" class="tg-input" style="width:80px" value="' + (d.priority || 100) + '"> '
        + '　启用 <input type="checkbox" id="' + id + 'en" ' + (d.enabled !== 0 ? 'checked' : '') + '>（数值越小优先级越高）</div></div>'
        + '<div class="row"><label>备注</label><div class="val"><input id="' + id + 'note" class="tg-input" value="' + phEsc(d.note || '') + '"></div></div>'
        + '</div>';
      window._phDirModalSave = function () {
        var ug = document.getElementById(id + 'ug').checked ? 1 : 0;
        var m = {};
        PH_ACT.forEach(function (a) { m[a.key] = document.getElementById(id + 'act_' + a.key).checked ? 1 : 0; });
        tg.api('save_prehook_dir', {
          id: d.virtual ? 0 : d.id, path: document.getElementById(id + 'path').value,
          use_global: ug, actions: JSON.stringify(m), ext_filter: document.getElementById(id + 'ext').value,
          priority: parseInt(document.getElementById(id + 'prio').value, 10) || 100,
          enabled: document.getElementById(id + 'en').checked ? 1 : 0,
          note: document.getElementById(id + 'note').value
        }, function (r) {
          if (r && r.status) {
            tg.msg(r.msg || '已保存', 1);
            if (window._phCloseIdx != null) closeLayer(window._phCloseIdx);
            setTimeout(function () {
              if (typeof layer !== 'undefined' && layer.closeAll) layer.closeAll('page');
              tg._phRenderConfig(tg._phStatus);
            }, 100);
          }
        });
      };
      if (typeof layer !== 'undefined' && layer.open) {
        window._phCloseIdx = layer.open({
          type: 1, title: '保护目录独立配置', area: ['660px', 'auto'], content: h,
          btn: ['保存', '取消'],
          yes: function (index) { window._phDirModalSave(); return false; }
        });
      } else {
        phLayerOpen('保护目录独立配置', h, ['660px', 'auto'], '保存', function () { window._phDirModalSave(); });
      }
    },

    phToggleDirUg: function (prefix) {
      var ug = document.getElementById(prefix + 'ug').checked;
      document.getElementById(prefix + 'custom').style.display = ug ? 'none' : '';
    },

    /* ================= 3. 白名单管理 ================= */
    _phRenderWhitelist: function (st) {
      var self = this;
      var kind = self._phWlKind || 'process';
      this.api('get_prehook_whitelist', { kind: kind }, function (r) {
        self._phWlCache = (r && r.rows) || [];
        var curTab = null;
        WL_TABS.forEach(function (t) { if (t.key === kind) curTab = t; });
        var h = '<div class="tg-sec"><div class="tg-sec-title">白名单体系（支持 * ? [seq] 通配符；命中白名单的操作直接放行并记录原因）</div>'
          + '<div style="margin-bottom:10px"><div class="tg-filter-tabs">';
        WL_TABS.forEach(function (t) {
          h += '<span class="' + (t.key === kind ? 'on' : '') + '" onclick="tg._phWlKind=\'' + t.key + '\';tg._phRenderWhitelist(tg._phStatus)">' + t.label + '</span>';
        });
        h += '</div></div>'
          + '<div class="tg-toolbar">'
          + (kind === 'user' ? '<input list="ph_user_dl" id="ph_wl_pat" class="tg-input tg-input-sm" placeholder="' + phEsc(curTab.ph) + '">' : '')
          + (kind === 'group' ? '<input list="ph_grp_dl" id="ph_wl_pat" class="tg-input tg-input-sm" placeholder="' + phEsc(curTab.ph) + '">' : '')
          + (kind !== 'user' && kind !== 'group' ? '<input id="ph_wl_pat" class="tg-input" style="max-width:360px" placeholder="' + phEsc(curTab.ph) + '">' : '')
          + '<select id="ph_wl_vt" class="tg-input" style="width:135px">';
        if (kind === 'process') h += '<option value="auto">自动识别</option><option value="name">进程名</option><option value="path">绝对路径</option>';
        else if (kind === 'user') h += '<option value="auto">自动识别</option><option value="name">用户名</option><option value="uid">UID</option>';
        else if (kind === 'group') h += '<option value="auto">自动识别</option><option value="name">组名</option><option value="gid">GID</option>';
        else h += '<option value="auto">通配路径规则</option>';
        h += '</select><input id="ph_wl_note" class="tg-input" style="max-width:200px" placeholder="备注（可选）">'
          + '<button class="tg-btn tg-btn-primary" onclick="tg.phAddWl()">添加白名单</button></div>'
          + '<datalist id="ph_user_dl"></datalist><datalist id="ph_grp_dl"></datalist>';
        if (kind === 'process') {
          h += '<div class="ph-inline-note">进程白名单判定：进程名匹配内核 comm，绝对路径与通配路径由后台服务解析为具体 PID 下发内核钩子；白名单进程对保护目录内的改动不会被前置拦截（请仅加入可信运维/发布工具）。</div>';
        }
        if (!self._phWlCache.length) {
          h += '<div class="tg-empty">当前分类下暂无白名单条目</div>';
        } else {
          h += '<table class="tg-table"><colgroup><col style="width:30%"><col style="width:12%"><col style="width:20%"><col style="width:10%"><col style="width:12%"><col style="width:16%"></colgroup>'
            + '<tr><th>匹配规则（支持通配）</th><th>匹配类型</th><th>备注</th><th>状态</th><th>添加时间</th><th>操作</th></tr>';
          self._phWlCache.forEach(function (w) {
            h += '<tr><td class="ph-mono">' + phEsc(w.pattern) + '</td><td>' + phEsc(w.value_type || 'auto') + '</td>'
              + '<td>' + phEsc(w.note || '-') + '</td>'
              + '<td>' + (w.enabled ? phTag('已启用', 'tg-tag-green') : phTag('已停用', 'tg-tag-gray')) + '</td>'
              + '<td>' + phEsc(self.fmt(w.created_at)) + '</td>'
              + '<td><button class="tg-btn tg-btn-sm" onclick="tg.phToggleWl(' + w.id + ',' + (w.enabled ? 0 : 1) + ')">' + (w.enabled ? '停用' : '启用') + '</button> '
              + '<button class="tg-btn tg-btn-sm tg-btn-danger" onclick="tg.phDelWl(' + w.id + ')">删除</button></td></tr>';
          });
          h += '</table>';
        }
        h += '</div>';
        self.subHtml(h);
        self.api('get_system_identities', {}, function (ir) {
          if (!ir || !ir.status) return;
          var udl = document.getElementById('ph_user_dl'), gdl = document.getElementById('ph_grp_dl');
          if (udl && ir.users) udl.innerHTML = ir.users.map(function (u) { return '<option value="' + phEsc(u.name) + '">UID ' + u.uid + '</option>'; }).join('');
          if (gdl && ir.groups) gdl.innerHTML = ir.groups.map(function (g) { return '<option value="' + phEsc(g.name) + '">GID ' + g.gid + '</option>'; }).join('');
        });
      });
    },

    phAddWl: function () {
      var self = this;
      var kind = self._phWlKind, pat = document.getElementById('ph_wl_pat').value;
      if (!pat) { self.msg('请输入白名单规则', 2); return; }
      self.api('add_prehook_whitelist', {
        kind: kind, pattern: pat, value_type: document.getElementById('ph_wl_vt').value,
        note: document.getElementById('ph_wl_note').value
      }, function (r) { if (r && r.status) { self.msg('白名单已添加', 1); self._phRenderWhitelist(self._phStatus); } });
    },

    phDelWl: function (id) {
      var self = this;
      self.api('del_prehook_whitelist', { id: id }, function (r) { if (r && r.status) { self.msg('已删除', 1); self._phRenderWhitelist(self._phStatus); } });
    },

    phToggleWl: function (id, en) {
      var self = this;
      self.api('toggle_prehook_whitelist', { id: id, enabled: en }, function (r) { if (r && r.status) self._phRenderWhitelist(self._phStatus); });
    },

    /* ================= 4. 临时放行任务 ================= */
    _phRenderWindows: function (st) {
      var self = this;
      this.api('get_prehook_pass_tasks', {}, function (r) {
        var rows = (r && r.rows) || [];
        var h = '<div class="tg-sec"><div class="tg-sec-title">临时放行任务（用于代码发布；到期由内核 Map 与后台策略双重自动失效）</div>'
          + '<div class="tg-form-row"><label>放行路径/目录</label><div class="ctrl"><input id="ph_win_pat" class="tg-input" placeholder="推荐填站点目录前缀，如 /www/wwwroot/example.com（支持通配符）"></div></div>'
          + '<div class="tg-form-row"><label>放行时长</label><div class="ctrl">'
          + '<input id="ph_win_min" class="tg-input" style="width:100px" value="30"> 分钟 '
          + '<button class="tg-btn tg-btn-sm" onclick="document.getElementById(\'ph_win_min\').value=10">10分钟</button> '
          + '<button class="tg-btn tg-btn-sm" onclick="document.getElementById(\'ph_win_min\').value=30">30分钟</button> '
          + '<button class="tg-btn tg-btn-sm" onclick="document.getElementById(\'ph_win_min\').value=60">1小时</button> '
          + '<button class="tg-btn tg-btn-sm" onclick="document.getElementById(\'ph_win_min\').value=120">2小时</button></div></div>'
          + '<div class="tg-form-row"><label>放行备注</label><div class="ctrl"><input id="ph_win_note" class="tg-input" placeholder="必填建议：如 GitLab CI 发布 v2.3.1 订单模块"></div></div>'
          + '<div class="tg-toolbar"><button class="tg-btn tg-btn-primary" onclick="tg.phAddWin()">创建放行任务</button>'
          + '<span class="tg-hint" style="margin-left:0">放行期间该路径下变更直接放行不拦截；时间一到立即恢复拦截（已过期任务 7 天后自动清理）</span></div></div>';

        h += '<div class="tg-sec"><div class="tg-sec-title">放行任务列表</div>';
        if (!rows.length) {
          h += '<div class="tg-empty">暂无临时放行任务</div>';
        } else {
          h += '<table class="tg-table"><colgroup><col style="width:22%"><col style="width:17%"><col style="width:15%"><col style="width:15%"><col style="width:12%"><col style="width:19%"></colgroup>'
            + '<tr><th>放行路径</th><th>备注</th><th>开始时间</th><th>到期时间</th><th>剩余倒计时</th><th>状态 / 操作</th></tr>';
          rows.forEach(function (w) {
            var exp = Number(w.expires_at) || 0;
            var stTag = w.state === 'running' ? phTag('生效中', 'tg-tag-green') : (w.state === 'expired' ? phTag('已失效', 'tg-tag-gray') : phTag('永久放行', 'tg-tag-orange'));
            h += '<tr><td class="ph-mono">' + phEsc(w.pattern) + '<div class="tg-muted" style="margin-top:2px">已放行命中 ' + (w.hits || 0) + ' 次</div></td>'
              + '<td>' + phEsc(w.note || '-') + '</td><td>' + phEsc(self.fmt(w.created_at)) + '</td>'
              + '<td>' + (exp ? phEsc(self.fmt(exp)) : '不过期') + '</td>'
              + '<td class="ph-countdown" data-exp="' + exp + '">' + (exp ? self._fmtSec(w.remaining) : '永久') + '</td>'
              + '<td>' + stTag + ' <button class="tg-btn tg-btn-sm tg-btn-danger" onclick="tg.phDelWin(' + w.id + ')">' + (w.state === 'expired' ? '删除' : '立即结束') + '</button></td></tr>';
          });
          h += '</table>';
        }
        h += '</div>';
        self.subHtml(h);
        if (self._phTimer) { clearInterval(self._phTimer); self._phTimer = null; }
        var needReload = false;
        self._phTimer = setInterval(function () {
          var els = document.querySelectorAll('.ph-countdown');
          if (!els.length) { clearInterval(self._phTimer); self._phTimer = null; return; }
          var nowSec = Math.floor(Date.now() / 1000);
          for (var i = 0; i < els.length; i++) {
            var exp = Number(els[i].getAttribute('data-exp')) || 0;
            if (!exp) { els[i].innerHTML = '永久'; continue; }
            var rem = exp - nowSec;
            els[i].innerHTML = rem > 0 ? tg._fmtSec(rem) : '00:00:00（已到期）';
            if (rem <= 0 && els[i].innerHTML.indexOf('已到期') >= 0 && !els[i].getAttribute('data-done')) {
              els[i].setAttribute('data-done', '1');
              needReload = true;
            }
          }
          if (needReload) { needReload = false; if (self._phSub === 'windows') self._phRenderWindows(self._phStatus); }
        }, 1000);
      });
    },

    _fmtSec: function (s) {
      s = Number(s);
      if (s <= 0) return '已到期';
      var h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), sec = s % 60;
      function p(n) { return n < 10 ? '0' + n : '' + n; }
      return p(h) + ':' + p(m) + ':' + p(sec);
    },

    phAddWin: function () {
      var self = this;
      var pat = document.getElementById('ph_win_pat').value;
      var min = parseInt(document.getElementById('ph_win_min').value, 10);
      var note = document.getElementById('ph_win_note').value;
      if (!pat) { self.msg('请填写放行路径', 2); return; }
      if (!min || min * 60 < 60) { self.msg('放行时长至少 1 分钟', 2); return; }
      self.api('add_prehook_pass_task', { pattern: pat, duration: min * 60, note: note }, function (r) {
        if (r && r.status) { self.msg('已创建临时放行任务，到期自动关闭', 1); self._phRenderWindows(self._phStatus); }
      });
    },

    phDelWin: function (id) {
      var self = this;
      self.api('del_prehook_pass_task', { id: id }, function (r) { if (r && r.status) { self.msg('已结束放行', 1); self._phRenderWindows(self._phStatus); } });
    },

    /* ================= 5. 拦截日志页面 ================= */
    _phRenderLogs: function (st) {
      var self = this;
      var ls = self._phLog;
      this.api('get_prehook_logs', {
        log_type: ls.log_type, action: ls.action, kw: ls.kw, p: ls.p, rows: ls.rows,
        start_ts: self._phRangeTs(ls.range)
      }, function (r) {
        if (!r || r.status === false) return;
        var h = '<div class="tg-sec"><div class="tg-sec-title">日志查看（【前置拦截日志】与【旧模式恢复日志】分开存储、分开筛选）</div>'
          + '<div class="tg-toolbar">'
          + '<div class="tg-filter-tabs">'
          + '<span class="' + (ls.log_type === 'prehook' ? 'on' : '') + '" onclick="tg._phSetLogType(\'prehook\')">前置拦截日志</span>'
          + '<span class="' + (ls.log_type === 'restore' ? 'on' : '') + '" onclick="tg._phSetLogType(\'restore\')">旧模式恢复日志</span>'
          + '<span class="' + (ls.log_type === 'all' ? 'on' : '') + '" onclick="tg._phSetLogType(\'all\')">全部合并</span>'
          + '</div></div>'
          + '<div class="tg-toolbar">'
          + '<select id="ph_log_act" class="tg-input" style="width:160px"><option value="">全部动作类型</option>';
        if (ls.log_type !== 'restore') {
          PH_ACT.forEach(function (a) { h += '<option value="' + a.key + '"' + (ls.action === a.key ? ' selected' : '') + '>' + a.label + '</option>'; });
        }
        if (ls.log_type !== 'prehook') {
          h += '<option value="restored"' + (ls.action === 'restored' ? ' selected' : '') + '>已事后恢复</option>'
            + '<option value="modified"' + (ls.action === 'modified' ? ' selected' : '') + '>文件被修改</option>'
            + '<option value="deleted"' + (ls.action === 'deleted' ? ' selected' : '') + '>文件被删除</option>';
        }
        h += '</select><select id="ph_log_range" class="tg-input" style="width:140px">'
          + '<option value="1h"' + (ls.range === '1h' ? ' selected' : '') + '>最近 1 小时</option>'
          + '<option value="today"' + (ls.range === 'today' ? ' selected' : '') + '>今天</option>'
          + '<option value="7d"' + (ls.range === '7d' ? ' selected' : '') + '>最近 7 天</option>'
          + '<option value="all"' + (ls.range === 'all' ? ' selected' : '') + '>全部时间</option></select>'
          + '<input id="ph_log_kw" class="tg-input tg-input-sm" placeholder="搜索路径 / 进程名 / 详情关键字" value="' + phEsc(ls.kw) + '">'
          + '<button class="tg-btn tg-btn-primary" onclick="tg.phLogSearch()">查询</button>'
          + '<button class="tg-btn" onclick="tg._phResetLog()">重置</button>'
          + '<button class="tg-btn tg-btn-success" style="margin-left:auto" onclick="tg.phExportLogs()">导出 CSV</button></div>';

        if (!r.rows.length) {
          h += '<div class="tg-empty">没有符合条件的日志记录</div>';
        } else {
          h += '<table class="tg-table"><colgroup><col style="width:150px"><col style="width:108px"><col style="width:105px"><col style="width:82px"><col><col style="width:135px"></colgroup>'
            + '<tr><th>时间</th><th>日志类别</th><th>动作</th><th>结果</th><th>路径</th><th>来源进程 / UID</th></tr>';
          r.rows.forEach(function (it) {
            var isPre = it.log_type === 'prehook';
            var typeTag = isPre ? phTag('前置拦截日志', 'tg-tag-red') : phTag('旧模式恢复', 'tg-tag-green');
            var resTag = isPre
              ? (it.verdict === 'deny' ? phTag('已拦截', 'tg-tag-red') : phTag(it.verdict, 'tg-tag-orange'))
              : (it.action === 'restored' ? phTag('已自动恢复', 'tg-tag-green') : phTag('发生篡改', 'tg-tag-orange'));
            var actName = it.action_label || PH_ACT_MAP[it.action] || it.action;
            h += '<tr><td>' + phEsc(self.fmt(it.ts)) + '</td><td>' + typeTag + '</td><td>' + phEsc(actName) + '</td><td>' + resTag + '</td>'
              + '<td class="ph-mono">' + phEsc(it.path) + '<div class="tg-muted" style="margin-top:2px">' + phEsc((it.reason || it.detail || '').slice(0, 80)) + '</div></td>'
              + '<td>' + (isPre ? phEsc((it.comm || '-') + (it.pid ? ' (' + it.pid + ')' : '')) + '<div class="tg-muted">UID ' + (it.uid || 0) + '</div>' : '<span class="tg-muted">基线巡检 / 事件监听</span>') + '</td></tr>';
          });
          h += '</table>';
          h += '<div class="tg-pager"><button class="tg-btn tg-btn-sm" ' + (r.page <= 1 ? 'disabled' : '') + ' onclick="tg.phLogPage(' + (r.page - 1) + ')">上一页</button>'
            + '<span class="info">第 ' + r.page + ' / ' + r.pages + ' 页，共 ' + r.total + ' 条</span>'
            + '<button class="tg-btn tg-btn-sm" ' + (r.page >= r.pages ? 'disabled' : '') + ' onclick="tg.phLogPage(' + (r.page + 1) + ')">下一页</button>'
            + '<select class="tg-input" style="width:95px;margin-left:10px" onchange="tg._phLog.rows=parseInt(this.value,10);tg._phLog.p=1;tg._phRenderLogs()">';
          [10, 20, 50, 100].forEach(function (n) {
            h += '<option value="' + n + '"' + (r.rows.length && n === ls.rows ? ' selected' : (ls.rows === n ? ' selected' : '')) + '>' + n + ' 条/页</option>';
          });
          h += '</select></div>';
        }
        h += '</div>';
        self.subHtml(h);
      });
    },

    _phRangeTs: function (range) {
      var now = Math.floor(Date.now() / 1000);
      if (range === '1h') return now - 3600;
      if (range === 'today') return now - (now + 8 * 3600) % 86400;
      if (range === '7d') return now - 7 * 86400;
      return 0;
    },

    _phSetLogType: function (t) {
      this._phLog.log_type = t; this._phLog.action = ''; this._phLog.p = 1;
      this._phRenderLogs(this._phStatus);
    },
    phLogSearch: function () {
      this._phLog.action = document.getElementById('ph_log_act').value;
      this._phLog.range = document.getElementById('ph_log_range').value;
      this._phLog.kw = document.getElementById('ph_log_kw').value;
      this._phLog.p = 1;
      this._phRenderLogs(this._phStatus);
    },
    _phResetLog: function () {
      this._phLog = { log_type: this._phLog.log_type, action: '', kw: '', range: 'today', p: 1, rows: 20 };
      this._phRenderLogs(this._phStatus);
    },
    phLogPage: function (p) {
      this._phLog.p = Math.max(1, p);
      this._phRenderLogs(this._phStatus);
    },
    phExportLogs: function () {
      var self = this;
      var ls = self._phLog;
      self.msg('正在生成 CSV 导出文件…', 16);
      this.api('export_prehook_logs', {
        log_type: ls.log_type, action: ls.action, kw: ls.kw, start_ts: self._phRangeTs(ls.range)
      }, function (r) {
        if (!r || r.status === false || !r.csv) return;
        var blob = new Blob([r.csv], { type: 'text/csv;charset=utf-8' });
        var url = URL.createObjectURL(blob);
        var a = document.createElement('a');
        a.href = url; a.download = r.filename || 'tamper_logs.csv';
        document.body.appendChild(a); a.click();
        setTimeout(function () { document.body.removeChild(a); URL.revokeObjectURL(url); }, 200);
        self.msg('已导出 ' + (r.count || 0) + ' 条日志', 1);
      });
    },

    /* ================= 6. 模拟攻击测试 ================= */
    _phRenderSim: function (st) {
      var defPath = '/www/wwwroot/demo/index.php';
      this.api('get_prehook_dirs', {}, function (dr) {
        var dirs = ((dr && dr.rows) || []).concat((dr && dr.site_rows) || []);
        if (dirs.length) defPath = dirs[0].path.replace(/\/$/, '') + '/index.php';
        var h = '<div class="tg-sec"><div class="tg-sec-title">模拟攻击测试（验证前置拦截是否生效）</div>'
          + '<div class="ph-inline-note">真实测试说明：选择「自动」或「强制真实测试」时，程序会在 /tmp 下创建隔离测试目录并临时下发单目录规则，派生子进程执行真实系统调用，检验内核是否返回 EPERM 且日志是否成功入库；全程不触碰任何真实站点文件，结束后自动清理。</div>'
          + '<div class="tg-form-row"><label>测试动作</label><div class="ctrl"><select id="ph_sim_act" class="tg-input tg-input-sm">';
        PH_ACT.forEach(function (a) { h += '<option value="' + a.key + '"' + (a.key === 'modify_file' ? ' selected' : '') + '>' + a.label + '</option>'; });
        h += '</select></div></div>'
          + '<div class="tg-form-row"><label>策略判定目标路径</label><div class="ctrl"><input id="ph_sim_path" class="tg-input" value="' + phEsc(defPath) + '"><span class="tg-hint">用于策略干跑判定矩阵（模拟路径不在保护目录内会显示路径未命中）</span></div></div>'
          + '<div class="tg-form-row"><label>模拟攻击来源</label><div class="ctrl">进程名 <input id="ph_sim_comm" class="tg-input" style="width:150px" value="attack_sim"> '
          + '进程路径 <input id="ph_sim_exe" class="tg-input" style="width:200px" value="/tmp/attack_sim.sh"> UID <input id="ph_sim_uid" class="tg-input" style="width:80px" value="1000"></div></div>'
          + '<div class="tg-form-row"><label>测试模式</label><div class="ctrl"><select id="ph_sim_mode" class="tg-input tg-input-sm">'
          + '<option value="auto">自动（前置拦截生效时执行真实攻击测试，否则策略干跑）</option>'
          + '<option value="dry">仅策略判定干跑（同时展示 9 类动作判定矩阵）</option>'
          + '<option value="real">强制真实攻击测试（未生效时仅给出提示与干跑结果）</option></select></div></div>'
          + '<div class="tg-toolbar"><button class="tg-btn tg-btn-primary" id="ph_sim_btn" onclick="tg.phRunSim()">发起模拟攻击测试</button></div></div>'
          + '<div id="ph_sim_out"></div>';
        tg.subHtml(h);
      });
    },

    phRunSim: function () {
      var self = this;
      var btn = document.getElementById('ph_sim_btn');
      if (btn) { btn.disabled = true; btn.innerHTML = '正在执行模拟攻击与策略下发（约 2~4 秒）…'; }
      var path = document.getElementById('ph_sim_path').value;
      var act = document.getElementById('ph_sim_act').value;
      this.api('simulate_prehook_attack', {
        path: path, action: act, comm: document.getElementById('ph_sim_comm').value,
        exe: document.getElementById('ph_sim_exe').value, uid: document.getElementById('ph_sim_uid').value,
        mode: document.getElementById('ph_sim_mode').value
      }, function (r) {
        if (btn) { btn.disabled = false; btn.innerHTML = '发起模拟攻击测试'; }
        if (!r || !r.result) return;
        var res = r.result;
        var h = '';
        if (res.mode === 'real') {
          var ok = res.pipeline_ok;
          h += '<div class="ph-banner ' + (ok ? 'ok' : 'err') + '"><div><b>' + (ok ? '✓ 全链路验证通过：内核已拦截且日志已入库' : '✕ 真实攻击测试结果未通过') + '</b><br>'
            + phEsc(res.message) + '　子进程返回：<span class="ph-mono">' + phEsc(res.syscall_detail || '-') + '</span>'
            + '　新增拦截日志：' + (res.logs_recorded || 0) + ' 条</div></div>';
        } else {
          var deny = res.verdict === 'deny';
          h += '<div class="ph-banner ' + (deny ? 'err' : 'warn') + '"><div><b>策略判定结论：' + (deny ? '拦截（DENY）' : '放行（ALLOW）') + '</b>　'
            + phEsc(res.reason) + '<br><span>' + phEsc(res.message || '') + '</span></div></div>';
        }
        // 判定步骤可视化（严格展示：路径匹配 → 后缀过滤 → 白名单校验 → 操作类型校验 → 放行/拒绝）
        var stageOrder = ['路径匹配', '后缀过滤', '白名单校验', '操作类型校验', '放行 / 拒绝'];
        var trMap = {};
        (res.trace || []).forEach(function (t) { trMap[t.stage] = t; });
        h += '<div class="tg-sec"><div class="tg-sec-title">判定链路追踪（严格按顺序短路判定）</div><div class="ph-steps">';
        var stKeys = ['path', 'suffix', 'whitelist', 'action', 'final'];
        for (var i = 0; i < stageOrder.length; i++) {
          var t = trMap[stKeys[i]];
          var cls = '';
          if (t) cls = (t.result === 'deny' ? 'hit' : (t.result === 'hit' || t.result === 'pass' ? 'pass' : 'cur'));
          h += '<div class="ph-step ' + cls + '" title="' + phEsc(t ? t.msg : '未执行（前序步骤已短路返回）') + '">'
            + (i + 1) + '. ' + stageOrder[i] + (t ? '：' + phEsc(t.msg.slice(0, 22)) : '') + '</div>';
          if (i < stageOrder.length - 1) h += '<span class="ph-arrow">→</span>';
        }
        h += '</div></div>';
        // 9 类动作矩阵
        if (res.matrix) {
          h += '<div class="tg-sec"><div class="tg-sec-title">9 类动作在当前策略下的判定矩阵</div>'
            + '<table class="tg-table"><tr><th>拦截动作</th><th>判定结果</th><th>判定阶段</th><th>原因</th></tr>';
          res.matrix.forEach(function (m) {
            h += '<tr><td>' + phEsc(m.label) + '</td><td>' + (m.verdict === 'deny' ? phTag('拦截', 'tg-tag-red') : phTag('放行', 'tg-tag-green'))
              + '</td><td class="ph-mono">' + phEsc(m.stage) + '</td><td>' + phEsc(m.reason) + '</td></tr>';
          });
          h += '</table></div>';
        }
        document.getElementById('ph_sim_out').innerHTML = h;
      });
    }
  };

  // 挂到全局 tg 对象上（原 tg.tab 会自动找到 render_prehook）
  if (typeof tg !== 'undefined') {
    for (var k in tgPrehook) {
      if (Object.prototype.hasOwnProperty.call(tgPrehook, k)) tg[k] = tgPrehook[k];
    }
    // 让原「告警记录」页也能友好显示前置拦截摘要标签（不覆盖原有逻辑）
    if (typeof tg.actionTag === 'function') {
      var origTag = tg.actionTag;
      tg.actionTag = function (action) {
        if (action === 'prehook_service_down') return phTag('拦截服务退出', 'tg-tag-red');
        if (action === 'prehook_unsupported') return phTag('前置不支持已回退', 'tg-tag-orange');
        if (action === 'prehook_backend_downgrade') return phTag('降级AppArmor', 'tg-tag-orange');
        if (String(action || '').indexOf('prehook_') === 0) {
          return phTag('前置:' + (PH_ACT_MAP[String(action).slice(8)] || '拦截'), 'tg-tag-red');
        }
        return origTag.call(this, action);
      };
    }
  }
  window.tgPrehook = tgPrehook;
})();
