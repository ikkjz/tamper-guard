(function () {
  'use strict';

  function $(sel, root) { return (root || document).querySelector(sel); }
  function $all(sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); }

  /* 1. 导航栏滚动与移动端菜单 */
  var nav = $('#topNav');
  var menuBtn = $('#menuBtn');
  var navLinks = $('#navLinks');

  function onScroll() {
    if (window.scrollY > 12) nav.classList.add('scrolled');
    else nav.classList.remove('scrolled');
  }
  window.addEventListener('scroll', onScroll, { passive: true });
  onScroll();

  if (menuBtn) {
    menuBtn.addEventListener('click', function () {
      var open = navLinks.classList.toggle('open');
      menuBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
    });
    $all('a', navLinks).forEach(function (a) {
      a.addEventListener('click', function () {
        navLinks.classList.remove('open');
        menuBtn.setAttribute('aria-expanded', 'false');
      });
    });
  }

  /* 2. 滚动渐显（无 IO 时直接全部可见，确保任何环境不白屏） */
  var reveals = $all('.reveal');
  if ('IntersectionObserver' in window) {
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) {
        if (e.isIntersecting) {
          e.target.classList.add('visible');
          io.unobserve(e.target);
        }
      });
    }, { threshold: 0.08, rootMargin: '0px 0px -30px 0px' });
    reveals.forEach(function (el) { io.observe(el); });
  } else {
    reveals.forEach(function (el) { el.classList.add('visible'); });
  }

  /* 3. 剪贴板复制（兼容非安全上下文与权限拒绝） */
  function copyText(text, done) {
    function fallback() {
      var ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      var ok = false;
      try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
      document.body.removeChild(ta);
      done(ok);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () { done(true); }, fallback);
    } else {
      fallback();
    }
  }

  function flashBtn(btn, textOk, textOrig) {
    btn.textContent = textOk;
    btn.classList.add('copied');
    setTimeout(function () {
      btn.textContent = textOrig;
      btn.classList.remove('copied');
    }, 1800);
  }

  $all('[data-copy-target]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var el = document.getElementById(btn.getAttribute('data-copy-target'));
      if (!el) return;
      copyText(el.textContent, function (ok) { flashBtn(btn, ok ? '已复制 ✓' : '请手动复制', '复制'); });
    });
  });

  $all('[data-copy-cmd]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      copyText(btn.getAttribute('data-copy-cmd'), function (ok) {
        flashBtn(btn, ok ? '已复制到剪贴板 ✓' : '复制失败', '复制安装命令');
      });
    });
  });

  /* 4. Hero 内核事件流（模拟演示） */
  var ktBody = $('#ktBody');
  if (ktBody) {
    var demoEvents = [
      { act: 'open_w', path: '/www/wwwroot/shop/index.php', pid: 4821, comm: 'bash', ok: false },
      { act: 'create', path: '/www/wwwroot/shop/upl_9f2.php', pid: 4833, comm: 'php-fpm', ok: false },
      { act: 'unlink', path: '/www/wwwroot/shop/.user.ini', pid: 4840, comm: 'rm', ok: false },
      { act: 'symlink', path: '/www/wwwroot/shop/.cache -> /etc', pid: 4844, comm: 'ln', ok: false },
      { act: 'setattr', path: '/www/wwwroot/shop/config.php', pid: 4849, comm: 'chmod', ok: false },
      { act: 'rename', path: 'index.php -> index.php.bak', pid: 4852, comm: 'mv', ok: false },
      { act: 'exec', path: '/usr/local/bin/deploy.sh', pid: 4861, comm: 'deploy', ok: true },
      { act: 'mkdir', path: '/www/wwwroot/shop/shell_dir', pid: 4870, comm: 'python3', ok: false }
    ];
    var evIdx = 0;
    var reducedMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    function pushEvent() {
      var now = new Date();
      var ts = ('0' + now.getHours()).slice(-2) + ':' + ('0' + now.getMinutes()).slice(-2) + ':' + ('0' + now.getSeconds()).slice(-2);
      var ev = demoEvents[evIdx % demoEvents.length];
      evIdx++;
      var line = document.createElement('div');
      line.className = 'kt-line';
      var statusHtml = ev.ok
        ? '<span class="allow">ALLOW</span>'
        : '<span class="blocked">DENY -EPERM</span>';
      line.innerHTML = '<span class="t">' + ts + '</span>' + statusHtml +
        ' <span style="color:#9ca3af">' + ev.act + '</span> <span class="p">' + ev.path + '</span>';
      ktBody.appendChild(line);
      while (ktBody.children.length > 5) ktBody.removeChild(ktBody.firstChild);
    }
    for (var k = 0; k < 5; k++) pushEvent();
    if (!reducedMotion) setInterval(pushEvent, 2400);
  }

  /* 5. 临时放行倒计时演示 */
  var cdEl = $('#demoCountdown');
  var cdBar = $('#demoTimerBar');
  if (cdEl && cdBar) {
    var totalSec = 300;
    var left = 299;
    setInterval(function () {
      left = left > 0 ? left - 1 : totalSec;
      var m = Math.floor(left / 60), s = left % 60;
      cdEl.textContent = ('0' + m).slice(-2) + ':' + ('0' + s).slice(-2);
      cdBar.style.width = (left / totalSec * 100).toFixed(1) + '%';
    }, 1000);
  }

  /* 6. 五阶段判定交互 */
  var steps = [
    {
      badge: 'STAGE 01', tag: 'MATCH', deny: false,
      title: '路径匹配 · 找到最具体的规则',
      desc: '将操作目标绝对路径与保护目录、排除目录逐一比对。单条目录规则优先级高于全局默认配置；多条目录同时命中时，路径前缀更长者优先，其次按优先级权重排序。',
      points: ['支持目录前缀边界校验，/www/a 不会误伤 /www/abc', '排除目录优先级最高，命中直接放行', '不在保护范围内的请求提前短路，性能开销极低'],
      code: 'event = {\n  "action": "modify_file",\n  "path": "/www/wwwroot/shop/index.php",\n  "comm": "php-fpm",\n  "uid": 1001\n}\n\nstage_1_path_match(event):\n  protected = "/www/wwwroot/shop"\n  rule_priority = "dir_rule"   # 高于全局\n  → 进入下一阶段: suffix_filter'
    },
    {
      badge: 'STAGE 02', tag: 'MATCH .php', deny: false,
      title: '后缀过滤 · 只关心需要保护的文件类型',
      desc: '如果规则配置了后缀白名单（如只保护 .php、.html），非匹配后缀的文件修改会被直接放行，避免缓存文件、图片上传或日志写入触发误拦截。重命名操作会同时检查源后缀与目标后缀。',
      points: ['留空后缀列表表示保护目录下所有文件', '重命名双向校验：防止把 shell.php 改名为 shell.txt 绕过', '支持点开头隐藏文件与多段后缀'],
      code: 'stage_2_suffix_filter(event, rule):\n  allowed_exts = ["php", "html", "conf"]\n\n  if event.action == "rename":\n      check(basename(event.src_path))\n      check(basename(event.dst_path))  # 目标后缀\n  else:\n      ext = get_ext(event.path)        # "php"\n\n  → "php" in allowed_exts: True\n  → 进入下一阶段: whitelist'
    },
    {
      badge: 'STAGE 03', tag: 'NO WHITELIST HIT', deny: false,
      title: '白名单校验 · 信任的人与程序畅通无阻',
      desc: '按顺序检查临时放行窗口、进程白名单（进程名或绝对路径）、用户/用户组白名单以及单文件白名单，全部支持通配符。内核侧通过预先换算的 UID/GID 与单调时钟截止时间在纳秒级完成校验。',
      points: ['临时放行按 CLOCK_MONOTONIC 判定，改系统时间无效', '用户组通配自动展开解析为内核 GID 列表', '白名单到期后下一次访问立即恢复拦截'],
      code: 'stage_3_whitelist(event, policy):\n  # 3.1 临时放行窗口 (allow_windows channel=prehook)\n  if active_window(event.path, now_mono_ns):\n      return ALLOW\n\n  # 3.2 进程 / UID / GID / 单文件\n  if match_glob(event.comm, policy.allow_comms):\n      return ALLOW\n  if event.uid in policy.allow_uids:    # 1001 not in {0, 33}\n      return ALLOW\n\n  → 未命中任何白名单\n  → 进入下一阶段: action_mask'
    },
    {
      badge: 'STAGE 04', tag: 'ACTION DENIED', deny: true,
      title: '操作类型校验 · 九类动作精确匹配掩码',
      desc: '将当前 LSM 钩子对应的操作映射到 9 类动作位掩码（创建文件、修改文件、删除文件、新建/删除文件夹、重命名、软链接、chmod、chown），检查该目录规则或全局默认配置是否允许此动作。',
      points: ['文件打开钩子仅在可写或截断标志打开时拦截，纯读取放行', 'chmod 与 chown 拆分为两个独立动作位', '目录规则未显式配置的项回落全局默认拦截动作'],
      code: 'stage_4_action_check(event, rule):\n  ACTION_MASK = {\n    "create_file": 1<<0, "modify_file": 1<<1,\n    "delete_file": 1<<2, ... , "chown": 1<<8\n  }\n\n  # modify_file → mask = 2\n  enabled_mask = rule.actions_mask   # 含 modify_file\n  if enabled_mask & ACTION_MASK["modify_file"]:\n      → 动作已被禁止，进入裁决'
    },
    {
      badge: 'STAGE 05', tag: 'DENY -EPERM', deny: true,
      title: '放行 / 拒绝 · 在内核里当场给出答案',
      desc: 'BPF LSM 程序直接返回 -EPERM（Operation not permitted），系统调用立即失败，文件内容保持原样。与此同时事件通过 Ring Buffer 异步推送至用户态守护入库、计入看板统计并按节流策略推送 Webhook 告警。',
      points: ['拒绝动作不依赖网络与用户态进程是否繁忙', 'Ringbuf 瞬时拥塞只丢日志、绝不放过非法写入', '所有拦截详情可在「拦截日志」页检索与导出 CSV'],
      code: 'verdict:\n  return BPF_LSM_MAC(-EPERM)\n  # → 业务进程 write() 收到 EPERM\n  # → 原文件 /www/wwwroot/shop/index.php 未被修改\n\nasync_ringbuf_event:\n  → loader 读取 NDJSON\n  → 写入 prehook_logs (action=modify_file, rule_id=12)\n  → stats 聚合计数 +1\n  → Webhook POST {"msg": "已拦截修改 index.php"}'
    }
  ];

  var plTabs = $all('.pl-tab');
  plTabs.forEach(function (tab) {
    tab.addEventListener('click', function () {
      var idx = parseInt(tab.getAttribute('data-step'), 10);
      plTabs.forEach(function (t) { t.classList.remove('active'); t.setAttribute('aria-selected', 'false'); });
      tab.classList.add('active');
      tab.setAttribute('aria-selected', 'true');
      var s = steps[idx];
      $('#plBadge').textContent = s.badge;
      $('#plTitle').textContent = s.title;
      $('#plDesc').textContent = s.desc;
      var tagEl = $('#plVerdictTag');
      tagEl.textContent = s.tag;
      tagEl.className = 'pl-verdict' + (s.deny ? ' deny' : '');
      $('#plCode').innerHTML = '';
      $('#plCode').appendChild(document.createTextNode(s.code));
      var ul = $('#plPoints');
      ul.innerHTML = '';
      s.points.forEach(function (p) {
        var li = document.createElement('li');
        li.textContent = p;
        ul.appendChild(li);
      });
    });
  });

  /* 7. 界面预览切换 */
  var shots = {
    ph_board: { url: 'Tamper Guard / 前置拦截模式 / 统计看板', cap: '拦截总量、近 7 日趋势与动作类型分布一屏掌握。' },
    ph_sim: { url: 'Tamper Guard / 前置拦截模式 / 模拟攻击测试', cap: '9 类动作矩阵模拟验证，直观展示每一步判定结果。' },
    ph_config: { url: 'Tamper Guard / 前置拦截模式 / 防护规则', cap: '总开关、默认拦截动作与各保护目录独立规则配置。' },
    ph_whitelist: { url: 'Tamper Guard / 前置拦截模式 / 白名单', cap: '5 类白名单分栏管理，自动拉取系统用户与用户组。' },
    ph_windows: { url: 'Tamper Guard / 前置拦截模式 / 临时放行', cap: '为发布任务设定时长与备注，实时倒计时到期自动失效。' },
    ph_logs: { url: 'Tamper Guard / 前置拦截模式 / 拦截日志', cap: '前置拦截与旧模式恢复日志清晰区分，支持筛选分页与 CSV 导出。' }
  };
  var scImage = $('#scImage');
  $all('.sc-item').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var key = btn.getAttribute('data-shot');
      if (!shots[key] || scImage.getAttribute('src').indexOf(key) !== -1) {
        $all('.sc-item').forEach(function (b) { b.classList.remove('active'); b.setAttribute('aria-selected', 'false'); });
        btn.classList.add('active');
        btn.setAttribute('aria-selected', 'true');
        return;
      }
      $all('.sc-item').forEach(function (b) { b.classList.remove('active'); b.setAttribute('aria-selected', 'false'); });
      btn.classList.add('active');
      btn.setAttribute('aria-selected', 'true');
      scImage.classList.add('fading');
      var nextSrc = 'assets/' + key + '.png';
      var pre = new Image();
      pre.onload = function () {
        scImage.src = nextSrc;
        $('#scUrl').textContent = shots[key].url;
        $('#scCaption').textContent = shots[key].cap;
        scImage.classList.remove('fading');
      };
      pre.onerror = function () { scImage.classList.remove('fading'); };
      pre.src = nextSrc;
    });
  });
  // 预加载其余截图
  window.addEventListener('load', function () {
    Object.keys(shots).forEach(function (k) { var im = new Image(); im.src = 'assets/' + k + '.png'; });
  });

  /* 7.5 数据库防篡改截图切换 */
  var dbShots = { dbg_board: 1, dbg_sources: 1, dbg_policies: 1, dbg_sim: 1 };
  var dbScImg = $('#dbScImage');
  $all('.db-sc-tab').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var key = btn.getAttribute('data-dbshot');
      if (!dbShots[key] || !dbScImg) return;
      $all('.db-sc-tab').forEach(function (b) { b.classList.remove('active'); });
      btn.classList.add('active');
      dbScImg.classList.add('fading');
      var pre = new Image();
      pre.onload = function () { dbScImg.src = 'assets/' + key + '.png'; dbScImg.classList.remove('fading'); };
      pre.onerror = function () { dbScImg.classList.remove('fading'); };
      pre.src = 'assets/' + key + '.png';
    });
  });

  /* 8. 快速开始代码 Tab */
  var codes = {
    install: [
      { t: '# 在 Linux 服务器（支持宝塔面板）以 root 执行\n', c: 'c-c' },
      { t: 'curl -fsSL https://raw.githubusercontent.com/ikkjz/\\\ntamper-guard/main/install.sh | sudo bash\n\n', c: 'c-g' },
      { t: '# 常用可选参数（用 bash -s -- 传参）：\n', c: 'c-c' },
      { t: '# 只打前置拦截补丁，不改动原插件主体\n', c: 'c-c' },
      { t: 'curl -fsSL https://raw.githubusercontent.com/ikkjz/\\\ntamper-guard/main/install.sh | sudo bash -s -- --prehook-only\n\n', c: 'c-b' },
      { t: '# 先预检，不写入任何文件\n', c: 'c-c' },
      { t: 'curl -fsSL https://raw.githubusercontent.com/ikkjz/\\\ntamper-guard/main/install.sh | sudo bash -s -- --dry-run', c: 'c-b' }
    ],
    manual: [
      { t: '# 1. 克隆仓库并进入目录\n', c: 'c-c' },
      { t: 'git clone https://github.com/ikkjz/tamper-guard.git\ncd tamper-guard\n\n', c: 'c-g' },
      { t: '# 2. 预检目标插件目录（默认宝塔路径）\n', c: 'c-c' },
      { t: 'python3 prehook_upgrade/apply_upgrade.py \\\n  --target /www/server/panel/plugin/tamper_guard --dry-run\n\n', c: '' },
      { t: '# 3. 正式集成（自动备份 + 幂等数据库迁移）\n', c: 'c-c' },
      { t: 'python3 prehook_upgrade/apply_upgrade.py \\\n  --target /www/server/panel/plugin/tamper_guard\n\n', c: 'c-g' },
      { t: '# 4. 在目标 Linux 编译 eBPF 产物\n', c: 'c-c' },
      { t: 'bash prehook_upgrade/ebpf/build.sh', c: '' }
    ],
    dbguard: [
      { t: '# 已装过防篡改插件？只补数据库防篡改模块：\n', c: 'c-c' },
      { t: 'curl -fsSL https://raw.githubusercontent.com/ikkjz/\\\ntamper-guard/main/install.sh | sudo bash -s -- --dbg-only\n\n', c: 'c-g' },
      { t: '# 面板中添加实例后可一键开启本地代理端口（默认 MySQL 13306 / PG 15432）\n', c: 'c-c' },
      { t: '# 然后把 WordPress wp-config.php 中的数据库连接改为代理端口：\n', c: 'c-c' },
      { t: "define('DB_HOST', '127.0.0.1:13306');   // 原值为 127.0.0.1:3306\n\n", c: 'c-b' },
      { t: '# 回滚数据库防篡改补丁（不动业务库数据）：\n', c: 'c-c' },
      { t: 'curl -fsSL https://raw.githubusercontent.com/ikkjz/\\\ntamper-guard/main/install.sh | sudo bash -s -- --rollback-dbg', c: '' }
    ],
    mail: [
      { t: '# 已装过防篡改插件？只补邮件提醒模块（纯标准库 SMTP）：\n', c: 'c-c' },
      { t: 'curl -fsSL https://raw.githubusercontent.com/ikkjz/\\\ntamper-guard/main/install.sh | sudo bash -s -- --mail-only\n\n', c: 'c-g' },
      { t: '# 宝塔面板 → 服务器防篡改 →「邮件通知」：\n', c: 'c-c' },
      { t: '# 1) 选 QQ / 163 / 企业邮 / Gmail 预设  2) 填授权码与收件人\n', c: 'c-c' },
      { t: '# 3) 点「发送测试邮件」验证收信，之后篡改自动发邮件\n\n', c: 'c-c' },
      { t: '# 回滚邮件提醒补丁（不影响前置与数据库防护）：\n', c: 'c-c' },
      { t: 'curl -fsSL https://raw.githubusercontent.com/ikkjz/\\\ntamper-guard/main/install.sh | sudo bash -s -- --rollback-mail', c: '' }
    ],
    online: [
      { t: '# 已装过防篡改插件？只补在线更新与补丁中心（含隐私协议）：\n', c: 'c-c' },
      { t: 'curl -fsSL https://raw.githubusercontent.com/ikkjz/\\\ntamper-guard/main/install.sh | sudo bash -s -- --online-only\n\n', c: 'c-g' },
      { t: '# 宝塔面板 → 服务器防篡改 →「在线更新与补丁」：\n', c: 'c-c' },
      { t: '# 1) 首次使用阅读并同意隐私协议  2) 配置仓库/分支/补丁目录\n', c: 'c-c' },
      { t: '# 3) GitHub 补丁中心预检并应用 .diff/.patch  4) 一键检查更新与回滚\n\n', c: 'c-c' },
      { t: '# 全量安装时可加 --no-online 跳过；回滚用 --rollback-online：\n', c: 'c-c' },
      { t: 'curl -fsSL https://raw.githubusercontent.com/ikkjz/\\\ntamper-guard/main/install.sh | sudo bash -s -- --rollback-online\n\n', c: '' },
      { t: '# 面板更新指令（SSH / 定时任务，与面板共用引擎与隐私状态）：\n', c: 'c-c' },
      { t: 'curl -fsSL https://raw.githubusercontent.com/ikkjz/\\\ntamper-guard/main/update.sh | sudo bash\n\n', c: 'c-g' },
      { t: '# 检查 / 列补丁 / 打补丁 / 回滚 / 非交互同意隐私协议：\n', c: 'c-c' },
      { t: 'python3 /www/server/panel/plugin/tamper_guard/tg_ctl.py update check --json\n', c: '' },
      { t: 'python3 /www/server/panel/plugin/tamper_guard/tg_ctl.py update patch <path> --sha256 <hex>\n', c: '' },
      { t: 'python3 /www/server/panel/plugin/tamper_guard/tg_ctl.py update rollback', c: '' }
    ],
    rollback: [
      { t: '# 一键回滚前置拦截补丁（恢复 4 个原文件 + 自检封存 + 重启守护）\n', c: 'c-c' },
      { t: 'curl -fsSL https://raw.githubusercontent.com/ikkjz/tamper-guard/main/install.sh \\\n  | sudo bash -s -- --rollback-prehook\n\n', c: 'c-g' },
      { t: '# 或者使用安装时自动生成的备份目录精确回滚：\n', c: 'c-c' },
      { t: 'python3 prehook_upgrade/apply_upgrade.py \\\n  --rollback /www/server/panel/plugin/tamper_guard_prehook_backup_<时间戳> \\\n  --target /www/server/panel/plugin/tamper_guard\n\n', c: '' },
      { t: '# 回滚不删除原有基线、不破坏历史告警与数据库记录', c: 'c-c' }
    ]
  };

  var codeBlock = $('#codeBlock');
  var cwCopyBtn = $('#cwCopyBtn');
  var curCodeKey = 'install';

  function renderCode(key) {
    curCodeKey = key;
    codeBlock.innerHTML = '';
    codes[key].forEach(function (seg) {
      var span = document.createElement('span');
      if (seg.c) span.className = seg.c;
      span.textContent = seg.t;
      codeBlock.appendChild(span);
    });
  }
  renderCode('install');

  $all('.cw-tab').forEach(function (tab) {
    tab.addEventListener('click', function () {
      $all('.cw-tab').forEach(function (t) { t.classList.remove('active'); t.setAttribute('aria-selected', 'false'); });
      tab.classList.add('active');
      tab.setAttribute('aria-selected', 'true');
      renderCode(tab.getAttribute('data-code'));
    });
  });

  if (cwCopyBtn) {
    cwCopyBtn.addEventListener('click', function () {
      var raw = codes[curCodeKey].map(function (s) { return s.t; }).join('');
      copyText(raw, function (ok) { flashBtn(cwCopyBtn, ok ? '已复制 ✓' : '复制失败', '复制代码'); });
    });
  }

  /* 8.5 补丁开发专区代码示例 */
  var devCodes = {
    gen: [
      { t: '# 1) 准备两份当前插件源码（a 原样，b 用于修改）\n', c: 'c-c' },
      { t: 'WORK=/tmp/tg_patch_dev && rm -rf "$WORK" && mkdir -p "$WORK"\n', c: '' },
      { t: 'cp -r /www/server/panel/plugin/tamper_guard "$WORK/a"\n', c: '' },
      { t: 'cp -r /www/server/panel/plugin/tamper_guard "$WORK/b"\n\n', c: '' },
      { t: '# 2) 在 b 中改完后生成标准 unified diff\n', c: 'c-c' },
      { t: 'cd "$WORK" && diff -u a/tg_core.py b/tg_core.py > fix.diff\n\n', c: 'c-g' },
      { t: '# 3) 新建文件：把文件头改为 --- /dev/null\n', c: 'c-c' },
      { t: 'diff -u a/static/js/probe.js b/static/js/probe.js \\\n  | sed \'1s|^--- a/|--- /dev/null|; 2s|^+++ b/|+++ b/|\' > probe.diff\n\n', c: '' },
      { t: '# 4) 提交到 prehook_upgrade/patches/ 并公示 SHA256\n', c: 'c-c' },
      { t: 'sha256sum prehook_upgrade/patches/20270102_probe.diff', c: 'c-b' }
    ],
    check: [
      { t: '# dry_run：只做全文件上下文预检，不写盘\n', c: 'c-c' },
      { t: "r = ou.apply_patch_text(diff, plugin, dry_run=True)\n", c: '' },
      { t: "assert r['ok'], r['error']\n\n", c: 'c-g' },
      { t: '# 正式应用：自动备份 + tg_manifest.json + self-seal\n', c: 'c-c' },
      { t: 'r = ou.apply_patch_text(diff, plugin)\n', c: '' },
      { t: "print(r['changed'], r['backup_dir'])\n\n", c: 'c-b' },
      { t: '# 回滚：还原 backed / deleted，删除补丁新建的 created\n', c: 'c-c' },
      { t: "ok, msg = ou.rollback_patch_backup(r['backup_dir'], plugin)\n", c: '' },
      { t: 'assert ok, msg', c: 'c-g' }
    ],
    integrate: [
      { t: '# 集成级补丁：先内存预检，再正式安装\n', c: 'c-c' },
      { t: 'python3 prehook_upgrade/apply_online_upgrade.py \\\n  --target /www/server/panel/plugin/tamper_guard --dry-run\n', c: 'c-g' },
      { t: 'python3 prehook_upgrade/apply_online_upgrade.py \\\n  --target /www/server/panel/plugin/tamper_guard\n\n', c: 'c-g' },
      { t: '# 逐字节回滚到安装前备份\n', c: 'c-c' },
      { t: 'python3 prehook_upgrade/apply_online_upgrade.py \\\n  --target /www/server/panel/plugin/tamper_guard \\\n  --rollback <备份目录>\n\n', c: '' },
      { t: '# 新增能力后同步 _UPGRADE_CHAIN 与 install.sh，并跑全套测试\n', c: 'c-c' },
      { t: 'python -m pytest prehook_upgrade/tests -q', c: 'c-b' }
    ]
  };
  var devCodeBlock = $('#devCodeBlock');
  var devCopyBtn = $('#devCopyBtn');
  var curDevCodeKey = 'gen';

  function renderDevCode(key) {
    curDevCodeKey = key;
    devCodeBlock.innerHTML = '';
    devCodes[key].forEach(function (seg) {
      var span = document.createElement('span');
      if (seg.c) span.className = seg.c;
      span.textContent = seg.t;
      devCodeBlock.appendChild(span);
    });
  }
  if (devCodeBlock) {
    renderDevCode('gen');
    $all('[data-devcode]').forEach(function (tab) {
      tab.addEventListener('click', function () {
        $all('[data-devcode]').forEach(function (t) { t.classList.remove('active'); t.setAttribute('aria-selected', 'false'); });
        tab.classList.add('active');
        tab.setAttribute('aria-selected', 'true');
        renderDevCode(tab.getAttribute('data-devcode'));
      });
    });
    if (devCopyBtn) {
      devCopyBtn.addEventListener('click', function () {
        var raw = devCodes[curDevCodeKey].map(function (s) { return s.t; }).join('');
        copyText(raw, function (ok) { flashBtn(devCopyBtn, ok ? '已复制 ✓' : '复制失败', '复制代码'); });
      });
    }
  }

  /* 9. FAQ 手风琴 */
  $all('.faq-item').forEach(function (item) {
    var btn = $('.faq-q', item);
    btn.addEventListener('click', function () {
      var isOpen = item.classList.contains('open');
      $all('.faq-item').forEach(function (it) {
        it.classList.remove('open');
        $('.faq-q', it).setAttribute('aria-expanded', 'false');
      });
      if (!isOpen) {
        item.classList.add('open');
        btn.setAttribute('aria-expanded', 'true');
      }
    });
  });
})();
