// argus UI 扩展（服务端注入，勿手改——源码在 internal/server/ui_ext.go）。
//
// 设计要点：前端是预构建 Vue SPA（无源码），直接往 .page 里插节点会被
// Vue 重渲染（日志轮询等）移除或冲掉内联样式。因此全部用 body 级
// position:fixed 元素，位置靠测量锚点元素（getBoundingClientRect）得出：
//   1. 「探索图谱」按钮——固定在「探索链路」单选钮右侧，样式逐帧对齐
//   2. 图谱覆盖层——点击弹出，精确覆盖内容区（main.el-main），内嵌
//      ArgusGraphViewer 渲染的探索图谱；✕ 返回看板 即关闭
// 800ms 心跳重定位：覆盖侧边栏折叠、窗口缩放、SPA 路由切换。
(function () {
  if (window.__argusUiExt) return;
  window.__argusUiExt = true;

  var btnEl = null;      // 「探索图谱」按钮（body 级 fixed）
  var overlayEl = null;  // 图谱覆盖层（body 级 fixed）
  var hostEl = null;     // 覆盖层内的图谱挂载点

  function authHeaders() {
    try {
      var t = localStorage.getItem('ap_token');
      return t ? { 'Authorization': 'Bearer ' + t } : {};
    } catch (e) { return {}; }
  }

  // 锚点：看板视图切换组里的「探索链路」单选钮
  function anchorRadio() {
    var all = document.querySelectorAll('.el-radio-button');
    for (var i = 0; i < all.length; i++) {
      var inner = all[i].querySelector('.el-radio-button__inner');
      var t = ((inner || all[i]).textContent || '').trim();
      if (t === '探索链路') return all[i];
    }
    return null;
  }

  // 内容区：覆盖层要对齐的矩形
  function contentRect() {
    var m = document.querySelector('main.el-main') || document.querySelector('.el-main');
    return m ? m.getBoundingClientRect() : null;
  }

  function resolveTaskId() {
    var m = location.pathname.match(/(?:task|graph)\/(\d+)/);
    var pid = m ? m[1] : (new URLSearchParams(location.search).get('project_id') || null);
    var url = '/api/tasks';
    if (pid) url += '?project_id=' + pid;
    return fetch(url, { headers: authHeaders() })
      .then(function (r) { return r.json(); })
      .then(function (list) {
        if (!Array.isArray(list) || !list.length) return null;
        return list[0].id;
      })
      .catch(function () { return null; });
  }

  // ArgusGraphViewer 未就绪时（defer 脚本极端情况下晚于首次点击）动态补载
  function ensureViewer(cb) {
    if (window.ArgusGraphViewer) { cb(); return; }
    var s = document.createElement('script');
    s.src = '/argus-graph-viewer.js';
    s.onload = function () { cb(); };
    document.head.appendChild(s);
  }

  function closeOverlay() {
    if (overlayEl) { overlayEl.remove(); overlayEl = null; hostEl = null; }
    syncBtnStyle();
  }

  function toggle() {
    if (overlayEl) { closeOverlay(); return; }
    resolveTaskId().then(function (tid) {
      if (!tid) { console.warn('[argus-ui-ext] 未找到项目下的任务'); return; }
      var cr = contentRect();
      if (!cr) return;
      overlayEl = document.createElement('div');
      overlayEl.style.cssText = 'position:fixed;z-index:2500;background:#f6f7fb;' +
        'display:flex;flex-direction:column;border-radius:10px;overflow:hidden;' +
        'box-shadow:0 8px 32px rgba(15,23,42,.28);';
      var head = document.createElement('div');
      head.style.cssText = 'display:flex;align-items:center;gap:10px;padding:10px 16px;' +
        'background:#fff;border-bottom:1px solid #e2e8f0;';
      head.innerHTML = '<b style="font-size:15px">探索图谱</b><span style="flex:1"></span>';
      var close = document.createElement('button');
      close.textContent = '✕ 返回看板';
      close.style.cssText = 'border:1px solid #e2e8f0;background:#fff;border-radius:7px;' +
        'padding:5px 12px;cursor:pointer;font-size:13px;';
      close.addEventListener('click', closeOverlay);
      head.appendChild(close);
      overlayEl.appendChild(head);
      hostEl = document.createElement('div');
      hostEl.style.cssText = 'flex:1;position:relative;overflow:hidden;';
      overlayEl.appendChild(hostEl);
      document.body.appendChild(overlayEl);
      positionOverlay();
      ensureViewer(function () {
        window.ArgusGraphViewer.mount(hostEl, String(tid));
      });
    });
  }

  function positionOverlay() {
    if (!overlayEl) return;
    var cr = contentRect();
    if (!cr) return;
    overlayEl.style.left = cr.left + 'px';
    overlayEl.style.top = cr.top + 'px';
    overlayEl.style.width = cr.width + 'px';
    overlayEl.style.height = cr.height + 'px';
  }

  // 按钮位置与样式：每帧从锚点 radio 实测（开启态时拷贝激活样式）
  function syncBtn() {
    var a = anchorRadio();
    if (!a) {
      if (btnEl) btnEl.style.display = 'none';
      return;
    }
    if (!btnEl) {
      btnEl = document.createElement('div');
      btnEl.id = 'argus-graph-btn';
      btnEl.textContent = '探索图谱';
      btnEl.style.cssText = 'position:fixed;z-index:2000;cursor:pointer;white-space:nowrap;' +
        'user-select:none;display:none;box-sizing:border-box;text-align:center;';
      btnEl.addEventListener('click', toggle);
      document.body.appendChild(btnEl);
    }
    var r = a.getBoundingClientRect();
    var inner = a.querySelector('.el-radio-button__inner') || a;
    var cs = getComputedStyle(inner);
    btnEl.style.display = 'block';
    btnEl.style.left = (r.right + 10) + 'px';
    btnEl.style.top = r.top + 'px';
    btnEl.style.height = r.height + 'px';
    btnEl.style.padding = '0 14px';
    btnEl.style.fontSize = cs.fontSize;
    // 开启态拷贝「激活中」radio 的样式，让按钮呈现为当前视图
    var srcEl = overlayEl
      ? (document.querySelector('.el-radio-button.is-active .el-radio-button__inner') || inner)
      : inner;
    var scs = getComputedStyle(srcEl);
    btnEl.style.lineHeight = r.height + 'px';
    btnEl.style.color = scs.color;
    btnEl.style.background = scs.backgroundColor;
    btnEl.style.border = scs.border;
    btnEl.style.borderRadius = scs.borderRadius;
    btnEl.style.fontWeight = scs.fontWeight;
  }

  window.addEventListener('resize', function () {
    syncBtn();
    positionOverlay();
  });
  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') closeOverlay();
  });
  setInterval(function () { syncBtn(); positionOverlay(); }, 800);
  syncBtn();
})();
