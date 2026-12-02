// argus UI 扩展（服务端注入，勿手改——源码在 internal/server/ui_ext.go）。
//
// 形态：在任务看板的视图切换单选组（执行视图/探索链路）里，DOM 流内
// 插入第三个同款单选项「探索图谱」——点击后激活态（is-active）转移到
// 它身上、看板原生内容隐藏、图谱容器原地显示；点执行视图/探索链路即
// 恢复。与原生视图切换完全同构，不是弹层。
//
// 抗 Vue 重渲染：SPA（预构建 dist，无源码）日志轮询会反复重渲染
// radio 组与内容区——MutationObserver（100ms 内）+ 1.5s interval 双兜底：
//   1. 按钮被移除 → 重新插入；激活态被 Vue 按自身状态改回 → 移回我们
//   2. 图谱视图期间，原生内容被重建露出 → 重新隐藏；图谱容器被移除
//      → 原样接回（内容还在内存，不重新 mount）
(function () {
  if (window.__argusUiExt) return;
  window.__argusUiExt = true;

  var graphOn = false;   // 探索图谱视图是否激活
  var paneEl = null;     // 图谱容器
  var hiddenEls = [];    // 被隐藏的看板原生内容

  function authHeaders() {
    try {
      var t = localStorage.getItem('ap_token');
      return t ? { 'Authorization': 'Bearer ' + t } : {};
    } catch (e) { return {}; }
  }

  function realRadios() {
    return [...document.querySelectorAll('.el-radio-button')].filter(function (r) {
      var inner = r.querySelector('.el-radio-button__inner');
      if (!inner) return false;
      var t = inner.textContent.trim();
      return r.id !== 'argus-graph-radio' && (t === '执行视图' || t === '探索链路');
    });
  }

  function exploreRadio() {
    return realRadios().find(function (r) {
      return ((r.querySelector('.el-radio-button__inner') || {}).textContent || '').trim() === '探索链路';
    });
  }

  function resolveTaskId() {
    var q = new URLSearchParams(location.search);
    var m = location.pathname.match(/(?:task|graph)\/(\d+)/);
    var pid = q.get('project_id') || (m ? m[1] : null);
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

  function pageEl() {
    var rg = document.querySelector('.el-radio-group');
    return rg ? rg.closest('.page') : null;
  }
  function titleEl(page) {
    return page ? page.querySelector('.page-title') : null;
  }

  // 隐藏看板原生视图内容（保留 page-title 与我们的图谱容器）
  function hideBoard(page) {
    hiddenEls = [];
    [...page.children].forEach(function (c) {
      if (c === titleEl(page) || c === paneEl) return;
      hiddenEls.push({ el: c, d: c.style.display || '' });
      c.style.display = 'none';
    });
  }
  function unhideBoard() {
    hiddenEls.forEach(function (h) { h.el.style.display = h.d; });
    hiddenEls = [];
    if (paneEl && paneEl.parentNode) paneEl.remove();
    paneEl = null;
  }

  // 激活蓝色来自 Element Plus 的「:checked input + inner」选择器，克隆体已
  // 删 input，靠 class 出不来——把页面上任一真实激活钮的计算样式刷到
  // 我们的 inner 上（跟随主题色），失活时清掉。
  function paintActive(on) {
    var mine = document.getElementById('argus-graph-radio');
    if (!mine) return;
    var inner = mine.querySelector('.el-radio-button__inner') || mine;
    if (!on) {
      inner.style.background = ''; inner.style.color = '';
      inner.style.borderColor = ''; inner.style.boxShadow = '';
      return;
    }
    var ref = document.querySelector('.el-radio-button.is-active:not(#argus-graph-radio) .el-radio-button__inner');
    if (!ref) return;
    var cs = getComputedStyle(ref);
    inner.style.background = cs.backgroundColor;
    inner.style.color = cs.color;
    inner.style.borderColor = cs.borderColor;
    inner.style.boxShadow = cs.boxShadow;
  }

  function activate(page, taskId) {
    graphOn = true;
    // 激活态转移：与原生视图切换同构
    realRadios().forEach(function (r) { r.classList.remove('is-active'); });
    var mine = document.getElementById('argus-graph-radio');
    if (mine) mine.classList.add('is-active');
    paintActive(true);
    hideBoard(page);
    paneEl = document.createElement('div');
    // 显式高度（非 min-height）：百分比高度的解析要求父级有确定高度
    paneEl.style.cssText = 'margin:8px 16px;height:calc(100vh - 190px);' +
      'position:relative;overflow:hidden;border-radius:8px;background:#f6f7fb;';
    page.appendChild(paneEl);
    ArgusGraphViewer.mount(paneEl, String(taskId));
  }

  function deactivate() {
    graphOn = false;
    var mine = document.getElementById('argus-graph-radio');
    if (mine) mine.classList.remove('is-active');
    paintActive(false);
    var er = exploreRadio();
    if (er) er.classList.add('is-active');
    unhideBoard();
  }

  function insertRadio() {
    var er = exploreRadio();
    if (!er) return;
    var mine = document.getElementById('argus-graph-radio');
    if (mine && mine.isConnected) return;
    if (mine) mine.remove(); // 残留的游离节点
    var clone = er.cloneNode(true);
    clone.id = 'argus-graph-radio';
    clone.classList.remove('is-active');
    var inner = clone.querySelector('.el-radio-button__inner');
    if (inner) inner.textContent = '探索图谱';
    // 去掉内部 radio input：避免与 Vue 单选状态互相干扰（点击只走我们的 handler）
    clone.querySelectorAll('input').forEach(function (i) { i.remove(); });
    if (er.nextSibling) er.parentNode.insertBefore(clone, er.nextSibling);
    else er.parentNode.appendChild(clone);
    clone.addEventListener('click', function (e) {
      e.stopPropagation();
      var page = pageEl();
      if (!page) return;
      if (graphOn) { deactivate(); return; }
      resolveTaskId().then(function (tid) {
        if (!tid) return;
        var p2 = pageEl();
        if (p2) activate(p2, tid);
      });
    });
  }

  function tick() {
    insertRadio();
    if (!graphOn) return;
    var page = pageEl();
    var mine = document.getElementById('argus-graph-radio');
    if (!page || !mine) { deactivate(); return; } // 路由切走：退出图谱视图
    // 图谱视图激活期间：原生内容保持隐藏、激活态留在我们这、容器被移除则接回
    [...page.children].forEach(function (c) {
      if (c === titleEl(page) || c === paneEl) return;
      if (c.style.display !== 'none') c.style.display = 'none';
    });
    if (paneEl && !paneEl.isConnected) page.appendChild(paneEl);
    realRadios().forEach(function (r) { r.classList.remove('is-active'); });
    mine.classList.add('is-active');
    paintActive(true);
  }

  // 点击原生单选项 = 用户要切回执行视图/探索链路 → 退出图谱视图
  document.addEventListener('click', function (e) {
    if (!graphOn) return;
    var t = e.target && e.target.closest ? e.target.closest('.el-radio-button') : null;
    if (t && t.id !== 'argus-graph-radio') deactivate();
  }, true);

  new MutationObserver(function () { setTimeout(tick, 100); })
    .observe(document.documentElement, { childList: true, subtree: true });
  setInterval(tick, 1500);
  tick();
})();
