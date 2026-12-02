// argus UI 扩展（服务端注入，勿手改——源码在 internal/server/ui_ext.go）。
// 作用：在任务看板的视图切换单选组（执行视图/探索链路）旁加入同级
// 「探索图谱」视图项——点击在看板内容区内渲染 ARTEX 风格探索图谱
// （ArgusGraphViewer.mount），与执行视图/探索链路同一呈现方式。
(function () {
  if (window.__argusUiExt) return;
  window.__argusUiExt = true;

  var graphOn = false;   // 探索图谱视图是否激活
  var paneEl = null;     // 我们插入的图谱容器
  var hiddenEls = [];    // 被我们隐藏的看板原生内容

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
      return (r.querySelector('.el-radio-button__inner') || {}).textContent?.trim?.() === '探索链路'
        || (r.textContent || '').indexOf('探索链路') >= 0;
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

  function activate(page, taskId) {
    graphOn = true;
    // 单选组激活态转移
    realRadios().forEach(function (r) { r.classList.remove('is-active'); });
    var mine = document.getElementById('argus-graph-radio');
    if (mine) mine.classList.add('is-active');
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
    var er = exploreRadio();
    if (er) er.classList.add('is-active');
    unhideBoard();
  }

  function insertRadio() {
    var er = exploreRadio();
    if (!er) return;
    if (document.getElementById('argus-graph-radio')) return;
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
        activate(page, tid);
      });
    });
  }

  function tick() {
    insertRadio();
    if (!graphOn) return;
    // 图谱视图激活期间：保证原生视图保持隐藏、激活态留在我们的项上
    var page = pageEl();
    if (page) {
      [...page.children].forEach(function (c) {
        if (c === titleEl(page) || c === paneEl) return;
        if (c.style.display !== 'none') c.style.display = 'none';
      });
    }
    realRadios().forEach(function (r) { r.classList.remove('is-active'); });
    var mine = document.getElementById('argus-graph-radio');
    if (mine) mine.classList.add('is-active');
  }

  var obs = new MutationObserver(function () { setTimeout(tick, 120); });
  obs.observe(document.documentElement, { childList: true, subtree: true });
  // 点击真实单选项 = 用户想看执行视图/探索链路 → 退出图谱视图
  document.addEventListener('click', function (e) {
    if (!graphOn) return;
    var t = e.target && e.target.closest ? e.target.closest('.el-radio-button') : null;
    if (t && t.id !== 'argus-graph-radio') deactivate();
  }, true);
  tick();
  setInterval(tick, 2000);
})();
