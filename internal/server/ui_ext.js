// argus UI 扩展（服务端注入，勿手改——源码在 internal/server/ui_ext.go）。
// 作用：在任务看板的「探索链路」tab 旁插入「探索图谱」按钮，点击跳转
// /api/tasks/{id}/graph-view（ARTEX 风格探索图谱查看页）。
(function () {
  if (window.__argusUiExt) return;
  window.__argusUiExt = true;

  function authHeaders() {
    try {
      var t = localStorage.getItem('ap_token');
      return t ? { 'Authorization': 'Bearer ' + t } : {};
    } catch (e) { return {}; }
  }

  // 当前看板对应的任务 id：优先 URL 里的项目号 → 该项目最新任务；
  // 无项目号则取全局最新任务。
  function resolveTaskId() {
    var m = location.pathname.match(/(\d+)(?:\/[^\/]*)?$/);
    var pid = null;
    var g = location.pathname.match(/\/graph\/(\d+)/);
    if (g) pid = g[1];
    var q = new URLSearchParams(location.search);
    if (q.get('project_id')) pid = q.get('project_id');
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

  function insertButton(tabEl) {
    if (document.getElementById('argus-graph-btn')) return;
    var btn = tabEl.cloneNode(true);
    btn.id = 'argus-graph-btn';
    btn.textContent = '探索图谱';
    btn.removeAttribute('aria-selected');
    btn.style.cursor = 'pointer';
    btn.addEventListener('click', function () {
      resolveTaskId().then(function (tid) {
        if (tid) location.href = '/api/tasks/' + tid + '/graph-view';
      });
    });
    if (tabEl.nextSibling) tabEl.parentNode.insertBefore(btn, tabEl.nextSibling);
    else tabEl.parentNode.appendChild(btn);
  }

  function findTabs() {
    var out = [];
    document.querySelectorAll('.el-tabs__item, [role="tab"]').forEach(function (el) {
      if (el.textContent.trim() === '探索链路') out.push(el);
    });
    // 兜底：任意叶子元素文本精确等于「探索链路」
    if (!out.length) {
      document.querySelectorAll('div,span,button,a').forEach(function (el) {
        if (!el.children.length && el.textContent.trim() === '探索链路') out.push(el);
      });
    }
    return out;
  }

  function tick() {
    findTabs().forEach(insertButton);
  }

  var obs = new MutationObserver(function () { setTimeout(tick, 120); });
  obs.observe(document.documentElement, { childList: true, subtree: true });
  tick();
  setInterval(tick, 2000); // SPA 重渲染兜底
})();
