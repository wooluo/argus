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
    // 独立元素（不克隆 tab）——克隆体会继承 Element Plus 的 tab 语义，
    // 点击会被 SPA 当成 tab 切换截胡
    var btn = document.createElement('span');
    btn.id = 'argus-graph-btn';
    btn.textContent = '探索图谱';
    btn.style.cssText = 'display:inline-block;padding:0 20px;height:40px;line-height:40px;' +
      'cursor:pointer;font-size:14px;color:#606266;user-select:none;';
    btn.addEventListener('click', function (e) {
      e.stopPropagation();
      resolveTaskId().then(function (tid) {
        if (!tid) return;
        if (document.getElementById('argus-gv-overlay')) return;
        // 看板内覆盖层：不跳独立页，关闭即回看板
        var ov = document.createElement('div');
        ov.id = 'argus-gv-overlay';
        ov.style.cssText = 'position:fixed;inset:0;z-index:3000;background:#f6f7fb;display:flex;flex-direction:column;';
        var head = document.createElement('div');
        head.style.cssText = 'display:flex;align-items:center;gap:10px;padding:10px 16px;background:#fff;border-bottom:1px solid #e2e8f0;';
        head.innerHTML = '<b style="font-size:15px">探索图谱 · 任务 ' + tid + '</b><span style="flex:1"></span>';
        var close = document.createElement('button');
        close.textContent = '✕ 返回看板';
        close.style.cssText = 'border:1px solid #e2e8f0;background:#fff;border-radius:7px;padding:5px 12px;cursor:pointer;';
        close.onclick = function () { ov.remove(); };
        head.appendChild(close);
        ov.appendChild(head);
        var host = document.createElement('div');
        host.style.cssText = 'flex:1;position:relative;overflow:hidden;';
        ov.appendChild(host);
        document.body.appendChild(ov);
        ArgusGraphViewer.mount(host, String(tid), { noHeader: true });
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
