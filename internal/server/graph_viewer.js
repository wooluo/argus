// argus 探索图谱渲染器（自包含、可挂载）：
//   ArgusGraphViewer.mount(container, taskId)
// 容器需为定位元素（position 非 static）；渲染器自行注入样式并填满容器。
// 数据源：GET /api/tasks/{taskId}/exploration（结构化探索图优先，老任务
// 日志推导回退）；鉴权从同源 localStorage 读 ap_token。
(function () {
  if (window.ArgusGraphViewer) return;
  var CSS = [
    '.argusgv{background:#f6f7fb;color:#0f172a;font:13px/1.5 -apple-system,"PingFang SC","Segoe UI",sans-serif;position:relative;width:100%;height:100%;overflow:hidden}',
    '.argusgv-header{display:flex;align-items:center;gap:10px;padding:10px 16px;background:#fff;border-bottom:1px solid #e2e8f0}',
    '.argusgv-header h1{font-size:15px;font-weight:600;margin:0}',
    '.argusgv-header .st{font-size:12px;padding:2px 10px;border-radius:999px;background:#eef2ff;color:#4f46e5}',
    '.argusgv-header .src{font-size:11px;color:#64748b}',
    // wrap 是变换层：绝不能 overflow:hidden——裁剪框会跟着 transform 缩放
    // （scale 0.15 时绘制区只剩 146x72 小框，内容全被裁掉）。裁剪职责
    // 在未变换的外层容器上（mount 时确保 container overflow:hidden）。
    '.argusgv-wrap{position:relative;width:100%;height:calc(100% - 49px);cursor:grab;transform-origin:0 0;user-select:none;touch-action:none}',
    '.argusgv-wrap.drag{cursor:grabbing}',
    '.argusgv-edges{position:absolute;left:0;top:0;overflow:visible;pointer-events:none}',
    // 卡片锁高（=布局 CARD_H）：高度若随内容浮动会压到下一行卡片（重叠）；
    // 超出内容裁掉
    '.argusgv-card{position:absolute;width:230px;height:84px;overflow:hidden;background:#fff;border:1px solid #e2e8f0;border-left:4px solid #64748b;border-radius:8px;padding:7px 9px 6px;cursor:move;box-shadow:0 1px 3px rgba(15,23,42,.08);box-sizing:border-box}',
    '.argusgv-card:hover{box-shadow:0 4px 12px rgba(15,23,42,.16)}',
    '.argusgv-card.sel{outline:2px solid #4f46e5}',
    '.argusgv-card.hidden{display:none}',
    // 总览紧凑模式（scale<0.4）：完整卡片缩成不可读的白点，改渲染为
    // 槽位内居中的彩色色块（ARTEX 总览样式）——结构形状与类型配色可辨，
    // 放大后自动恢复完整卡片。
    '.argusgv-overview .argusgv-card .t,.argusgv-overview .argusgv-card .d,.argusgv-overview .argusgv-card .m{display:none}',
    '.argusgv-overview .argusgv-card{width:150px;height:44px;margin:20px 0 0 40px;padding:0;' +
      'border:1px solid transparent;border-left-width:6px;border-radius:5px;overflow:hidden;}',
    '.argusgv-card .t{font-weight:600;font-size:12px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}',
    '.argusgv-card .d{font-size:11px;color:#64748b;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;margin-top:2px}',
    '.argusgv-card .m{display:flex;gap:6px;margin-top:4px;font-size:10px;color:#64748b;align-items:center}',
    '.argusgv-card .badge{padding:0 6px;border-radius:999px;background:#f1f5f9}',
    '.argusgv-card .badge.open{background:#fef3c7;color:#92400e}',
    '.argusgv-card .badge.blocked,.argusgv-card .badge.stopped,.argusgv-card .badge.err{background:#fee2e2;color:#991b1b}',
    '.argusgv-card .anchor{max-width:110px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}',
    '.argusgv-legend{position:absolute;left:16px;top:14px;background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:9px 12px;display:flex;flex-direction:column;gap:6px;box-shadow:0 1px 4px rgba(15,23,42,.08);z-index:5;user-select:none}',
    '.argusgv-legend .row{display:flex;gap:12px;flex-wrap:wrap}',
    '.argusgv-chip{display:flex;align-items:center;gap:5px;font-size:11px;cursor:pointer;color:#64748b}',
    '.argusgv-chip.off{opacity:.35}',
    '.argusgv-chip .ic{width:10px;height:10px;border-radius:3px}',
    '.argusgv-zoom{position:absolute;left:16px;bottom:16px;display:flex;flex-direction:column;gap:4px;z-index:5}',
    '.argusgv-zoom button{width:30px;height:30px;border:1px solid #e2e8f0;background:#fff;border-radius:7px;font-size:15px;cursor:pointer;color:#64748b}',
    '.argusgv-mini{position:absolute;right:16px;bottom:16px;width:200px;height:124px;background:#fff;border:1px solid #e2e8f0;border-radius:10px;box-shadow:0 1px 4px rgba(15,23,42,.08);z-index:5;cursor:crosshair}',
    '.argusgv-panel{position:absolute;right:0;top:0;bottom:0;width:340px;background:#fff;border-left:1px solid #e2e8f0;padding:16px;overflow:auto;transform:translateX(100%);transition:transform .2s;z-index:8}',
    '.argusgv-panel.show{transform:none}',
    '.argusgv-panel h2{font-size:14px;margin-bottom:8px}',
    '.argusgv-panel .kv{font-size:12px;margin-bottom:6px}',
    '.argusgv-panel .kv b{color:#64748b;font-weight:500;margin-right:6px}',
    '.argusgv-panel pre{white-space:pre-wrap;font:11px/1.6 ui-monospace,monospace;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:10px;margin-top:8px}',
    '.argusgv-panel .x{float:right;cursor:pointer;color:#64748b;font-size:16px}',
    '.argusgv-empty{position:absolute;inset:0;display:none;place-items:center;color:#64748b}'
  ].join('\n');

  var KIND_COLOR = { start:'#64748b', goal:'#f59e0b', intent:'#3b82f6', fact:'#10b981',
                     finding:'#ef4444', hint:'#8b5cf6', digest:'#14b8a6' };
  var KIND_NAME  = { start:'Start', goal:'Goal', intent:'Intent', fact:'Fact',
                     finding:'Vulnerability', hint:'Hint', digest:'Digest' };
  var CARD_W=230, CARD_H=84, COL_GAP=96, ROW_GAP=20, MARGIN=40;

  function esc(s){ return (s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;'); }
  function firstLines(d){
    if(!d) return '';
    var t = d.replace(/\n+/g,' ⏎ ');
    return t.length > 130 ? t.slice(0,130) + '…' : t;
  }
  function auth(){
    try { var t = localStorage.getItem('ap_token');
      return t ? { 'Authorization': 'Bearer ' + t } : {}; } catch(e){ return {}; }
  }

  function mount(container, taskId, opts) {
    opts = opts || {};
    if (document.getElementById('argusgv-style') === null) {
      var st = document.createElement('style');
      st.id = 'argusgv-style';
      st.textContent = CSS;
      document.head.appendChild(st);
    }
    // 图例/缩放钮/minimap/详情面板挂在容器（wrap 的兄弟），绝不进 wrap——
    // wrap 是变换层，absolute 子元素会跟着画布缩放平移（缩小视图时全部
    // 挤到画面中间且变小）。
    if (getComputedStyle(container).position === 'static') container.style.position = 'relative';
    if (getComputedStyle(container).overflow !== 'hidden') container.style.overflow = 'hidden';
    container.innerHTML =
      (opts.noHeader ? '' :
      '<div class="argusgv-header"><h1>探索图谱 · 任务 ' + taskId + '</h1>' +
      '<span class="st" data-ref="st"></span><span class="src" data-ref="src"></span></div>') +
      '<div class="argusgv-wrap argusgv-canvas" data-ref="wrap">' +
      '<svg class="argusgv-edges" data-ref="edges"></svg>' +
      '<div data-ref="cards"></div>' +
      '</div>' +
      '<div class="argusgv-legend" data-ref="legend"><div class="row" data-ref="chips"></div>' +
      '<div class="row">' +
      chip('spawn','#10b981','spawns') + chip('chain','#6366f1','intent chain') +
      chip('yields','#f59e0b','yields') + chip('prove','#ef4444','proves') +
      chip('derived','#94a3b8','derived') + '</div></div>' +
      '<div class="argusgv-zoom" data-ref="zoom">' +
      '<button data-ref="zin">+</button><button data-ref="zout">−</button><button data-ref="zfit">⤢</button></div>' +
      '<canvas class="argusgv-mini" data-ref="mini" width="200" height="124"></canvas>' +
      '<div class="argusgv-panel" data-ref="panel"><span class="x" data-ref="px">✕</span><div data-ref="pbody"></div></div>' +
      '<div class="argusgv-empty" data-ref="empty">该任务还没有探索图谱数据</div>';
    var $ = function(ref){ return container.querySelector('[data-ref="'+ref+'"]'); };
    var wrap = $('wrap'), svg = $('edges'), cardsEl = $('cards'), panel = $('panel'),
        pbody = $('pbody'), mini = $('mini'), mctx = mini.getContext('2d');
    var nodes = [], edges = [], pos = {}, scale = 1, tx = 0, ty = 0, sel = null, kindOff = {};

    function chip(cls, color, name){
      return '<span class="argusgv-chip"><span class="ic" style="background:'+color+'"></span>'+name+'</span>';
    }

    function apply(){
      wrap.style.transform = 'translate(' + tx + 'px,' + ty + 'px) scale(' + scale + ')';
    }

    function load(){
      return fetch('/api/tasks/' + taskId + '/exploration', { headers: auth() })
        .then(function(r){ return r.json(); })
        .then(function(d){
          // noHeader 模式下头部元素不存在，跳过更新
          var st = $('st');
          if (st) st.textContent = d.task_status === 'running' ? '进行中' : (d.task_status || '');
          var srcEl = $('src');
          if (srcEl) srcEl.textContent = '数据源：' + (d.source === 'stored' ? '结构化探索图' : '日志推导');
          nodes = (d.nodes || []).map(function(n){
            return Object.assign({}, n, { kind: KIND_COLOR[n.type] ? n.type : 'fact' });
          });
          edges = (d.edges || []).map(function(e){ return Object.assign({}, e); });
          if (!nodes.length) { $('empty').style.display = 'grid'; return; }
          layout(); render(); drawMini(); fit();
        });
    }

    // 布局：深度分层 + 蛇形分带换行 + 列内重心排序。长链（日志推导图可达
    // 数百深度）不分带时整图宽达数万像素，「看不全」；每 BAND_COLS 列折返
    // 一带、奇数带反向，连续深度垂直相邻（跨带边短，不横穿画面）。列内
    // 多节点按父节点已放置位置的重心排序——同源子节点聚拢、边交叉少；
    // 无父节点（根）排最前。
    var BAND_COLS = 20, BAND_GAP = 150;
    function layout(){
      pos = {}; // 重载后清掉上一轮的残留节点（drawMini 遍历 pos，旧 id 会画出幻影色块）
      var depth = {}, parents = {};
      nodes.forEach(function(n){ depth[n.id] = 0; parents[n.id] = []; });
      edges.forEach(function(e){
        if (depth[e.target] !== undefined && depth[e.source] !== undefined) {
          parents[e.target].push(e.source);
        }
      });
      for (var pass = 0; pass < nodes.length; pass++) {
        var changed = false;
        edges.forEach(function(e){
          if (depth[e.target] !== undefined && depth[e.target] < depth[e.source] + 1) {
            depth[e.target] = depth[e.source] + 1; changed = true;
          }
        });
        if (!changed) break;
      }
      nodes.forEach(function(n){
        n._depth = depth[n.id] || 0;
        n._band = Math.floor(n._depth / BAND_COLS);
        n._col = n._depth % BAND_COLS;
        if (n._band % 2 === 1) n._col = BAND_COLS - 1 - n._col; // 蛇形反向
      });
      var byDepth = {};
      nodes.forEach(function(n){ (byDepth[n._depth] = byDepth[n._depth] || []).push(n); });
      // 相位1：按深度递增逐列分配行号（重心排序）。重心用父节点的临时
      // 纵坐标（带固定步进）——只用于同列兄弟的相对排序，足够。
      var provY = {};
      Object.keys(byDepth).map(Number).sort(function(a, b){ return a - b; }).forEach(function(d){
        var arr = byDepth[d];
        arr.sort(function(a, b){ return bary(a) - bary(b); });
        arr.forEach(function(n, i){
          n._row = i;
          provY[n.id] = n._band * 234 + i * (CARD_H + ROW_GAP);
        });
      });
      function bary(n){
        var ps = parents[n.id].filter(function(p){ return provY[p] !== undefined; });
        if (!ps.length) return -1e9; // 无父（根）排最前
        var s = 0;
        ps.forEach(function(p){ s += provY[p]; });
        return s / ps.length;
      }
      // 相位2：带按实际行数堆叠。关键修复——带的纵向步进若固定
      // （CARD_H+BAND_GAP），多行带的卡片会压进下一带（重叠）；
      // 带高必须 = 该带最大行数 × 行距，逐带累加。
      var bandRows = {}, maxBand = 0;
      nodes.forEach(function(n){
        bandRows[n._band] = Math.max(bandRows[n._band] || 1, n._row + 1);
        if (n._band > maxBand) maxBand = n._band;
      });
      var bandY = {}, cur = 60;
      for (var b = 0; b <= maxBand; b++) {
        bandY[b] = cur;
        cur += ((bandRows[b] || 1) - 1) * (CARD_H + ROW_GAP) + CARD_H + BAND_GAP;
      }
      nodes.forEach(function(n){
        pos[n.id] = { x: MARGIN + n._col * (CARD_W + COL_GAP),
          y: bandY[n._band] + n._row * (CARD_H + ROW_GAP) };
      });
    }

    function render(){
      var paths = '', html = '';
      edges.forEach(function(e){
        var a = pos[e.source], b = pos[e.target];
        if (!a || !b) return;
        // 蛇形奇数带流向右→左：连线端点跟着流向走（源左出/目标右入），
        // 否则反向带里边会从卡片右侧出再绕回左侧目标、横穿卡片
        var fwd = b.x >= a.x;
        var x1 = fwd ? a.x + CARD_W : a.x, y1 = a.y + CARD_H/2;
        var x2 = fwd ? b.x : b.x + CARD_W, y2 = b.y + CARD_H/2;
        var mx = Math.max(40, Math.abs(x2 - x1)/2);
        var color = edgeColor(e.etype);
        paths += '<path d="M ' + x1 + ' ' + y1 + ' C ' + (x1 + (fwd ? mx : -mx)) + ' ' + y1 + ', ' + (x2 + (fwd ? -mx : mx)) + ' ' + y2 + ', ' + x2 + ' ' + y2 +
                 '" fill="none" stroke="' + color + '" stroke-width="1.4" opacity="0.75"/>';
      });
      svg.setAttribute('width', 20000); svg.setAttribute('height', 6000);
      svg.innerHTML = paths;
      nodes.forEach(function(n){
        var p = pos[n.id], color = KIND_COLOR[n.kind] || '#64748b';
        var st = n.status || '';
        var badge = st ? '<span class="badge ' + st + '">' + esc(st) + '</span>' : '';
        var ref = n.ref ? '<span>#' + n.ref + '</span>' : '';
        html += '<div class="argusgv-card" id="c-' + n.id + '" data-kind="' + n.kind + '" data-id="' + n.id + '"' +
          ' style="left:' + p.x + 'px;top:' + p.y + 'px;border-left-color:' + color + '">' +
          '<div class="t">' + esc(n.title) + '</div>' +
          '<div class="d">' + esc(firstLines(n.detail)) + '</div>' +
          '<div class="m"><span style="width:8px;height:8px;border-radius:50%;background:' + color + '"></span>' +
          (KIND_NAME[n.kind]||n.kind) + ' ' + badge + ' ' + ref + '</div></div>';
      });
      cardsEl.innerHTML = html;
      cardsEl.querySelectorAll('.argusgv-card').forEach(function(el){
        el.addEventListener('click', function(){ show(el.dataset.id, el); });
      });
      applyKindFilter();
    }

    function edgeColor(rel){
      var k = (rel||'').toLowerCase();
      if (k.indexOf('spawn') >= 0) return '#10b981';
      if (k.indexOf('chain') >= 0) return '#6366f1';
      if (k.indexOf('yield') >= 0) return '#f59e0b';
      if (k.indexOf('prove') >= 0) return '#ef4444';
      return '#94a3b8';
    }

    function applyKindFilter(){
      var vis = {};
      cardsEl.querySelectorAll('.argusgv-card').forEach(function(el){
        var off = !!kindOff[el.dataset.kind];
        el.classList.toggle('hidden', off);
        vis[el.dataset.id] = !off;
      });
      svg.querySelectorAll('path').forEach(function(p, i){
        var e = edges[i]; if (!e) return;
        var on = vis[e.source] && vis[e.target];
        p.style.display = on ? '' : 'none';
      });
      drawMini(); // 过滤改变缩略图上应显示的节点
    }

    function show(id, el){
      if (sel) sel.classList.remove('sel');
      sel = el; el.classList.add('sel');
      var n = null;
      nodes.forEach(function(x){ if (x.id === id) n = x; });
      // 关闭钮只在面板模板里有一只（data-ref="px"，mount 时已绑事件）——
      // 这里不再往正文注入第二只：旧代码注入的 ✕ 没绑事件，是死按钮，
      // 且 querySelector('.x') 取到的是外层那只，注入纯属重复
      pbody.innerHTML =
        '<h2 style="color:' + (KIND_COLOR[n.kind]||'#64748b') + '">' + esc(n.title) + '</h2>' +
        '<div class="kv"><b>类型</b>' + (KIND_NAME[n.kind]||n.kind) + '</div>' +
        '<div class="kv"><b>状态</b>' + (n.status||'-') + '</div>' +
        (n.ref ? '<div class="kv"><b>发现</b>#' + n.ref + '（发现页可查）</div>' : '') +
        (n.priority ? '<div class="kv"><b>优先级</b>' + n.priority + '</div>' : '') +
        '<pre>' + esc(n.detail||'') + '</pre>';
      panel.classList.add('show');
    }

    function bounds(){
      var mx = 1, my = 1;
      Object.keys(pos).forEach(function(k){
        mx = Math.max(mx, pos[k].x + CARD_W + 40);
        my = Math.max(my, pos[k].y + CARD_H + 40);
      });
      return { w: mx, h: my };
    }
    function applyT(){
      wrap.style.transform = 'translate(' + tx + 'px,' + ty + 'px) scale(' + scale + ')';
      wrap.classList.toggle('argusgv-overview', scale < 0.4);
    }
    // viewportSize 用 clientWidth/clientHeight（布局尺寸，不受 transform
    // 影响）——getBoundingClientRect 返回的是缩放后的可视矩形，用户缩放
    // 过再点适配会按错误尺寸计算。
    function viewportSize(){
      var w = wrap.clientWidth, h = wrap.clientHeight;
      if (!w || !h) { // 隐藏面板（display:none）下布局尺寸为 0
        var r = container.getBoundingClientRect();
        w = r.width; h = Math.max(0, r.height - 49);
      }
      return { w: w, h: h };
    }
    function fit(){
      var r = viewportSize();
      if (!r.w || !r.h) { requestAnimationFrame(fit); return; }
      var b = bounds();
      scale = Math.max(0.05, Math.min(r.w/b.w, r.h/b.h, 1));
      tx = (r.w - b.w*scale)/2; ty = (r.h - b.h*scale)/2 + 40;
      applyT(); drawMini();
    }
    // focusStart 废弃：初始只锚定起点列，用户「链路内容看不全」。
    // 初始视图 = 全图总览（fit）：整条链路一览无余（ARTEX 式），细节
    // 用滚轮/拖拽推进。数百节点时 fit 会小，但结构形状与配色仍可辨。
    var MINI_PAD = 8; // 200x124 面板内的绘图边距（绘图区 184x108）
    function miniK(b){ return Math.min((200 - 2*MINI_PAD)/b.w, (124 - 2*MINI_PAD)/b.h); }
    // drawMini 缩略图 = 全图缩影 + 当前视口框：
    //   - 节点按类型着色（隐藏的类型不画，与主图过滤一致）
    //   - 视口框（当前可视区域在缩影上的投影，蓝框）——缩放/平移后能看出
    //     自己在看图的哪一块；没有它缩略图只是装饰
    //   - 视图每次变化（缩放/平移/过滤/拖节点）都要重画，否则内容过期
    function drawMini(){
      var b = bounds(), k = miniK(b);
      var byId = {};
      nodes.forEach(function(n){ byId[n.id] = n; });
      mctx.clearRect(0, 0, 200, 124);
      Object.keys(pos).forEach(function(id){
        var n = byId[id];
        var kind = n ? n.kind : 'fact';
        if (kindOff[kind]) return;
        var p = pos[id];
        mctx.fillStyle = KIND_COLOR[kind] || '#64748b';
        mctx.fillRect(MINI_PAD + p.x*k, MINI_PAD + p.y*k, Math.max(2, CARD_W*k), Math.max(2, CARD_H*k));
      });
      // 视口框：屏幕点 s = 图点 × scale + t（transform-origin 0 0）→
      // 可视区在图坐标 = [(-t)/scale, (-t + viewport)/scale]
      var vp = viewportSize();
      if (!vp.w || !vp.h) return;
      var gx = -tx/scale, gy = -ty/scale, gw = vp.w/scale, gh = vp.h/scale;
      mctx.fillStyle = 'rgba(79,70,229,.08)';
      mctx.fillRect(MINI_PAD + gx*k, MINI_PAD + gy*k, gw*k, gh*k);
      mctx.strokeStyle = '#4f46e5';
      mctx.lineWidth = 1.5;
      mctx.strokeRect(MINI_PAD + gx*k, MINI_PAD + gy*k, gw*k, gh*k);
    }
    // 缩略图导航：点击/拖拽把视口中心移到对应图位置（缩略图的核心功能——
    // 大图上跳来跳去比拖画布快得多）
    mini.addEventListener('mousedown', function(e){
      if (e.button !== 0) return;
      e.stopPropagation(); // 容器的画布平移不接管（其选择器也排除了 mini，双保险）
      var b = bounds(), k = miniK(b);
      function center(ev){
        var r = mini.getBoundingClientRect();
        var gxp = (ev.clientX - r.left - MINI_PAD)/k, gyp = (ev.clientY - r.top - MINI_PAD)/k;
        var vp = viewportSize();
        tx = vp.w/2 - gxp*scale; ty = vp.h/2 - gyp*scale;
        applyT(); drawMini();
      }
      center(e);
      var mv = function(ev){ ev.preventDefault(); center(ev); };
      var up = function(){
        window.removeEventListener('mousemove', mv);
        window.removeEventListener('mouseup', up);
      };
      window.addEventListener('mousemove', mv);
      window.addEventListener('mouseup', up);
    });

    // chips（点击切换类型显隐）
    var chipsEl = container.querySelector('[data-ref="chips"]');
    Object.keys(KIND_NAME).forEach(function(k){
      var s = document.createElement('span');
      s.className = 'argusgv-chip';
      s.innerHTML = '<span class="ic" style="background:' + KIND_COLOR[k] + '"></span>' + KIND_NAME[k];
      s.onclick = function(){
        kindOff[k] = !kindOff[k];
        s.classList.toggle('off', !!kindOff[k]);
        applyKindFilter();
      };
      chipsEl.appendChild(s);
    });

    // 滚轮缩放与空白平移都绑在 mount 容器（未变换、始终铺满面板）上——
    // wrap 是变换层，其命中区域只覆盖内容包围盒，点到空白处事件不会
    // 经过 wrap；容器稳定覆盖整个面板区域。
    container.addEventListener('wheel', function(e){
      e.preventDefault();
      var dz = e.deltaY < 0 ? 1.12 : 1/1.12;
      var rect = wrap.getBoundingClientRect();
      var mx2 = e.clientX - rect.left, my2 = e.clientY - rect.top;
      tx = mx2 - (mx2 - tx) * dz; ty = my2 - (my2 - ty) * dz;
      scale = Math.min(2.5, Math.max(0.08, scale * dz));
      applyT(); drawMini(); // 缩放改变视口范围，缩略图的视口框要跟着重画
    }, { passive:false });
    // 拖拽状态机：空白处按下 = 平移画布；卡片上按下 = 拖动该节点。
    // 移动超过 4px 才算拖动（否则视为点击——点击卡片仍会打开详情）。
    var dragSt = null;
    var suppressCardClick = false;
    container.addEventListener('mousedown', function(e){
      if (e.button !== 0) return;
      // 图例/缩放钮/minimap/详情面板/头部有自己的交互，不参与拖拽
      if (e.target.closest && e.target.closest('.argusgv-legend,.argusgv-zoom,.argusgv-mini,.argusgv-panel,.argusgv-header')) return;
      e.preventDefault(); // 防文本选择
      var cardEl = e.target.closest('.argusgv-card');
      var p = cardEl ? pos[cardEl.dataset.id] : null;
      dragSt = {
        mode: cardEl && p ? 'node' : 'pan',
        id: cardEl ? cardEl.dataset.id : null,
        sx: e.clientX, sy: e.clientY,
        tx0: tx, ty0: ty,
        px0: p ? p.x : 0, py0: p ? p.y : 0,
        moved: false
      };
      wrap.classList.add('drag');
    });
    window.addEventListener('mousemove', function(e){
      if (!dragSt) return;
      var dx = e.clientX - dragSt.sx, dy = e.clientY - dragSt.sy;
      if (!dragSt.moved && Math.abs(dx) + Math.abs(dy) < 4) return;
      if (!dragSt.moved) { dragSt.moved = true; suppressCardClick = dragSt.mode === 'node'; wrap.classList.add('drag'); }
      if (dragSt.mode === 'pan') {
        tx = dragSt.tx0 + dx; ty = dragSt.ty0 + dy; applyT();
        drawMini();
      } else {
        var p = pos[dragSt.id]; if (!p) return;
        p.x = dragSt.px0 + dx / scale; p.y = dragSt.py0 + dy / scale;
        var el = cardsEl.querySelector('[data-id="' + dragSt.id + '"]');
        if (el) { el.style.left = p.x + 'px'; el.style.top = p.y + 'px'; }
        drawEdges(); drawMini();
      }
    });
    window.addEventListener('mouseup', function(){
      if (dragSt && dragSt.moved) {
        // 拖动结束抑制紧随的 click（防止误开节点详情）
        suppressCardClick = true;
        setTimeout(function(){ suppressCardClick = false; }, 0);
      }
      dragSt = null; wrap.classList.remove('drag');
    });
    cardsEl.addEventListener('click', function(e){
      if (!suppressCardClick) return;
      e.stopPropagation(); e.preventDefault();
    }, true);
    wrap.addEventListener('click', function(e){
      if (!suppressCardClick) return;
      e.stopPropagation();
    }, true);

    // drawEdges 按 pos 重画关系边（节点拖动后调用）
    function drawEdges(){
      var paths = '';
      edges.forEach(function(e){
        var a = pos[e.source], b = pos[e.target];
        if (!a || !b) return;
        var fwd = b.x >= a.x;
        var x1 = fwd ? a.x + CARD_W : a.x, y1 = a.y + CARD_H/2;
        var x2 = fwd ? b.x : b.x + CARD_W, y2 = b.y + CARD_H/2;
        var mx = Math.max(40, Math.abs(x2 - x1)/2);
        paths += '<path d="M ' + x1 + ' ' + y1 + ' C ' + (x1 + (fwd ? mx : -mx)) + ' ' + y1 + ', ' + (x2 + (fwd ? -mx : mx)) + ' ' + y2 + ', ' + x2 + ' ' + y2 +
                 '" fill="none" stroke="' + edgeColor(e.etype) + '" stroke-width="1.4" opacity="0.75"/>';
      });
      svg.innerHTML = paths;
    }
    container.querySelector('[data-ref="zin"]').onclick = function(){ scale = Math.min(2.5, scale*1.2); applyT(); drawMini(); };
    container.querySelector('[data-ref="zout"]').onclick = function(){ scale = Math.max(0.08, scale/1.2); applyT(); drawMini(); };
    container.querySelector('[data-ref="zfit"]').onclick = fit;
    container.querySelector('[data-ref="px"]').onclick = function(){ panel.classList.remove('show'); };

    load().catch(function(e){
      container.querySelector('[data-ref="empty"]').style.display = 'grid';
      container.querySelector('[data-ref="empty"]').textContent =
        '加载失败：' + e.message + '\n' + (e.stack || '').split('\n').slice(0, 4).join('\n');
    });
  }

  window.ArgusGraphViewer = { mount: mount };
})();
