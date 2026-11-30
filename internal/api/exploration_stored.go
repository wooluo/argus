package api

// exploration_stored.go: 结构化探索图渲染（graph_nodes/graph_edges/graph_anchors）。
// 有写回数据的任务（record_fact/submit_intent 与发现自动建节点）优先渲染真实
// 血缘；无写回的老任务由 ExplorationGraph 回退到 agent_logs 正则推导。
// 输出形状与推导版完全一致（expNode/expEdge），前端零改动。

import (
	"encoding/json"
	"net/http"
	"strings"
)

// storedGraphNodeCount 任务已写回的探索图节点数。
func (a *API) storedGraphNodeCount(taskID int64) int {
	var n int
	_ = a.DB.QueryRow(`SELECT COUNT(*) FROM graph_nodes WHERE task_id=?`, taskID).Scan(&n)
	return n
}

// storedEdgeType 存储层 rel → 推导版 etype 词表（spawn/chain/yield/prove）。
func storedEdgeType(rel string) string {
	switch rel {
	case "spawns":
		return "spawn"
	case "yields":
		return "yield"
	case "proves":
		return "prove"
	default:
		return "chain"
	}
}

// storedNodePriority 节点优先级（沿用推导版词表：发现 P9/P8，意图 P8，事实无）。
func storedNodePriority(kind, severity string) *string {
	switch kind {
	case "finding":
		if severity == "critical" || severity == "high" {
			return sp("P9")
		}
		return sp("P8")
	case "intent":
		return sp("P8")
	default:
		return nil
	}
}

// renderStoredGraph 把落库的探索图渲染成与推导版相同的 JSON 形状。
// 发现节点回读 findings 表补全详情（名称/严重度/证据/利用链），其余节点用
// payload.text；锚点暂不渲染（资产覆盖图是后续锚点化的事）。
//
// 两段式查询：先收完 graph_nodes 的行（关闭 rows），再对发现节点查
// findings 补详情——曾直接在 open rows 循环里发 QueryRow，配合单连接池
// 自死锁（rows 占住连接，新查询永远等不到），探索图页面整页挂起。
func (a *API) renderStoredGraph(w http.ResponseWriter, taskID int64, status string) {
	type nodeRow struct {
		id            int64
		kind, payload string
		state         string
		findingID     int64
	}
	rows, err := a.DB.Query(`SELECT id, kind, payload, state FROM graph_nodes WHERE task_id=? ORDER BY seq, id`, taskID)
	if err != nil {
		respondErr(w, 500, err.Error())
		return
	}
	var nodeRows []nodeRow
	for rows.Next() {
		var nr nodeRow
		if err := rows.Scan(&nr.id, &nr.kind, &nr.payload, &nr.state); err != nil {
			continue
		}
		nodeRows = append(nodeRows, nr)
	}
	rows.Close()

	b := &expBuilder{}
	idMap := map[int64]string{} // server 节点 id → 渲染 id
	type rawEdge struct {
		from int64
		rel  string
		to   int64
	}
	var edges []rawEdge

	for _, nr := range nodeRows {
		var p struct {
			Text      string `json:"text"`
			FindingID int64  `json:"finding_id"`
		}
		_ = json.Unmarshal([]byte(nr.payload), &p)
		nr.findingID = p.FindingID

		title, detail := p.Text, p.Text
		var ref *int
		prio := storedNodePriority(nr.kind, "")
		if nr.kind == "finding" && p.FindingID > 0 {
			name, sev, target, fstatus, fdetail, evidence, poc := "", "", "", "", "", "", ""
			if qerr := a.DB.QueryRow(`SELECT name,severity,target,status,COALESCE(detail,''),COALESCE(evidence,''),COALESCE(poc,'')
				FROM findings WHERE id=?`, p.FindingID).
				Scan(&name, &sev, &target, &fstatus, &fdetail, &evidence, &poc); qerr == nil {
				title = name
				prio = storedNodePriority(nr.kind, sev)
				var parts []string
				parts = append(parts, "名称: "+name, "严重度: "+sev, "目标: "+target, "状态: "+fstatus)
				if fdetail != "" {
					parts = append(parts, "描述: "+runesPrefix(fdetail, 600))
				}
				if evidence != "" {
					proofTag := ""
					switch sevProof(a, p.FindingID) {
					case "verbatim":
						proofTag = "（逐字命中响应原文）"
					case "normalized":
						proofTag = "（归一后命中响应原文）"
					}
					parts = append(parts, "证据"+proofTag+": "+runesPrefix(evidence, 400))
				}
				if poc != "" {
					parts = append(parts, "PoC: "+runesPrefix(poc, 300))
				}
				detail = strings.Join(parts, "\n")
			}
			ref = intPtr(int(p.FindingID))
		}
		state := nr.state
		if state == "" {
			state = "done"
		}
		idMap[nr.id] = b.add(nr.kind, firstLine(title, 60), state, detail, prio, ref, 2000)
	}

	erows, err := a.DB.Query(`SELECT from_id, rel, to_id FROM graph_edges WHERE task_id=? ORDER BY id`, taskID)
	if err == nil {
		for erows.Next() {
			var from, to int64
			var rel string
			if erows.Scan(&from, &rel, &to) == nil {
				edges = append(edges, rawEdge{from, rel, to})
			}
		}
		erows.Close()
	}
	for _, e := range edges {
		src, okSrc := idMap[e.from]
		dst, okDst := idMap[e.to]
		if !okSrc || !okDst {
			continue
		}
		b.edge(src, dst, storedEdgeType(e.rel))
	}
	if b.nodes == nil {
		b.nodes = []expNode{}
	}
	if b.edges == nil {
		b.edges = []expEdge{}
	}
	respondJSON(w, 200, map[string]any{"nodes": b.nodes, "edges": b.edges, "task_status": status})
}

// sevProof 读发现的 proof 列（渲染详情用；查不到返回空）。
func sevProof(a *API, findingID int64) string {
	var proof string
	if err := a.DB.QueryRow(`SELECT COALESCE(proof,'') FROM findings WHERE id=?`, findingID).Scan(&proof); err != nil {
		return ""
	}
	return proof
}
