package server

import (
	crand "crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/wooluo/argus/internal/api"
	"github.com/wooluo/argus/internal/auth"
	"github.com/wooluo/argus/internal/config"
	"github.com/wooluo/argus/internal/deploy"
	"github.com/wooluo/argus/internal/intel"
	"github.com/wooluo/argus/internal/store"
	"github.com/wooluo/argus/internal/tools"
)

// NodeAPI: 执行面 API（argus-node 调用）。
// 模型： 节点注册（管理 token 开启）→ 心跳 → 轮询领取 → 执行 → 回传结果。
type NodeAPI struct {
	DB       *sql.DB
	Bus      eventsBus
	NodeAuth *auth.NodeAuth
	Admin    *auth.Middleware // 管理鉴权（SSH 部署时下发的注册凭证 = 当前管理 token）
	Tunnels  *TunnelManager   // SSH 隧道回连管理（NAT/内网 server 的节点回连通道）
	Watchdog *Watchdog        // 任务看门狗（执行心跳在 NodeIntel 采集；nil=不启用）
}

// eventsBus: server 包内事件发布接口（events.Bus 实现）。
type eventsBus interface {
	Publish(event string, data any)
}

func jout(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func jerr(w http.ResponseWriter, code int, msg string) {
	jout(w, code, map[string]string{"detail": msg})
}

var nodeTokenChars = []byte("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")

func genNodeToken() string {
	b := make([]byte, 32)
	for i := range b {
		b[i] = nodeTokenChars[rand.Intn(len(nodeTokenChars))]
	}
	return string(b)
}

// ListNodes: GET /api/nodes/ （管理面，UI 用）
func (n *NodeAPI) ListNodes(w http.ResponseWriter, r *http.Request) {
	rows, err := n.DB.Query(`SELECT id,name,platform,hostname,version,status,last_seen,created_at,host,last_deploy,ssh_conf FROM nodes ORDER BY id`)
	if err != nil {
		jerr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	type nodeRow struct {
		ID         int    `json:"id"`
		Name       string `json:"name"`
		Platform   string `json:"platform"`
		Hostname   string `json:"hostname"`
		Version    string `json:"version"`
		Status     string `json:"status"`
		LastSeen   string `json:"last_seen"`
		CreatedAt  string `json:"created_at"`
		Host       string `json:"host"`
		LastDeploy string `json:"last_deploy"` // 最近一次部署结果 JSON（ok/message/steps）
		Tunnel     bool   `json:"tunnel"`      // SSH 隧道回连是否托管中
		HasSSH     bool   `json:"has_ssh"`     // SSH 观测凭据（部署写入或详情配置）
		// 已保存的连接参数（「编辑 → 重新部署」和「SSH 观测」弹窗带出用）；
		// 密码 / 私钥不出接口
		SSHPort int    `json:"ssh_port"`
		SSHUser string `json:"ssh_user"`
		SSHAuth string `json:"ssh_auth"`
		sshConf string
	}
	out := []nodeRow{}
	for rows.Next() {
		var v nodeRow
		if err := rows.Scan(&v.ID, &v.Name, &v.Platform, &v.Hostname, &v.Version,
			&v.Status, &v.LastSeen, &v.CreatedAt, &v.Host, &v.LastDeploy, &v.sshConf); err != nil {
			jerr(w, 500, err.Error())
			return
		}
		v.HasSSH = v.sshConf != ""
		var saved struct {
			Port     int    `json:"port"`
			Username string `json:"username"`
			AuthType string `json:"auth_type"`
		}
		_ = json.Unmarshal([]byte(v.sshConf), &saved)
		v.SSHPort, v.SSHUser, v.SSHAuth = saved.Port, saved.Username, saved.AuthType
		// 状态动态化：deploying/deploy_failed 原样；其余按心跳新鲜度判
		// （心跳周期 15s，45s 容忍）
		if v.Status != "deploying" && v.Status != "deploy_failed" {
			v.Status = "offline"
			if v.LastSeen != "" {
				if t, err := time.Parse("2006-01-02T15:04:05.000Z", v.LastSeen); err == nil &&
					time.Since(t) < 45*time.Second {
					v.Status = "online"
				}
			}
		}
		if n.Tunnels != nil {
			v.Tunnel = n.Tunnels.Status(v.Name)
		}
		out = append(out, v)
	}
	jout(w, 200, out)
}

// UpdateExecNode: PUT /api/nodes/exec/{id} — 编辑执行节点（名称/地址标注）。
// 注意：改名后节点自身携带旧名，重新注册会按旧名 UPSERT 出新行——重命名
// 仅用于显示标注场景。
// DeleteExecNode: DELETE /api/nodes/exec/{id} — 删除执行节点
// （deploying/deploy_failed 残留行清理、下线节点移除；凭证立即失效）。
func (n *NodeAPI) DeleteExecNode(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		jerr(w, 422, "invalid id")
		return
	}
	// 有在跑任务的节点不允许删（避免任务悬空）；节点已失联（>10min 无
	// 心跳）则任务是僵尸——代停放行，别让死任务卡死节点管理。
	var running int
	_ = n.DB.QueryRow(`SELECT COUNT(*) FROM tasks WHERE node_id=? AND status IN ('pending','running','assigned')`, id).Scan(&running)
	stoppedZombies := 0
	if running > 0 {
		var lastSeen string
		_ = n.DB.QueryRow(`SELECT last_seen FROM nodes WHERE id=?`, id).Scan(&lastSeen)
		if t, err := time.Parse(time.RFC3339, lastSeen); err == nil && time.Since(t) < 10*time.Minute {
			// 节点活着 → 照旧拦，但列出任务号——「先停任务」得让人知道停哪条
			var ids string
			_ = n.DB.QueryRow(`SELECT GROUP_CONCAT(id) FROM tasks WHERE node_id=? AND status IN ('pending','running','assigned')`, id).Scan(&ids)
			jerr(w, 400, fmt.Sprintf("该节点有 %d 条待执行/执行中任务（#%s），先停任务再删", running, ids))
			return
		}
		_, _ = n.DB.Exec(`UPDATE tasks SET status='stopped', finished_at=? WHERE node_id=? AND status IN ('pending','running','assigned')`,
			store.Now(), id)
		stoppedZombies = running
	}
	var nodeName string
	_ = n.DB.QueryRow(`SELECT name FROM nodes WHERE id=?`, id).Scan(&nodeName)
	if n.Tunnels != nil && nodeName != "" {
		n.Tunnels.Remove(nodeName) // 撤隧道（远端监听随连接关闭释放）
	}
	res, err := n.DB.Exec(`DELETE FROM nodes WHERE id=?`, id)
	if err != nil {
		jerr(w, 500, err.Error())
		return
	}
	if rowsAffected(res) == 0 {
		jerr(w, 404, "节点不存在")
		return
	}
	if n.NodeAuth != nil {
		n.NodeAuth.RemoveByNode(id) // 节点 token 立即失效
	}
	if stoppedZombies > 0 {
		jout(w, 200, map[string]any{"ok": true,
			"message": fmt.Sprintf("节点已删除；失联期间的 %d 条僵尸任务已代停", stoppedZombies)})
		return
	}
	jout(w, 200, map[string]any{"ok": true})
}

// Register: POST /api/nodes/register {"name":"kali-1","capabilities":["nmap","httpx"]}
func (n *NodeAPI) Register(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name         string   `json:"name"`
		Platform     string   `json:"platform"`
		Capabilities []string `json:"capabilities"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Name == "" {
		jerr(w, 422, "name required")
		return
	}
	tok := genNodeToken()
	caps, _ := json.Marshal(req.Capabilities)
	// UPSERT：SSH 部署会预插 deploying 行——注册即激活（换 token 上线），
	// 重复注册（节点重装/重试）也是换 token 续用同一行。
	if _, err := n.DB.Exec(`
		INSERT INTO nodes(name,token,capabilities,platform,status,last_seen) VALUES(?,?,?,?, 'online', ?)
		ON CONFLICT(name) DO UPDATE SET token=excluded.token, capabilities=excluded.capabilities,
			platform=excluded.platform, status='online', last_seen=excluded.last_seen`,
		req.Name, tok, string(caps), req.Platform, store.Now()); err != nil {
		jerr(w, 500, err.Error())
		return
	}
	// UPSERT 命中已有行时 LastInsertId 会返回本次 INSERT 试探分配的 rowid（与
	// 实际行 id 无关），拿它当 node_id 会让心跳/轮询指向不存在的节点：界面短暂
	// 在线后掉线、任务永远领不到。统一按唯一键查回真实 id。
	var id int64
	if err := n.DB.QueryRow(`SELECT id FROM nodes WHERE name=?`, req.Name).Scan(&id); err != nil {
		jerr(w, 500, err.Error())
		return
	}
	if n.NodeAuth != nil {
		n.NodeAuth.Set(tok, id)
	}
	n.Bus.Publish("node_registered", map[string]any{"id": id, "name": req.Name})
	jout(w, 201, map[string]any{"node_id": id, "token": tok})
}

// Heartbeat: POST /api/nodes/heartbeat {"node_id":1,"tools":[…]} — 更新 last_seen；
// tools 是节点上报的工具状态（有变化才落库，设置页按节点查看用）。
func (n *NodeAPI) Heartbeat(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NodeID int64           `json:"node_id"`
		Tools  json.RawMessage `json:"tools"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.NodeID == 0 {
		jerr(w, 422, "node_id required")
		return
	}
	res, err := n.DB.Exec(`UPDATE nodes SET last_seen=?,status='online' WHERE id=?`, store.Now(), req.NodeID)
	if err != nil {
		jerr(w, 500, err.Error())
		return
	}
	// 节点行不存在（被删/注册返回了错误 id）：明确回 404 而不是 200。节点侧
	// 收到非 200 会重新注册并拿回正确 id——自愈，不会带着坏 id 空转一整天。
	if rowsAffected(res) == 0 {
		jerr(w, http.StatusNotFound, "node not found")
		return
	}
	if len(req.Tools) > 0 && json.Valid(req.Tools) {
		var cur string
		_ = n.DB.QueryRow(`SELECT tools FROM nodes WHERE id=?`, req.NodeID).Scan(&cur)
		if cur != string(req.Tools) {
			_, _ = n.DB.Exec(`UPDATE nodes SET tools=?, tools_at=? WHERE id=?`,
				string(req.Tools), store.Now(), req.NodeID)
		}
	}
	n.Bus.Publish("node_heartbeat", map[string]any{"node_id": req.NodeID})
	jout(w, 200, map[string]any{"ok": true})
}

// Poll: GET /api/nodes/poll?node_id=1 — 领取一条待执行任务（原子抢占）。
func (n *NodeAPI) Poll(w http.ResponseWriter, r *http.Request) {
	nodeID := r.URL.Query().Get("node_id")
	var node store.Node
	err := n.DB.QueryRow(`SELECT id,name,token,capabilities,status,last_seen FROM nodes WHERE id=?`, nodeID).
		Scan(&node.ID, &node.Name, &node.Token, &node.Capabilities, &node.Status, &node.LastSeen)
	if err != nil {
		jerr(w, 404, "node not found")
		return
	}

	row := n.DB.QueryRow(`
		SELECT t.id FROM tasks t
		JOIN projects p ON p.id=t.project_id
		WHERE t.status IN ('pending','running') AND p.authorized=1
		ORDER BY t.id LIMIT 1`)
	var taskID int64
	if err := row.Scan(&taskID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			jout(w, 200, map[string]any{"task": nil})
			return
		}
		jerr(w, 500, err.Error())
		return
	}
	// started_at 记首次领取时刻（重排/重跑不改写，耗时统计按首次起算）
	res, err := n.DB.Exec(`UPDATE tasks SET status='assigned',node_id=?,assigned_at=?,
		started_at=COALESCE(started_at,?) WHERE id=? AND status IN ('pending','running')`,
		node.ID, store.Now(), store.Now(), taskID)
	if err != nil || rowsAffected(res) == 0 {
		jout(w, 200, map[string]any{"task": nil})
		return
	}
	// claim fence：认领即签发一次性令牌——节点写回（progress/result）必须携带，
	// 看门狗重排/代停后令牌轮换，僵尸节点的迟到写回被 409 拒绝
	claimToken := newClaimToken()
	_, _ = n.DB.Exec(`UPDATE tasks SET claim_token=? WHERE id=?`, claimToken, taskID)
	var t store.Task
	var finishedAt, assignedAt sql.NullString
	err = n.DB.QueryRow(`SELECT id,project_id,name,status,mode,kind,current_stage,tokens,message,node_id,created_at,finished_at,assigned_at FROM tasks WHERE id=?`, taskID).
		Scan(&t.ID, &t.ProjectID, &t.Name, &t.Status, &t.Mode, &t.Kind, &t.CurrentStage, &t.Tokens, &t.Message, &t.NodeID, &t.CreatedAt, &finishedAt, &assignedAt)
	if err != nil {
		jerr(w, 500, err.Error())
		return
	}
	t.FinishedAt = nilOrString(finishedAt)
	t.AssignedAt = nilOrString(assignedAt)

	// 附带项目概要与 LLM 配置：节点构建任务书必需（scope/description/llm key）。
	var p store.Project
	var llmCfg store.RawJSON
	_ = n.DB.QueryRow(`SELECT id,name,description,scope,authorized,allow_hosts,created_at FROM projects WHERE id=?`, t.ProjectID).
		Scan(&p.ID, &p.Name, &p.Description, &p.Scope, &p.Authorized, &p.AllowHosts, &p.CreatedAt)
	_ = n.DB.QueryRow(`SELECT value FROM settings WHERE key='llm'`).Scan(&llmCfg)

	// 知识索引（推索引、拉全文）：本项目专属条目优先，其后是与「项目名 / 授权
	// 范围 / 项目说明」最相关的通用条目；全文由节点经 knowledge_get 按需拉取。
	//（原先按文件名顺序取前 5 条整篇塞进任务书：与目标无关、条目一多就撑爆）
	knowledgeBlock := api.KnowledgeIndexMarkdown(n.DB, int64(t.ProjectID), knowledgeQuery(p), 10)

	// HITL 审批名单下发（节点 agent 执行前拦截；空数组=无审批）
	var approvalsRequire []string
	_ = json.Unmarshal([]byte(store.GetSetting(n.DB, "approvals_require")), &approvalsRequire)
	var approvalRules []tools.ApprovalRule
	_ = json.Unmarshal([]byte(store.GetSetting(n.DB, "approvals_rules")), &approvalRules)
	// 图引擎设置：settings engine {mode: classic|graph, workers: 1-4}
	var engineCfg struct {
		Mode    string `json:"mode"`
		Workers int    `json:"workers"`
	}
	_ = json.Unmarshal([]byte(store.GetSetting(n.DB, "engine")), &engineCfg)
	if engineCfg.Mode != "graph" {
		engineCfg.Mode = "classic"
	}
	if engineCfg.Workers < 1 || engineCfg.Workers > 4 {
		engineCfg.Workers = 2
	}
	if approvalsRequire == nil {
		approvalsRequire = []string{}
	}

	// 项目情报（跨任务持久，任务书携带；蓝本 ProjectIntel）
	intel := []string{}
	irows, _ := n.DB.Query(
		`SELECT content FROM project_intel WHERE project_id=? ORDER BY id DESC LIMIT 20`, t.ProjectID)
	for irows.Next() {
		var s string
		if irows.Scan(&s) == nil && strings.TrimSpace(s) != "" {
			intel = append([]string{s}, intel...) // 逆序回正（旧→新）
		}
	}
	irows.Close()

	// Skill 领域知识块（启用的 skills 拼接）
	skillsBlock := n.buildSkillBlock()

	// MCP 动态工具：启用的服务器下发（节点 initialize + tools/list 后注册）
	mcpServers := []mcpServer{}
	for _, s := range extMCPEnabled(n.DB) {
		mcpServers = append(mcpServers, s)
	}

	// 自定义 Agent 覆盖（按任务模式取角色：autonomous→hunt / staged→staged）
	agentRole := "hunt"
	if t.Mode == "staged" {
		agentRole = "staged"
	}
	agentPrompt, agentMaxSteps := agentOverride(n.DB, agentRole)

	// FOFA 凭据（设置页配置；未配置时空串，节点回落环境变量）
	fofaEmail, fofaKey := store.GetSetting(n.DB, "fofa_email"), store.GetSetting(n.DB, "fofa_key")

	// 断点续测：continue_from 指定任务的历史成果摘要
	continueSummary := ""
	var contFrom int64
	_ = n.DB.QueryRow(`SELECT continue_from FROM tasks WHERE id=?`, taskID).Scan(&contFrom)
	if contFrom > 0 {
		continueSummary = n.buildContinueSummary(contFrom)
	}

	// 时间预算：剩余时长自首次领取起算（重排 / 重跑不重置），节点据此在任务书里
	// 写明并临近结束时提醒收敛；到点由看门狗代停（同一个上限，两处读同一份设置）
	remaining, limit := int64(0), int64(0)
	if max := taskTimeLimit(n.DB); max > 0 {
		var started string
		_ = n.DB.QueryRow(`SELECT COALESCE(started_at, assigned_at, '') FROM tasks WHERE id=?`, taskID).
			Scan(&started)
		limit = int64(max.Seconds())
		if t, err := time.Parse("2006-01-02T15:04:05.000Z", started); err == nil {
			if left := time.Until(t.Add(max)); left > 0 {
				remaining = int64(left.Seconds())
			}
		}
	}

	// 分层用脑：按角色下发模型配置（主循环 / 审查核验 / 报告复盘）。没分工的
	// 角色不下发，节点沿用主配置。
	models := map[string]any{}
	for _, def := range api.ModelRoles {
		if cfg := api.ResolveModel(n.DB, def.ID); cfg != nil {
			models[def.ID] = *cfg
		}
	}

	// Token 预算（settings.limits.max_task_tokens，0/缺省 = 不限）：连同跨重排
	// 累计的已消耗一起下发——节点按「累计 vs 上限」判定收敛与硬停
	var tokensSpent int64
	_ = n.DB.QueryRow(`SELECT tokens_spent FROM tasks WHERE id=?`, taskID).Scan(&tokensSpent)
	var maxTokens int64
	var limitsCfg struct {
		MaxTaskTokens float64 `json:"max_task_tokens"`
	}
	if json.Unmarshal([]byte(store.GetSetting(n.DB, "limits")), &limitsCfg) == nil && limitsCfg.MaxTaskTokens > 0 {
		maxTokens = int64(limitsCfg.MaxTaskTokens)
	}

	jout(w, 200, map[string]any{"task": t, "project": p, "llm": json.RawMessage(llmCfg),
		"knowledge": knowledgeBlock, "approvals_require": approvalsRequire,
		"approval_rules": approvalRules,
		"engine_mode":    engineCfg.Mode, "engine_workers": engineCfg.Workers,
		"intel": intel, "skills": skillsBlock, "mcp": mcpServers,
		"agent":            map[string]any{"prompt": agentPrompt, "max_steps": agentMaxSteps},
		"fofa":             map[string]any{"email": fofaEmail, "key": fofaKey},
		"github_token":     store.GetSetting(n.DB, "github_token"),
		"continue_summary": continueSummary,
		"verify_findings":  limitBool(n.DB, "autonomous_verify", true), // 收工后独立核验
		"limits":           pollLimits(n.DB),                           // 限速参数：request_rate / max_concurrency
		"time_budget": map[string]any{
			"remaining_seconds": remaining, "limit_seconds": limit},
		"token_budget": map[string]any{
			"max_tokens": int64(maxTokens), "spent": tokensSpent},
		"claim_token": claimToken,
		"models":      models,
	})
}

// newClaimToken 认领令牌（128-bit 随机 hex）。
func newClaimToken() string {
	var b [16]byte
	_, _ = crand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// verifyClaim claim fence 校验（迁移安全语义）：
//   - 任务无令牌（围栏前认领的老任务）→ 放行
//   - 令牌一致 → 放行
//   - 请求不带令牌（旧版节点二进制）→ 放行但告警——围栏对它暂时无效，
//     提示尽快升级节点；升级后该分支自然消失
//   - 带了令牌但不一致（僵尸节点：任务已被重排/代停给接手者）→ 拒绝 409
//
// 「带了错误令牌」才是围栏要防的场景——空令牌只说明节点还在跑旧协议。
func (n *NodeAPI) verifyClaim(taskID int64, token string) bool {
	var stored string
	_ = n.DB.QueryRow(`SELECT claim_token FROM tasks WHERE id=?`, taskID).Scan(&stored)
	switch {
	case stored == "" || stored == token:
		return true
	case token == "":
		log.Printf("[claim] task %d 写回未携带认领令牌——节点为旧版协议（围栏无效），请升级节点二进制", taskID)
		return true
	default:
		return false
	}
}

// limitBool 读 settings.limits 里的布尔项（缺省取 def）。
func limitBool(db *sql.DB, key string, def bool) bool {
	var limits map[string]any
	_ = json.Unmarshal([]byte(store.GetSetting(db, "limits")), &limits)
	if v, ok := limits[key].(bool); ok {
		return v
	}
	return def
}

// pollLimits 读 settings.limits 里的数值限速项与噪音档位。全空时返回 nil，
// 节点收到 nil 即不限速，沿用原有的工具内建退避。
func pollLimits(db *sql.DB) *tools.Limits {
	var raw map[string]any
	_ = json.Unmarshal([]byte(store.GetSetting(db, "limits")), &raw)
	if raw == nil {
		return nil
	}
	l := &tools.Limits{}
	if v, ok := raw["request_rate"].(float64); ok && v > 0 {
		l.RequestRate = v
	}
	if v, ok := raw["max_concurrency"].(float64); ok && v > 0 {
		l.MaxConcurrency = int(v)
	}
	if p, ok := raw["noise_profile"].(string); ok {
		switch p {
		case "quiet", "balanced", "aggressive":
			l.NoiseProfile = p
		}
	}
	if l.RequestRate <= 0 && l.MaxConcurrency <= 0 && l.NoiseProfile == "" {
		return nil
	}
	return l
}

// mcpServer Poll 下发给节点的 MCP 服务器配置（节点侧 mcp.go 反序列化）。
type mcpServer struct {
	ID      string `json:"id"`
	URL     string `json:"url"`
	Token   string `json:"token"`
	Timeout int    `json:"timeout"`
}

// extMCPEnabled settings.mcp 中 enabled 的服务器（token 明文仅走节点面）。
func extMCPEnabled(db *sql.DB) []mcpServer {
	var saved []map[string]any
	_ = json.Unmarshal([]byte(store.GetSetting(db, "mcp")), &saved)
	out := []mcpServer{}
	for _, s := range saved {
		on, _ := s["enabled"].(bool)
		if !on {
			continue
		}
		id, _ := s["id"].(string)
		u, _ := s["url"].(string)
		if id == "" || u == "" {
			continue
		}
		tok, _ := s["token"].(string)
		if strings.Contains(tok, "*") { // 掩码值不下发
			tok = ""
		}
		srv := mcpServer{ID: id, URL: u, Token: tok, Timeout: 30}
		if v, ok := s["timeout"].(float64); ok && v > 0 {
			srv.Timeout = int(v)
		}
		out = append(out, srv)
	}
	return out
}

// agentOverride settings.agents 中指定角色的自定义 prompt / 步数覆盖
// （hunt=自主模式 / staged=阶段模式；retester 在 retest.go 直接读）。
func agentOverride(db *sql.DB, role string) (string, int) {
	var saved []map[string]any
	_ = json.Unmarshal([]byte(store.GetSetting(db, "agents")), &saved)
	for _, s := range saved {
		if id, _ := s["id"].(string); id != role {
			continue
		}
		prompt, _ := s["prompt"].(string)
		steps := 0
		if v, ok := s["max_steps"].(float64); ok {
			steps = int(v)
		}
		return prompt, steps
	}
	return "", 0
}

// buildSkillBlock 启用技能的**索引**（渐进式披露，hack-skills 设计思路）：
// 每个技能一行「name — description」，正文由 agent 用 skill_get(name) 经节点
// 通道回连拉取。旧版整文注入有三个硬伤——最多 5 个、每个截 2000 字符（剧本
// 动辄 20KB 被腰斩）、全量启用时撑爆任务书；索引行很便宜，几十个技能随意开。
func (n *NodeAPI) buildSkillBlock() string {
	entries := api.ScanSkillEntries(config.Load().DataDir)
	var meta []map[string]any
	_ = json.Unmarshal([]byte(store.GetSetting(n.DB, "skills")), &meta)
	// 语义：未明确禁用即启用——预置种子开箱即用，UI 里逐个关闭的才排除。
	// 原语义（settings 里列出的才启用）在全新安装（settings 为空）时会把
	// 预置技能全部静默排除。
	disabled := map[string]bool{}
	for _, m := range meta {
		id, _ := m["id"].(string)
		if on, ok := m["enabled"].(bool); ok && !on {
			disabled[id] = true
		}
	}
	var lines []string
	for _, e := range entries {
		id := e.ID
		if disabled[id] || len(lines) >= 40 {
			continue
		}
		b, err := os.ReadFile(e.SKILLPath)
		if err != nil {
			continue
		}
		name, desc := parseSkillMeta(id, string(b))
		if e.Dir != "" && len(e.Resources) > 0 {
			desc += fmt.Sprintf("（含 %d 个资源文件，skill_get 自动落盘节点）", len(e.Resources))
		}
		lines = append(lines, "- "+name+" — "+desc)
	}
	if len(lines) == 0 {
		return ""
	}
	return "## Skill 领域知识库（" + strconv.Itoa(len(lines)) + " 个已启用）\n" +
		"命中场景时用 skill_get(name) 拉取全文剧本——先看索引选对技能再动手：\n" +
		strings.Join(lines, "\n") + "\n"
}

// parseSkillMeta 技能元数据：YAML frontmatter 的 name/description（description
// 支持 >- 折叠块），fallback 用首个 # 标题；desc 截 160 字符。
func parseSkillMeta(id, content string) (string, string) {
	name, desc := id, ""
	// frontmatter 块
	if strings.HasPrefix(content, "---\n") || strings.HasPrefix(content, "---\r\n") {
		end := strings.Index(content[4:], "\n---")
		if end >= 0 {
			fm := content[4 : 4+end]
			inDescBlock := false
			for _, line := range strings.Split(fm, "\n") {
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
					if inDescBlock && trimmed != "" {
						desc += " " + trimmed
					}
					continue
				}
				inDescBlock = false
				if strings.HasPrefix(trimmed, "name:") {
					name = strings.TrimSpace(strings.TrimPrefix(trimmed, "name:"))
				} else if strings.HasPrefix(trimmed, "description:") {
					rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "description:"))
					rest = strings.TrimPrefix(rest, ">-")
					rest = strings.TrimPrefix(rest, "|-")
					rest = strings.TrimPrefix(rest, "|")
					rest = strings.TrimSpace(rest)
					if rest != "" {
						desc = rest
					} else {
						inDescBlock = true // >- 折叠块：后续缩进行是内容
					}
				}
			}
		}
	}
	if desc == "" {
		for _, line := range strings.Split(content, "\n") {
			if strings.HasPrefix(line, "# ") {
				desc = strings.TrimSpace(line[2:])
				break
			}
		}
	}
	if name == "" {
		name = id
	}
	desc = strings.TrimSpace(desc)
	if len(desc) > 160 {
		desc = string([]rune(desc)[:160]) + "…"
	}
	return name, desc
}

// NodeSkill: GET /api/nodes/skill?name= — 节点按需拉取技能全文
// （任务书只带索引，skill_get 工具经此回连；鉴权与 /api/nodes/knowledge 同）。
func (n *NodeAPI) NodeSkill(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" {
		jerr(w, 422, "name required")
		return
	}
	entry, ok := api.ResolveSkillEntry(config.Load().DataDir, name)
	if !ok {
		jerr(w, 404, "skill not found: "+name)
		return
	}
	// file= 非空：拉取技能目录里的资源文件（脚本/模板），供节点落盘执行
	if res := strings.TrimSpace(r.URL.Query().Get("file")); res != "" {
		if entry.Dir == "" {
			jerr(w, 404, "skill has no resources (flat layout)")
			return
		}
		full, rerr := api.SkillResourcePath(entry, res)
		if rerr != nil {
			jerr(w, 422, rerr.Error())
			return
		}
		data, rerr := os.ReadFile(full)
		if rerr != nil {
			jerr(w, 404, "resource not found: "+res)
			return
		}
		if len(data) > 10<<20 {
			jerr(w, 422, "resource too large")
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(200)
		_, _ = w.Write(data)
		return
	}
	b, err := os.ReadFile(entry.SKILLPath)
	if err != nil {
		jerr(w, 500, err.Error())
		return
	}
	jout(w, 200, map[string]any{"name": name, "content": string(b), "resources": entry.Resources})
}

// buildContinueSummary 断点续测摘要：指定任务起止窗口内的漏洞 + 资产（蓝本 continue_from）。
// findings/assets 无 task_id 关联，按 [created_at, COALESCE(finished_at, ∞)] 时间窗归属。
func (n *NodeAPI) buildContinueSummary(taskID int64) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "### 上轮任务 #%d 成果\n", taskID)
	const q = `SELECT %s FROM %s WHERE project_id=
		 (SELECT project_id FROM tasks WHERE id=?) AND created_at>=
		 (SELECT created_at FROM tasks WHERE id=?) AND created_at<=
		 COALESCE((SELECT finished_at FROM tasks WHERE id=?), '9999-12-31') %s`
	frows, _ := n.DB.Query(fmt.Sprintf(q, "name,severity,target,status", "findings", "LIMIT 50"),
		taskID, taskID, taskID)
	nf := 0
	for frows.Next() {
		var name, sev, target, status string
		if frows.Scan(&name, &sev, &target, &status) == nil {
			fmt.Fprintf(&sb, "- 漏洞: [%s] %s @ %s（%s）\n", sev, name, target, status)
			nf++
		}
	}
	frows.Close()
	arows, _ := n.DB.Query(fmt.Sprintf(q, "type,value", "assets", "LIMIT 80"),
		taskID, taskID, taskID)
	na := 0
	for arows.Next() {
		var typ, val string
		if arows.Scan(&typ, &val) == nil {
			fmt.Fprintf(&sb, "- 资产: %s %s\n", typ, val)
			na++
		}
	}
	arows.Close()
	// 未闭合方向：探索图里 open 状态的意图——续跑的第一件事是接手这些方向，
	// 而不是从头再来（ARTEX 引擎循环语义的checkpoint近似）
	irows, _ := n.DB.Query(`SELECT kind, payload FROM graph_nodes WHERE task_id=? AND state='open' ORDER BY seq DESC LIMIT 8`, taskID)
	ni := 0
	for irows.Next() {
		var kind, payload string
		if irows.Scan(&kind, &payload) == nil && strings.Contains(payload, "text") {
			// payload 是 JSON，截 text 字段粗略取值（解析失败保留原文）
			if txt := jsonText(payload); txt != "" {
				fmt.Fprintf(&sb, "- 未闭合方向（%s）: %s\n", kind, TruncateText(txt, 90))
				ni++
			}
		}
	}
	irows.Close()
	// 最近动作：中断时刻正在做什么——接手节点据此恢复上下文（日志新→旧）
	lrows, _ := n.DB.Query(`SELECT tool, content FROM agent_logs WHERE task_id=? AND type='tool_call' ORDER BY id DESC LIMIT 12`, taskID)
	nl := 0
	for lrows.Next() {
		var tool, content string
		if lrows.Scan(&tool, &content) == nil {
			fmt.Fprintf(&sb, "- 最近动作: %s %s\n", tool, TruncateText(firstLineStr(content), 80))
			nl++
		}
	}
	lrows.Close()
	if nf == 0 && na == 0 && ni == 0 && nl == 0 {
		return ""
	}
	return sb.String()
}

// jsonText 从 {"text":"..."} 形态的 payload 粗提取 text 字段。
func jsonText(payload string) string {
	var m struct {
		Text string `json:"text"`
	}
	if json.Unmarshal([]byte(payload), &m) == nil {
		return m.Text
	}
	return ""
}

// firstLineStr 首行（agent_logs 摘要用）。
func firstLineStr(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// TruncateText 按 rune 截断（server 侧展示用，中文安全）。
func TruncateText(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// NodeIntel: GET /api/nodes/intel?task_id= — 节点拉取运行中情报（Drain 语义）。
func (n *NodeAPI) NodeIntel(w http.ResponseWriter, r *http.Request) {
	taskID, _ := strconv.ParseInt(r.URL.Query().Get("task_id"), 10, 64)
	if taskID == 0 {
		jerr(w, 422, "task_id required")
		return
	}
	// 响应带任务停止标志——节点 5s 轮询发现即中断执行（真正的停止）
	stopped := false
	var st string
	if n.DB.QueryRow(`SELECT status FROM tasks WHERE id=?`, taskID).Scan(&st) == nil {
		stopped = st == "stopped"
	}
	if n.Watchdog != nil {
		n.Watchdog.Touch(taskID, time.Now()) // 执行心跳：看门狗据此区分「节点在线但任务没人跑」
	}
	jout(w, 200, map[string]any{"intel": intel.Drain(taskID), "stopped": stopped})
}

// knowledgeQuery 知识索引的相关性查询：项目名 + 授权范围 + 项目说明。
func knowledgeQuery(p store.Project) string {
	var rules []struct {
		Value string `json:"value"`
	}
	_ = json.Unmarshal(p.Scope, &rules)
	values := make([]string, len(rules))
	for i, r := range rules {
		values[i] = r.Value
	}
	return p.Name + " " + strings.Join(values, " ") + " " + p.Description
}

// NodeKnowledge: GET /api/nodes/knowledge/{kid}?task_id= — 节点按需拉取知识条目
// 全文（任务书只带索引）。只放行对该任务所属项目可见且启用的条目。
func (n *NodeAPI) NodeKnowledge(w http.ResponseWriter, r *http.Request) {
	kid := chi.URLParam(r, "kid")
	taskID, _ := strconv.ParseInt(r.URL.Query().Get("task_id"), 10, 64)
	var projectID int64
	if taskID > 0 {
		_ = n.DB.QueryRow(`SELECT project_id FROM tasks WHERE id=?`, taskID).Scan(&projectID)
	}
	title, content, ok := api.KnowledgeBody(n.DB, kid, projectID)
	if !ok {
		jerr(w, 404, "knowledge not found")
		return
	}
	jout(w, 200, map[string]any{"id": kid, "title": title, "content": content})
}

// approvalWait 审批等待上限；超过即自动拒绝（与节点端 cmd/argus-node/approval.go 一致）。
const approvalWait = 600 * time.Second

// CreateApproval: POST /api/nodes/approvals — 节点侧 HITL 审批请求
// （写 pending + SSE 通知操作员；管理面 /api/approvals 列表可见、可决策）。
func (n *NodeAPI) CreateApproval(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TaskID    int64          `json:"task_id"`
		ProjectID int64          `json:"project_id"`
		Tool      string         `json:"tool"`
		Args      map[string]any `json:"args"`
		Reason    string         `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Tool == "" || req.TaskID == 0 {
		jerr(w, 422, "task_id/tool 必填")
		return
	}
	argsJSON, _ := json.Marshal(req.Args)
	if req.Args == nil {
		argsJSON = []byte("{}")
	}
	if len(req.Reason) > 2000 {
		req.Reason = req.Reason[:2000]
	}
	// 风险分级服务端现算（不信任传输值——风险只影响展示排序，仍保持确定性）
	res, err := n.DB.Exec(`INSERT INTO approvals(task_id,project_id,tool,args,reason,status,risk,decision_source,created_at)
		VALUES(?,?,?,?,?,'pending',?,'human',?)`,
		req.TaskID, req.ProjectID, req.Tool, string(argsJSON), req.Reason,
		tools.RiskScore(req.Tool, req.Args), store.Now())
	if err != nil {
		jerr(w, 500, err.Error())
		return
	}
	id, _ := res.LastInsertId()
	n.Bus.Publish("approval_pending", map[string]any{
		"id": id, "task_id": req.TaskID, "tool": req.Tool,
		"content": fmt.Sprintf("⛔ 调用 %s 需人工审批（等待中，%.0fs 超时自动拒绝）",
			req.Tool, approvalWait.Seconds()),
	})
	jout(w, 200, map[string]any{"id": id})
}

// GetApproval: GET /api/nodes/approvals/{id} — 节点轮询决定；
// 超时未决的自动落库为 denied(timeout)（兜底：节点侧有自己的超时）。
func (n *NodeAPI) GetApproval(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var status, createdAt string
	if err := n.DB.QueryRow(`SELECT status,created_at FROM approvals WHERE id=?`, id).
		Scan(&status, &createdAt); err != nil {
		jerr(w, 404, "approval not found")
		return
	}
	if status == "pending" {
		if t, err := time.Parse("2006-01-02T15:04:05.000Z", createdAt); err == nil &&
			time.Since(t) > approvalWait {
			if res, err := n.DB.Exec(
				`UPDATE approvals SET status='denied',decided_by='timeout',decided_at=?
				 WHERE id=? AND status='pending'`, store.Now(), id); err == nil && rowsAffected(res) > 0 {
				status = "denied"
				n.Bus.Publish("approval_done", map[string]any{"id": id, "status": "denied(timeout)"})
			}
		}
	}
	jout(w, 200, map[string]any{"status": status})
}

// CreateAutoApproval: POST /api/nodes/approvals/auto — 规则自动裁决（allow/deny）
// 的审计落库。fire-and-forget：节点侧发完即忘，这里只做留痕（status 已决、
// decision_source=rule、decided_by=rule:<name>），不发布 pending 事件。
func (n *NodeAPI) CreateAutoApproval(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TaskID    int64          `json:"task_id"`
		ProjectID int64          `json:"project_id"`
		Tool      string         `json:"tool"`
		Args      map[string]any `json:"args"`
		Action    string         `json:"action"` // approved | denied
		Rule      string         `json:"rule"`
		Risk      string         `json:"risk"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Tool == "" || req.TaskID == 0 {
		jerr(w, 422, "task_id/tool 必填")
		return
	}
	if req.Action != "approved" && req.Action != "denied" {
		jerr(w, 422, "action 必须是 approved/denied")
		return
	}
	if req.Rule == "" {
		req.Rule = "unnamed"
	}
	argsJSON, _ := json.Marshal(req.Args)
	if req.Args == nil {
		argsJSON = []byte("{}")
	}
	if _, err := n.DB.Exec(`INSERT INTO approvals(task_id,project_id,tool,args,reason,status,decided_by,risk,decision_source,created_at,decided_at)
		VALUES(?,?,?,?,?,'rule 自动裁决',?,?,?,?)`,
		req.TaskID, req.ProjectID, req.Tool, string(argsJSON),
		"规则 "+req.Rule, req.Action, "rule:"+req.Rule, req.Risk, "rule", store.Now(), store.Now()); err != nil {
		jerr(w, 500, err.Error())
		return
	}
	jout(w, 200, map[string]any{"ok": true})
}

// ReportResult: POST /api/nodes/result — 节点执行完毕回传 findings/assets/logs/traffic。
func (n *NodeAPI) ReportResult(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TaskID  int64  `json:"task_id"`
		Status  string `json:"status"` // done | failed | partial
		Message string `json:"message"`
		// 原样透传：persistNodeBatch 统一解码（含 status 与 steps——接口自己的
		// 匿名结构曾缺这两个字段，转发时被丢掉）
		Findings json.RawMessage `json:"findings"`
		Assets   []struct {
			Type   string `json:"type"`
			Value  string `json:"value"`
			Detail string `json:"detail"`
		} `json:"assets"`
		Logs []struct {
			Stage   string `json:"stage"`
			Tool    string `json:"tool"`
			Content string `json:"content"`
		} `json:"logs"`
		Traffic []struct {
			Method          string `json:"method"`
			URL             string `json:"url"`
			RequestBody     string `json:"request_body"`
			Status          int    `json:"status"`
			ResponseSnippet string `json:"response_snippet"`
			ResponseBody    string `json:"response_body"`
			SourceTool      string `json:"source_tool"`
		} `json:"traffic"`
		Report string           `json:"report"` // 任务最终 Markdown 报告（落 reports 表）
		Tokens map[string]int64 `json:"tokens"` // 任务级 token 用量 {prompt,completion,calls}（落 tasks.tokens）
		// 分模型用量 {模型 ID: {prompt,completion,calls}}——分层用脑后各角色可能是
		// 不同模型，合计看不出谁花了多少
		TokensByModel map[string]map[string]int64 `json:"tokens_by_model"`
		Knowledge     []api.KnowledgeIn           `json:"knowledge"` // 本任务沉淀的经验（落知识库）
		// 发现的三种形态：新增 / 运行中的状态更新 / 最终结果的全量对账（见 upsertFinding）
		FindingUpdates json.RawMessage `json:"finding_updates"`
		FindingUpserts json.RawMessage `json:"finding_upserts"`
		// 探索图写回（record_fact/submit_intent 与发现自动建节点）
		Graph        json.RawMessage `json:"graph"`
		GraphUpdates json.RawMessage `json:"graph_updates"` // 探索图状态修正
		ClaimToken   string          `json:"claim_token"`   // 认领令牌（claim fence）
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.TaskID == 0 {
		jerr(w, 422, "task_id required")
		return
	}
	// claim fence：令牌不匹配 = 已失去认领，拒绝写入（409，节点立即放弃重试）
	if !n.verifyClaim(req.TaskID, req.ClaimToken) {
		jerr(w, 409, "claim lost: task requeued or stopped by watchdog")
		return
	}
	if err := n.persistNodeBatch(req.TaskID, req.Findings, req.Assets, req.Logs, req.Traffic,
		req.Knowledge, req.FindingUpdates, req.FindingUpserts, req.Graph, req.GraphUpdates); err != nil {
		jerr(w, 500, err.Error())
		return
	}
	if len(req.Tokens) > 0 {
		// 合计与分模型用量存进同一个 JSON：合计键保持原样（仪表盘按它汇总），
		// 分模型的放在 "models" 下
		tokens := map[string]any{}
		for k, v := range req.Tokens {
			tokens[k] = v
		}
		if len(req.TokensByModel) > 0 {
			tokens["models"] = req.TokensByModel
		}
		if b, err := json.Marshal(tokens); err == nil {
			_, _ = n.DB.Exec(`UPDATE tasks SET tokens=? WHERE id=?`, string(b), req.TaskID)
		}
		// 跨重排累计：tokens_spent 累加本段运行的 prompt+completion——预算判定
		// 用「本任务累计」口径（tasks.tokens 只记最近一段，重排会被覆盖）
		var prevSpent int64
		_ = n.DB.QueryRow(`SELECT tokens_spent FROM tasks WHERE id=?`, req.TaskID).Scan(&prevSpent)
		_, _ = n.DB.Exec(`UPDATE tasks SET tokens_spent=? WHERE id=?`,
			prevSpent+req.Tokens["prompt"]+req.Tokens["completion"], req.TaskID)
		// 成本折算（settings pricing 价格表）：未配置价格表落 NULL
		if cost := taskCost(loadPricing(n.DB), req.TokensByModel, req.Tokens); cost != nil {
			_, _ = n.DB.Exec(`UPDATE tasks SET cost=? WHERE id=?`, cost, req.TaskID)
		}
	}
	status := req.Status
	if status == "" {
		status = "done"
	}
	if req.Report != "" {
		if _, err := n.DB.Exec(`INSERT INTO reports(project_id,task_id,markdown)
			SELECT project_id,?,? FROM tasks WHERE id=?`, req.TaskID, req.Report, req.TaskID); err != nil {
			jerr(w, 500, err.Error())
			return
		}
	}
	// 已停止的任务不覆盖状态（操作员/看门狗停止优先于执行结果），数据照常入库；
	// 看门狗写下的代停原因保留，节点侧的收尾说明接在其后
	msg := req.Message
	var curStatus, curMsg string
	_ = n.DB.QueryRow(`SELECT status, message FROM tasks WHERE id=?`, req.TaskID).Scan(&curStatus, &curMsg)
	if curStatus == "stopped" && strings.HasPrefix(curMsg, watchdogMark) {
		msg = curMsg + "；节点侧：" + req.Message
	}
	if _, err := n.DB.Exec(`UPDATE tasks SET status=CASE WHEN status='stopped' THEN status ELSE ? END,
		finished_at=?, message=? WHERE id=?`,
		status, store.Now(), msg, req.TaskID); err != nil {
		jerr(w, 500, err.Error())
		return
	}
	// 任务完成：探索图的 goal 根节点闭合（persistGraph 首次写回时幂等创建）
	if status == "done" {
		_, _ = n.DB.Exec(`UPDATE graph_nodes SET state='done' WHERE task_id=? AND kind='goal' AND state='open'`, req.TaskID)
	}
	intel.Discard(req.TaskID) // 任务结束丢弃未消费的运行中情报
	if n.Watchdog != nil {
		n.Watchdog.Forget(req.TaskID) // 执行心跳表不留已完成任务
	}
	n.Bus.Publish("task_done", map[string]any{"task_id": req.TaskID, "status": status})
	jout(w, 200, map[string]any{"ok": true})
}

// NodeBatch: Progress / ReportResult 共用的批量落库。
func (n *NodeAPI) persistNodeBatch(taskID int64, findings, assets, logs, traffic, knowledge,
	findingUpdates, findingUpserts, graph, graphUpdates any) error {
	// 各参数为匿名结构切片，走 JSON 重编码最省事
	buf, _ := json.Marshal(map[string]any{
		"findings": findings, "assets": assets, "logs": logs, "traffic": traffic,
		"knowledge": knowledge, "finding_updates": findingUpdates,
		"finding_upserts": findingUpserts, "graph": graph,
	})
	var req struct {
		Findings       []nodeFinding `json:"findings"`
		FindingUpdates []nodeFinding `json:"finding_updates"`
		FindingUpserts []nodeFinding `json:"finding_upserts"`
		Assets         []struct {
			Type   string `json:"type"`
			Value  string `json:"value"`
			Detail string `json:"detail"`
		} `json:"assets"`
		Logs []struct {
			Stage   string `json:"stage"`
			Tool    string `json:"tool"`
			Content string `json:"content"`
		} `json:"logs"`
		Traffic []struct {
			Method          string `json:"method"`
			URL             string `json:"url"`
			RequestBody     string `json:"request_body"`
			Status          int    `json:"status"`
			ResponseSnippet string `json:"response_snippet"`
			ResponseBody    string `json:"response_body"`
			SourceTool      string `json:"source_tool"`
		} `json:"traffic"`
		Knowledge    []api.KnowledgeIn        `json:"knowledge"`
		Graph        []tools.GraphNode        `json:"graph"`
		GraphUpdates []tools.GraphStateUpdate `json:"graph_updates"`
	}
	_ = json.Unmarshal(buf, &req)
	var projectID int64
	_ = n.DB.QueryRow(`SELECT project_id FROM tasks WHERE id=?`, taskID).Scan(&projectID)
	// 流量先于发现落库：同批次里 report_finding 的 evidence_refs 引用的流量
	//（http_fetch 先录流、后上报发现）必须先到位，服务端复核才有比对对象。
	// 入库顺序 = 任务内流量编号（T<n> 按 id 升序第 n 行对齐）。
	for _, t := range req.Traffic {
		_, _ = n.DB.Exec(`INSERT INTO traffic_logs(project_id,task_id,method,url,request_body,status,response_snippet,response_body,source_tool)
			SELECT project_id,?,?,?,?,?,?,?,? FROM tasks WHERE id=?`,
			taskID, t.Method, t.URL, t.RequestBody, t.Status, t.ResponseSnippet,
			tools.Truncate(t.ResponseBody, 1<<18), t.SourceTool, taskID)
	}
	// 经验入库（任务后复盘 / knowledge_save / 验证过的凭据）。单条失败不影响
	// 其余落库——发现与日志比知识条目要紧。
	for _, k := range req.Knowledge {
		if _, _, err := api.SaveKnowledgeAuto(n.DB, k, projectID, taskID); err != nil {
			log.Printf("[knowledge] task %d「%s」入库失败: %v", taskID, k.Title, err)
		}
	}
	// 发现：按（项目、名称、目标）插入或更新。三路合流——新增（findings）、运行中
	// 的状态更新（finding_updates）、最终结果的全量对账（finding_upserts）。
	for _, group := range [][]nodeFinding{req.Findings, req.FindingUpdates, req.FindingUpserts} {
		for _, f := range group {
			if err := n.upsertFinding(projectID, taskID, f); err != nil {
				return err
			}
		}
	}
	for _, s := range req.Assets {
		// 去重：同项目同类型同值已存在则更新 detail（资产回流合并而非堆行）。
		// detail 收拾成合法 JSON：空串会让整个资产列表转 JSON 失败。
		if _, err := n.DB.Exec(`INSERT INTO assets(project_id,type,value,detail,source)
			SELECT project_id,?,?,?,'node' FROM tasks WHERE id=?
			AND NOT EXISTS(SELECT 1 FROM assets a WHERE a.project_id=tasks.project_id AND a.type=? AND a.value=?)`,
			s.Type, s.Value, store.NormalizeJSON(s.Detail), taskID, s.Type, s.Value); err != nil {
			return err
		}
	}
	for _, l := range req.Logs {
		_, _ = n.DB.Exec(`INSERT INTO agent_logs(task_id,stage,type,tool,content) SELECT ?,?,?,?,? WHERE EXISTS(SELECT 1 FROM tasks WHERE id=?)`,
			taskID, l.Stage, l.Tool, l.Tool, l.Content, taskID)
		// 实时推送（蓝本 audit.emit：任务流无名事件，前端 onmessage 增量渲染）
		n.Bus.Publish("task_log", map[string]any{
			"task_id": taskID, "type": func() string {
				if l.Tool != "" {
					return l.Tool
				}
				return "log"
			}(),
			"data": map[string]any{"stage": l.Stage, "tool": l.Tool, "content": l.Content},
			"time": store.Now(),
		})
	}
	// 探索图写回：节点序号全局对齐（Seq），锚点解析资产 id——放在资产落库
	// 之后，同批次回流的资产也能被锚定
	if len(req.Graph) > 0 {
		if err := n.persistGraph(taskID, projectID, req.Graph); err != nil {
			return err
		}
	}
	// 探索图状态修正（submit_intent 闭合方向）：幂等，双发窗口安全
	for _, u := range req.GraphUpdates {
		if u.Seq <= 0 || u.State == "" {
			continue
		}
		if _, err := n.DB.Exec(`UPDATE graph_nodes SET state=? WHERE task_id=? AND seq=?`,
			u.State, taskID, u.Seq); err != nil {
			return err
		}
	}
	stages := make([]string, len(req.Logs))
	for i, l := range req.Logs {
		stages[i] = l.Stage
	}
	n.advanceStage(taskID, stages)
	return nil
}

// persistGraph 探索图批量落库。节点按 Seq 全局对齐——progress 分批上报时每批
// 只带未确认的尾部，Parents 引用的编号必须跨批解析；(task_id,seq) 唯一约束
// 兜底「flush 成功但节点没收到确认、最终结果重发」的双发窗口。rel 按「子节点
// 类型」定：intent←spawns（父开启子方向）、intent 父→fact 为 yields、intent
// 父→finding 为 proves，其余 derived_from。锚点资产解析不到时 asset_id=0、原文留档。
func (n *NodeAPI) persistGraph(taskID, projectID int64, nodes []tools.GraphNode) error {
	// goal 根节点（幂等）：ARTEX 引擎语义 goal -spawns-> intent。没有 parent
	// 的节点挂到 goal 下，探索图始终是自根可达的一棵树，不出现孤儿孤岛
	goalID := int64(0)
	err := n.DB.QueryRow(`SELECT id FROM graph_nodes WHERE task_id=? AND kind='goal'`,
		taskID).Scan(&goalID)
	if errors.Is(err, sql.ErrNoRows) {
		var goalText string
		_ = n.DB.QueryRow(`SELECT COALESCE(name,'') FROM tasks WHERE id=?`, taskID).Scan(&goalText)
		if goalText == "" {
			goalText = "任务目标"
		}
		payload, _ := json.Marshal(map[string]any{"text": goalText})
		gres, gerr := n.DB.Exec(`INSERT INTO graph_nodes(project_id,task_id,seq,kind,payload,state,origin)
			VALUES(?,?,-1,'goal',?,'open','system')`, projectID, taskID, string(payload))
		if gerr != nil {
			return gerr
		}
		goalID, _ = gres.LastInsertId()
	} else if err != nil {
		return err
	}

	type nodeKindSeq struct {
		id   int64
		kind string
	}
	bySeq := map[int64]nodeKindSeq{}
	linked := map[int64]bool{} // 已有 ≥1 条上游边的节点（孤儿稍后挂 goal）
	for _, g := range nodes {
		if g.Seq <= 0 {
			continue
		}
		payload, _ := json.Marshal(map[string]any{
			"text": g.Text, "finding_id": g.FindingID,
		})
		state := g.State
		if state == "" {
			state = "done"
		}
		res, err := n.DB.Exec(`INSERT OR IGNORE INTO graph_nodes(project_id,task_id,seq,kind,payload,state,origin)
			VALUES(?,?,?,?,?,?,'agent')`, projectID, taskID, g.Seq, g.Kind, string(payload), state)
		if err != nil {
			return err
		}
		if rowsAffected(res) == 0 {
			// 该 seq 已在早前的 progress 批次落过库，只补锚点/边即可
			var id int64
			if err := n.DB.QueryRow(`SELECT id FROM graph_nodes WHERE task_id=? AND seq=?`,
				taskID, g.Seq).Scan(&id); err == nil {
				bySeq[g.Seq] = nodeKindSeq{id: id, kind: g.Kind}
			}
			continue
		}
		id, _ := res.LastInsertId()
		bySeq[g.Seq] = nodeKindSeq{id: id, kind: g.Kind}
		for _, a := range g.Assets {
			av := strings.TrimSpace(a)
			if av == "" {
				continue
			}
			var assetID int64
			_ = n.DB.QueryRow(`SELECT id FROM assets WHERE project_id=? AND value=? ORDER BY id LIMIT 1`,
				projectID, av).Scan(&assetID)
			if _, err := n.DB.Exec(`INSERT INTO graph_anchors(project_id,task_id,node_id,asset_id,asset_value)
				VALUES(?,?,?,?,?)`, projectID, taskID, id, assetID, av); err != nil {
				return err
			}
		}
	}
	for _, g := range nodes {
		child, ok := bySeq[g.Seq]
		if !ok {
			continue
		}
		for _, p := range g.Parents {
			parent, ok := bySeq[p]
			if !ok {
				// 父节点在早前的批次落库：按 (task_id, seq) 查库解析
				var id int64
				var kind string
				if err := n.DB.QueryRow(`SELECT id, kind FROM graph_nodes WHERE task_id=? AND seq=?`,
					taskID, p).Scan(&id, &kind); err != nil {
					continue // 引用了不存在的序号：跳过，不让一条悬空引用卡住整批
				}
				parent = nodeKindSeq{id: id, kind: kind}
			}
			if parent.id == child.id {
				continue
			}
			linked[child.id] = true
			if _, err := n.DB.Exec(`INSERT OR IGNORE INTO graph_edges(project_id,task_id,from_id,rel,to_id)
				VALUES(?,?,?,?,?)`, projectID, taskID, parent.id, edgeRel(parent.kind, child.kind), child.id); err != nil {
				return err
			}
		}
	}
	// 孤儿挂 goal：本批没有任何上游边的节点从 goal 生出（rel 由 edgeRel 按
	// goal 父类型定：intent=spawns，其余 derived_from）
	for _, g := range nodes {
		child, ok := bySeq[g.Seq]
		if !ok || linked[child.id] {
			continue
		}
		if _, err := n.DB.Exec(`INSERT OR IGNORE INTO graph_edges(project_id,task_id,from_id,rel,to_id)
			VALUES(?,?,?,?,?)`, projectID, taskID, goalID, edgeRel("goal", child.kind), child.id); err != nil {
			return err
		}
		linked[child.id] = true
	}
	return nil
}

// edgeRel 由（父类型，子类型）定血缘关系名。方向统一父→子（上游→下游）：
// spawns 只表达「开启子方向」（goal/intent → intent）；fact → intent 是由
// 事实推导出的新意图（derived_from）；intent → fact 是产出（yields）；
// intent → finding 是证明（proves）。
func edgeRel(parentKind, childKind string) string {
	switch {
	case childKind == "intent" && (parentKind == "goal" || parentKind == "intent"):
		return "spawns"
	case childKind == "fact" && parentKind == "intent":
		return "yields"
	case childKind == "finding" && (parentKind == "intent" || parentKind == "fact"):
		return "proves"
	default:
		return "derived_from"
	}
}

// nodeFinding 节点回传的一条发现（含利用链步骤；与 pipeline.Finding 同形）。
type nodeFinding struct {
	Name     string `json:"name"`
	Severity string `json:"severity"`
	Target   string `json:"target"`
	Detail   string `json:"detail"`
	Evidence string `json:"evidence"`
	PoC      string `json:"poc"`
	Status   string `json:"status"`
	// Fingerprint 节点算的三轴指纹（server 侧重新计算比对，不信任传输值）。
	Fingerprint string `json:"fingerprint,omitempty"`
	// Proof 逐字证据校验结果（verbatim/normalized/空）。
	Proof string `json:"proof,omitempty"`
	// POE 证明强度自评 0-4 + EvidenceRefs 证据绑定（发现↔流量 T 编号）——
	// server 对绑定流量逐字复核后定 verification。
	POE          int                     `json:"poe,omitempty"`
	EvidenceRefs []tools.EvidenceBinding `json:"evidence_refs,omitempty"`
	Steps        []struct {
		Note       string `json:"note"`
		Request    string `json:"request"`
		Response   string `json:"response"`
		Conclusion string `json:"conclusion"`
	} `json:"steps"`
}

// upsertFinding 按（项目、名称、目标）落一条发现；「名称+目标」未命中且三轴
// 指纹命中时按指纹归并（同一漏洞改个说法再报不堆重复条目）。不存在则插入
// （严重度、状态取节点上报值）；已存在则以后来的为准更新严重度/详情/证据/
// PoC/状态（空值不覆盖），并整体替换其利用链步骤。
//
// 指纹由 server 用 tools.FindingFingerprint 现算——不信任节点传输值，两端
// 同一实现保证键一致。指纹轴不全（空串）时只走「名称+目标」精确匹配。
//
// 原先只有「不存在才插入」一条路：节点随后标记的「确认 / 误报」与补充的步骤
// 永远到不了 server（阶段模式的「AI 验证」阶段因此形同虚设），插入时也没写
// status；且发现已存在时照样取 LastInsertId——单连接下拿到的是这条连接上一次
// 成功插入的任意行，步骤被挂到了错误的发现上。
func (n *NodeAPI) upsertFinding(projectID, taskID int64, f nodeFinding) error {
	fp := tools.FindingFingerprint(tools.Finding{
		Name: f.Name, Target: f.Target, Detail: f.Detail, Evidence: f.Evidence, PoC: f.PoC,
	})
	var id int64
	err := n.DB.QueryRow(`SELECT id FROM findings WHERE project_id=? AND name=? AND target=?`,
		projectID, f.Name, f.Target).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) && fp != "" {
		// 指纹归并：同项目同指纹视为同一条（改名/改措辞的重复上报）
		err = n.DB.QueryRow(`SELECT id FROM findings WHERE project_id=? AND fingerprint=?`,
			projectID, fp).Scan(&id)
	}
	switch {
	case errors.Is(err, sql.ErrNoRows):
		sev, status := f.Severity, f.Status
		if sev == "" {
			sev = "info"
		}
		if status == "" {
			status = "pending"
		}
		res, err := n.DB.Exec(`INSERT INTO findings(project_id,name,severity,target,detail,evidence,poc,status,source,fingerprint,proof,poe)
			VALUES(?,?,?,?,?,?,?,?,'node',?,?,?)`,
			projectID, f.Name, sev, f.Target, f.Detail, f.Evidence, f.PoC, status, fp, f.Proof, f.POE)
		if err != nil {
			return err
		}
		id, _ = res.LastInsertId() // 真实插入，这个 id 才可信
	case err != nil:
		return err
	default:
		if _, err := n.DB.Exec(`UPDATE findings SET
			severity=COALESCE(NULLIF(?,''),severity), detail=COALESCE(NULLIF(?,''),detail),
			evidence=COALESCE(NULLIF(?,''),evidence), poc=COALESCE(NULLIF(?,''),poc),
			status=COALESCE(NULLIF(?,''),status),
			fingerprint=CASE WHEN fingerprint='' THEN ? ELSE fingerprint END,
			proof=COALESCE(NULLIF(?,''),proof),
			poe=CASE WHEN ?>0 THEN ? ELSE poe END WHERE id=?`,
			f.Severity, f.Detail, f.Evidence, f.PoC, f.Status, fp, f.Proof, f.POE, f.POE, id); err != nil {
			return err
		}
		if _, err := n.DB.Exec(`DELETE FROM finding_steps WHERE finding_id=?`, id); err != nil {
			return err
		}
	}
	for seq, st := range f.Steps {
		if _, err := n.DB.Exec(`INSERT INTO finding_steps(finding_id,project_id,seq,note,request,response,conclusion)
			VALUES(?,?,?,?,?,?,?)`,
			id, projectID, seq+1, st.Note, st.Request, st.Response, st.Conclusion); err != nil {
			return err
		}
	}
	// 证据绑定复核（ARTEX evidence verification）：引用的任务内流量 →
	// traffic_logs（按 id 升序第 n 行），摘录逐字比对（tools.QuoteMatch——与节点
	// 侧环形缓冲同一实现）。复核结论：任一命中且 poe≥3 → verified；有绑定流量
	// 可比对但全未命中 → unverified；无绑定不动。绑定行整体替换（幂等）。
	if len(f.EvidenceRefs) > 0 {
		rows, terr := n.DB.Query(`SELECT id, COALESCE(response_body,'') FROM traffic_logs WHERE task_id=? ORDER BY id`, taskID)
		if terr != nil {
			return terr
		}
		var bodies []string
		var trafficIDs []int64
		for rows.Next() {
			var tid int64
			var body string
			if rows.Scan(&tid, &body) == nil {
				trafficIDs = append(trafficIDs, tid)
				bodies = append(bodies, body)
			}
		}
		rows.Close()
		resolved, anyMatch, best := 0, false, ""
		if _, err := n.DB.Exec(`DELETE FROM finding_evidence WHERE finding_id=?`, id); err != nil {
			return err
		}
		for _, e := range f.EvidenceRefs {
			idx := trafficRefIndex(e.Ref) // T<n> → n-1
			if idx < 0 || idx >= len(bodies) {
				// 引用解不到（流量丢失/编号越界）——绑定留痕，复核空
				_, _ = n.DB.Exec(`INSERT INTO finding_evidence(project_id,finding_id,traffic_id,ref,role,quote,verified)
					VALUES(?,?,?,?,?,?, '')`, projectID, id, 0, e.Ref, e.Role, e.Quote)
				continue
			}
			resolved++
			verified := tools.QuoteMatch(bodies[idx], e.Quote)
			if verified != "" {
				anyMatch = true
				if verified == "verbatim" || best == "" {
					best = verified
				}
			}
			_, _ = n.DB.Exec(`INSERT INTO finding_evidence(project_id,finding_id,traffic_id,ref,role,quote,verified)
				VALUES(?,?,?,?,?,?,?)`, projectID, id, trafficIDs[idx], e.Ref, e.Role, e.Quote, verified)
		}
		verification := ""
		switch {
		case anyMatch && f.POE >= 3:
			verification = "verified"
		case resolved > 0 && !anyMatch:
			// 有可比对的绑定流量但摘录全未命中——证据与主张对不上才叫
			// unverified；命中了但 POE<3 只是强度不足，不标
			verification = "unverified"
		}
		// proof 以服务端复核为准（有绑定时覆盖节点环形缓冲的即时判定）
		if best != "" {
			_, _ = n.DB.Exec(`UPDATE findings SET verification=?, proof=? WHERE id=?`,
				verification, best, id)
		} else {
			_, _ = n.DB.Exec(`UPDATE findings SET verification=? WHERE id=?`, verification, id)
		}
	}
	return nil
}

// trafficRefIndex T<n> 引用 → 0 起下标；解析失败返回 -1。
func trafficRefIndex(ref string) int {
	ref = strings.TrimSpace(strings.ToUpper(ref))
	if !strings.HasPrefix(ref, "T") || len(ref) < 2 {
		return -1
	}
	n := 0
	for _, c := range ref[1:] {
		if c < '0' || c > '9' {
			return -1
		}
		n = n*10 + int(c-'0')
		if n > 1_000_000 {
			return -1
		}
	}
	return n - 1
}

// stagedOrder 阶段模式流水线顺序（与 pipeline.STAGES 一致，看板进度条同序）。
var stagedOrder = []string{"recon", "mapping", "vulnscan", "verify", "report"}

func stageIndex(stage string) int {
	for i, s := range stagedOrder {
		if s == stage {
			return i
		}
	}
	return -1
}

// advanceStage 阶段模式的进度投影：节点日志条目自带结构化 stage 字段，按
// 流水线顺序推进 tasks.current_stage / stages_done——看板顶部五阶段进度条
// 读它（原先无写入点，进度条永远停在第 0 步）。只前进不后退：progress 批次
// 并发到达时乱序不致回退；自主模式与未知 stage 不适用。
func (n *NodeAPI) advanceStage(taskID int64, stages []string) {
	next := ""
	for _, s := range stages {
		if stageIndex(s) > stageIndex(next) {
			next = s
		}
	}
	if stageIndex(next) < 0 {
		return
	}
	var mode, current string
	if err := n.DB.QueryRow(`SELECT mode,current_stage FROM tasks WHERE id=?`, taskID).
		Scan(&mode, &current); err != nil || mode != "staged" || stageIndex(next) <= stageIndex(current) {
		return
	}
	done := []string{}
	for _, s := range stagedOrder[:stageIndex(next)] {
		done = append(done, s)
	}
	doneJSON, _ := json.Marshal(done)
	// 以读到的当前值作条件：并发批次里只有「推进」的那次生效
	_, _ = n.DB.Exec(`UPDATE tasks SET current_stage=?, stages_done=? WHERE id=? AND current_stage=?`,
		next, string(doneJSON), taskID, current)
}

// Progress: POST /api/nodes/progress — 节点执行中增量上报（长任务进度可见）。
func (n *NodeAPI) Progress(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TaskID     int64  `json:"task_id"`
		ClaimToken string `json:"claim_token"` // 认领令牌（claim fence）
		// 原样透传：persistNodeBatch 统一解码（含 status 与 steps——接口自己的
		// 匿名结构曾缺这两个字段，转发时被丢掉）
		Findings json.RawMessage `json:"findings"`
		Assets   []struct {
			Type   string `json:"type"`
			Value  string `json:"value"`
			Detail string `json:"detail"`
		} `json:"assets"`
		Logs []struct {
			Stage   string `json:"stage"`
			Tool    string `json:"tool"`
			Content string `json:"content"`
		} `json:"logs"`
		Traffic []struct {
			Method          string `json:"method"`
			URL             string `json:"url"`
			RequestBody     string `json:"request_body"`
			Status          int    `json:"status"`
			ResponseSnippet string `json:"response_snippet"`
			ResponseBody    string `json:"response_body"`
			SourceTool      string `json:"source_tool"`
		} `json:"traffic"`
		Knowledge      []api.KnowledgeIn `json:"knowledge"`
		FindingUpdates json.RawMessage   `json:"finding_updates"` // 运行中被更新过的发现
		Graph          json.RawMessage   `json:"graph"`           // 探索图写回
		GraphUpdates   json.RawMessage   `json:"graph_updates"`   // 探索图状态修正
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.TaskID == 0 {
		jerr(w, 422, "task_id required")
		return
	}
	// claim fence：令牌不匹配 = 已失去认领（重排/代停），拒绝写入
	if !n.verifyClaim(req.TaskID, req.ClaimToken) {
		jerr(w, 409, "claim lost: task requeued or stopped by watchdog")
		return
	}
	// 进度上报不做全量对账：finding_upserts 留空（仅最终结果携带）
	if err := n.persistNodeBatch(req.TaskID, req.Findings, req.Assets, req.Logs, req.Traffic,
		req.Knowledge, req.FindingUpdates, nil, req.Graph, req.GraphUpdates); err != nil {
		jerr(w, 500, err.Error())
		return
	}
	jout(w, 200, map[string]any{"ok": true})
}

func rowsAffected(res sql.Result) int64 {
	n, _ := res.RowsAffected()
	return n
}

func nilOrString(ns sql.NullString) any {
	if ns.Valid {
		return ns.String
	}
	return nil
}

// pushNotify 任务完成/失败时向配置的 webhook 推送 JSON（蓝本 _finish → push_event）。
func (n *NodeAPI) pushNotify(taskID int64, status, message string) {
	cfg := store.GetSetting(n.DB, "notify")
	if cfg == "" {
		return
	}
	var c struct {
		Enabled    bool   `json:"enabled"`
		WebhookURL string `json:"webhook_url"`
	}
	_ = json.Unmarshal([]byte(cfg), &c)
	if !c.Enabled || c.WebhookURL == "" {
		return
	}
	body, _ := json.Marshal(map[string]any{
		"event": "task_" + status, "title": fmt.Sprintf("任务 #%d %s", taskID, status),
		"body": message, "time": time.Now().UTC().Format(time.RFC3339)})
	go func() {
		client := &http.Client{Timeout: 10 * time.Second}
		req, _ := http.NewRequest(http.MethodPost, c.WebhookURL,
			strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
	}()
}

// reuseSavedSecret 部署表单里留空的密码 / 私钥，沿用该节点上次保存的——
// 「编辑 → 重新部署」不必每次重敲。只在主机和用户名都没变时沿用：换了
// 目标还拿旧密码去试，轻则认证失败，重则把对方账号试锁。
func reuseSavedSecret(db *sql.DB, req *deploy.SSHConfig) {
	if req.Password != "" && req.PrivateKey != "" {
		return
	}
	var raw string
	_ = db.QueryRow(`SELECT ssh_conf FROM nodes WHERE name=?`, req.NodeName).Scan(&raw)
	var saved deploy.SSHConfig
	if json.Unmarshal([]byte(raw), &saved) != nil ||
		!strings.EqualFold(strings.TrimSpace(saved.Host), strings.TrimSpace(req.Host)) ||
		saved.Username != req.Username ||
		(saved.AuthType != "" && saved.AuthType != req.AuthType) {
		return
	}
	if req.Password == "" {
		req.Password = saved.Password
	}
	if req.PrivateKey == "" {
		req.PrivateKey = saved.PrivateKey
	}
}

// DeployNode: POST /api/nodes/deploy — SSH 引导部署执行节点（异步，进度经 SSE 推送）。
// UI 填 VPS 连接信息 → server SSH 上去装 argus-node → 节点自行回连注册。
func (n *NodeAPI) DeployNode(w http.ResponseWriter, r *http.Request) {
	var req deploy.SSHConfig
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jerr(w, 422, "参数解析失败: "+err.Error())
		return
	}
	if req.Host == "" || req.Username == "" || req.NodeName == "" {
		jerr(w, 422, "host/username/node_name 必填")
		return
	}
	// host 清洗：内嵌端口/全角/零宽字符入口归一——SSH 拨号、nodes 表展示、
	// 隧道凭据恢复共用一份干净数据（"1.2.3.4:22" 拆出端口直达 SSH，
	// 而非被 JoinHostPort 拼成 "[1.2.3.4:22]:22" 当域名 lookup 超时）
	if h, hp, herr := deploy.CleanHostPort(req.Host); herr != nil {
		jerr(w, 422, herr.Error())
		return
	} else {
		req.Host = h
		if hp > 0 {
			req.Port = hp
		}
	}
	// 默认值
	if req.Port == 0 {
		req.Port = 22
	}
	if req.AuthType == "" {
		req.AuthType = "password"
	}
	reuseSavedSecret(n.DB, &req)
	if req.ServerURL == "" {
		req.ServerURL = "http://" + localIP() + ":7887"
	}
	if req.NodeToken == "" {
		// 注册端点要求管理 token（防开放注册）——部署下发的凭证必须与之匹配：
		// 优先专用部署 token（settings.node_deploy_token），否则直接用当前管理
		// token；本地模式（无 token）时注册放行，占位值即可。
		req.NodeToken = store.GetSetting(n.DB, "node_deploy_token")
		if req.NodeToken == "" && n.Admin != nil {
			req.NodeToken = n.Admin.Token()
		}
		if req.NodeToken == "" {
			req.NodeToken = "argus-node-auto"
		}
	}
	// 节点程序来源：平台推送（默认，上传 server 本机二进制）/ GitHub 下载
	//（远端机器直接从 Release 下载）。GitHub 来源的私有仓库鉴权在 server
	// 侧完成——换取签名下载地址下发，token 不落远端；凭据取设置页的
	// GitHub Token，未配置时回落环境变量 GITHUB_TOKEN。
	switch req.Source {
	case "", deploy.SourceServer:
		req.Source = deploy.SourceServer
	case deploy.SourceGitHub:
		// 仓库/版本格式入口预检——免得 SSH 连上远端才报格式错
		if err := deploy.CheckReleaseRef(req.ReleaseRepo, req.ReleaseTag); err != nil {
			jerr(w, 422, err.Error())
			return
		}
		req.GitHubToken = store.GetSetting(n.DB, "github_token")
		if req.GitHubToken == "" {
			req.GitHubToken = os.Getenv("GITHUB_TOKEN")
		}
	default:
		jerr(w, 422, "source must be server|github")
		return
	}
	// BinaryPath 留空——Deploy 内部会检测远端架构自动选择

	// 部署即上屏：预插 deploying 行（注册 UPSERT 激活），Web 界面立即可见；
	// 隧道模式同步落 SSH 凭据（server 重启后 TunnelManager.Restore 恢复通道）
	if req.Tunnel {
		if b, err := json.Marshal(req); err == nil {
			_, _ = n.DB.Exec(`
				INSERT INTO nodes(name,token,platform,status,last_seen,host,tunnel_ssh)
				VALUES(?, '', '', 'deploying', '', ?, ?)
				ON CONFLICT(name) DO UPDATE SET status='deploying', last_seen='', host=excluded.host, tunnel_ssh=excluded.tunnel_ssh`,
				req.NodeName, req.Host, string(b))
		}
	} else {
		_, _ = n.DB.Exec(`
			INSERT INTO nodes(name,token,platform,status,last_seen,host)
			VALUES(?, '', '', 'deploying', '', ?)
			ON CONFLICT(name) DO UPDATE SET status='deploying', last_seen='', host=excluded.host, tunnel_ssh=''`,
			req.NodeName, req.Host)
	}

	// SSH 观测凭据落库：部署表单的连接信息兼作 ssh_conf（成败都写——部署
	// 失败凭据依然有效，节点详情页的监控/测试照常可用）
	if sc, merr := json.Marshal(api.SSHConf{Host: req.Host, Port: req.Port,
		Username: req.Username, AuthType: req.AuthType,
		Password: req.Password, PrivateKey: req.PrivateKey}); merr == nil {
		_, _ = n.DB.Exec(`UPDATE nodes SET ssh_conf=? WHERE name=?`, string(sc), req.NodeName)
	}

	// 异步部署（分步推送进度；panic/整体超时兜底——goroutine 卡死会让
	// 状态永远「部署中」，实测踩过）
	go func() {
		result := deploy.Result{OK: false, Message: "部署 goroutine 异常退出"}
		defer func() {
			if p := recover(); p != nil {
				result = deploy.Result{OK: false, Message: fmt.Sprintf("部署内部错误: %v", p)}
			}
			if !result.OK {
				_, _ = n.DB.Exec(
					`UPDATE nodes SET status='deploy_failed' WHERE name=? AND status='deploying'`,
					req.NodeName)
			} else {
				// 部署成功但节点尚未回连注册——deploying 转 offline
				//（「已装好、等回连」；注册 UPSERT 转 online。ServerURL 不可达
				// 时停在 offline 而非误导性的「部署中」）
				_, _ = n.DB.Exec(
					`UPDATE nodes SET status='offline' WHERE name=? AND status='deploying'`,
					req.NodeName)
			}
			// 部署结果落库（SSE 即发即焚，落库后可回查/排障）
			if b, err := json.Marshal(result); err == nil {
				_, _ = n.DB.Exec(`UPDATE nodes SET last_deploy=? WHERE name=?`,
					string(b), req.NodeName)
			}
			// 隧道模式：接管部署连接建 remote forward（节点连 VPS 本机
			// 17887 经隧道回 server；看门狗自动重拨，重启后凭据恢复）
			if result.OK && req.Tunnel && result.KeepClient != nil && n.Tunnels != nil {
				if err := n.Tunnels.Attach(req.NodeName, req, result.KeepClient); err != nil {
					n.Bus.Publish("node_deploy", map[string]any{
						"node_name": req.NodeName, "partial": true,
						"step": "⚠ 隧道建立失败: " + err.Error() + "（节点暂时无法回连，可重新部署）",
					})
				} else {
					n.Bus.Publish("node_deploy", map[string]any{
						"node_name": req.NodeName, "partial": true,
						"step": "🔗 SSH 隧道已建立并托管（断线自动重连）: VPS " +
							deploy.TunnelRemoteAddr + " → 本机 " + deploy.TunnelServerAddr,
					})
				}
			}
			n.Bus.Publish("node_deploy", map[string]any{
				"node_name": req.NodeName, "host": req.Host, "result": result,
			})
		}()
		done := make(chan deploy.Result, 1)
		go func() {
			done <- deploy.DeployWithProgress(req, func(step string) {
				n.Bus.Publish("node_deploy", map[string]any{
					"node_name": req.NodeName, "host": req.Host,
					"partial": true, "step": step,
				})
			})
		}()
		select {
		case result = <-done:
		case <-time.After(5 * time.Minute):
			result = deploy.Result{OK: false,
				Message: "部署整体超时（>5min）：SSH 链路过慢或远端无响应"}
		}
	}()
	jout(w, 200, map[string]any{
		"ok": true, "message": "部署已启动（异步），结果将实时推送到节点列表",
		"node_name": req.NodeName,
	})
}

// localIP 获取本机非回环 IP（节点回连地址用）。
func localIP() string {
	conn, err := net.Dial("udp", "8.8.8.8:53")
	if err != nil {
		return "127.0.0.1"
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).IP.String()
}
