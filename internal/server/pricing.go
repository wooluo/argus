package server

// pricing.go: 任务成本折算（借鉴 redcell cost accounting 思路，原创实现）。
// 设置页 settings 键 "pricing"（JSON，每百万 token 美元价）：
//
//	{"<模型ID前缀>": {"prompt_per_m": 2.0, "completion_per_m": 8.0},
//	 "default":      {"prompt_per_m": 1.0, "completion_per_m": 4.0}}
//
// ReportResult 收尾时按 tokens_by_model 逐模型折算（分层用脑后各角色可能是
// 不同模型）；分模型都没有命中时回落 "default" 规则 × 合计用量；连 default
// 都没有就落 NULL（tasks.cost 为空 = 未折算，不是 0 美元）。

import (
	"database/sql"
	"encoding/json"
	"strings"

	"github.com/wooluo/argus/internal/store"
)

type pricingRule struct {
	PromptPerM     float64 `json:"prompt_per_m"`
	CompletionPerM float64 `json:"completion_per_m"`
}

// loadPricing 读价格表（空/坏 JSON 返回 nil）。
func loadPricing(db *sql.DB) map[string]pricingRule {
	raw := store.GetSetting(db, "pricing")
	if raw == "" {
		return nil
	}
	var p map[string]pricingRule
	if json.Unmarshal([]byte(raw), &p) != nil || len(p) == 0 {
		return nil
	}
	return p
}

// matchPricing 最长前缀匹配（「glm-4.7-flash」先于「glm-4.7」命中）；无命中返回 ok=false。
func matchPricing(pricing map[string]pricingRule, model string) (pricingRule, bool) {
	bestKey := ""
	var best pricingRule
	for pat, rule := range pricing {
		if pat == "default" {
			continue
		}
		if strings.HasPrefix(model, pat) && len(pat) > len(bestKey) {
			bestKey, best = pat, rule
		}
	}
	if bestKey != "" {
		return best, true
	}
	if rule, ok := pricing["default"]; ok {
		return rule, true
	}
	return pricingRule{}, false
}

// taskCost 折算任务花费（美元）。分模型命中优先；全未命中回落 default × 合计；
// 无表可算返回 nil（列落 NULL）。
func taskCost(pricing map[string]pricingRule, byModel map[string]map[string]int64, total map[string]int64) any {
	if pricing == nil {
		return nil
	}
	cost := 0.0
	matched := false
	for model, u := range byModel {
		rule, ok := matchPricing(pricing, model)
		if !ok {
			continue
		}
		matched = true
		cost += float64(u["prompt"])*rule.PromptPerM/1e6 +
			float64(u["completion"])*rule.CompletionPerM/1e6
	}
	if !matched {
		rule, ok := pricing["default"]
		if !ok {
			return nil
		}
		cost = float64(total["prompt"])*rule.PromptPerM/1e6 +
			float64(total["completion"])*rule.CompletionPerM/1e6
	}
	return cost
}
