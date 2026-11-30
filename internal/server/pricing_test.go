package server

import (
	"testing"

	"github.com/wooluo/argus/internal/store"
)

// 成本折算回归：最长前缀匹配、分模型合计、default 回落、无表落 NULL。
func TestTaskCost(t *testing.T) {
	pricing := map[string]pricingRule{
		"glm-4.7": {PromptPerM: 1, CompletionPerM: 4},
		"default": {PromptPerM: 2, CompletionPerM: 8},
	}

	// 分模型命中：glm-4.7-flash 按前缀价（1/4），另一个模型落 default（2/8）
	byModel := map[string]map[string]int64{
		"glm-4.7-flash": {"prompt": 1_000_000, "completion": 500_000},
		"other-model":   {"prompt": 250_000, "completion": 125_000},
	}
	total := map[string]int64{"prompt": 1_250_000, "completion": 625_000}
	cost := taskCost(pricing, byModel, total).(float64)
	want := 1*1.0 + 0.5*4 + 0.25*2 + 0.125*8 // 1+2 + 0.5+1 = 4.5
	if diff := cost - want; diff < -1e-9 || diff > 1e-9 {
		t.Fatalf("折算应得 %v，实际 %v", want, cost)
	}

	// 未命中前缀的模型回落 default 单价（逐模型口径）
	cost = taskCost(pricing, map[string]map[string]int64{
		"a": {"prompt": 100_000, "completion": 50_000},
	}, total).(float64)
	if diff := cost - (0.1*2 + 0.05*8); diff < -1e-9 || diff > 1e-9 {
		t.Fatalf("未命中模型应按 default 单价折算，实际 %v", cost)
	}

	// byModel 为空 → default × 合计
	cost = taskCost(pricing, nil, total).(float64)
	if diff := cost - (1.25*2 + 0.625*8); diff < -1e-9 || diff > 1e-9 {
		t.Fatalf("无分模型数据应按 default×合计折算，实际 %v", cost)
	}

	// 无 default：部分命中仍返回已命中模型的折算（glm-4.7-flash 命中，other 跳过）
	cost = taskCost(map[string]pricingRule{"glm-4.7": {PromptPerM: 1}}, byModel, total).(float64)
	if diff := cost - (1*1.0 + 0.5*0); diff < -1e-9 || diff > 1e-9 {
		t.Fatalf("部分命中应只算命中部分，实际 %v", cost)
	}

	// 无 default 且全未命中 → nil（未折算）
	if got := taskCost(map[string]pricingRule{"glm-4.7": {PromptPerM: 1}},
		map[string]map[string]int64{"other": {"prompt": 1}}, nil); got != nil {
		t.Fatalf("全未命中应返回 nil，得到 %v", got)
	}

	// 空表 → nil
	if taskCost(nil, byModel, total) != nil {
		t.Fatalf("空价格表应返回 nil")
	}
}

// loadPricing 从 settings 读表。
func TestLoadPricing(t *testing.T) {
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if loadPricing(db) != nil {
		t.Fatalf("未配置应返回 nil")
	}
	if err := store.SetSetting(db, "pricing", `{"glm":{"prompt_per_m":1,"completion_per_m":2}}`); err != nil {
		t.Fatal(err)
	}
	p := loadPricing(db)
	if p == nil || len(p) != 1 {
		t.Fatalf("应读出 1 条规则")
	}
	if err := store.SetSetting(db, "pricing", `{bad json`); err != nil {
		t.Fatal(err)
	}
	if loadPricing(db) != nil {
		t.Fatalf("坏 JSON 应回 nil")
	}
}
