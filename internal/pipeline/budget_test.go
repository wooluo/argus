package pipeline

import (
	"testing"

	"github.com/wooluo/argus/internal/llm"
)

// Token 预算的 staged 直达收尾判定：默认估算 50k、累计口径、未配置恒否。
func TestStageBudgetShort(t *testing.T) {
	rc := roleClients{hunt: llm.NewClient(llm.DefaultProvider(llm.Config{Model: "m"}))} // 本段消耗 0

	// 剩余不足默认估算（50k）→ 短缺
	if !stageBudgetShort(Brief{TokenBudget: 40_000, TokensSpentPrior: 10_000}, rc, 0) {
		t.Fatalf("剩余 30k < 50k 估算应判短缺")
	}
	// 充足 → 不短缺
	if stageBudgetShort(Brief{TokenBudget: 1_000_000, TokensSpentPrior: 0}, rc, 0) {
		t.Fatalf("剩余充足不应判短缺")
	}
	// 累计口径：上限 100k、重排前已花 60k → 只剩 40k < 50k → 短缺（不吃双重预算）
	if !stageBudgetShort(Brief{TokenBudget: 100_000, TokensSpentPrior: 60_000}, rc, 0) {
		t.Fatalf("重排累计口径应判短缺")
	}
	// 未配置 → 恒否
	if stageBudgetShort(Brief{}, rc, 0) {
		t.Fatalf("未配置预算恒不短缺")
	}
}

// spent 闭包：累计 = 重排前 + 本段各角色（同指针只算一次）。
func TestSpentClosure(t *testing.T) {
	hunt := llm.NewClient(llm.DefaultProvider(llm.Config{Model: "m"}))
	// 没分工时 review/aux 是同一个 hunt 指针——去重后不重复计数
	rc := roleClients{hunt: hunt, review: hunt, aux: hunt}
	b := Brief{TokensSpentPrior: 500}
	fn := spent(b, rc)
	if got := fn(); got != 500 {
		t.Fatalf("零消耗时闭包应只含累计值 500，得到 %d", got)
	}
}
