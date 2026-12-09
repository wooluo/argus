package pipeline

import (
	"strings"
	"testing"

	"github.com/wooluo/argus/internal/tools"
)

// TestNoiseBlockInjection 噪音档位任务书块：档位启用才注入，含限速旗标；
// 未配置 Limits 时无此块。
func TestNoiseBlockInjection(t *testing.T) {
	quiet := &tools.Limits{NoiseProfile: "quiet"}
	blk := noiseBlock(quiet)
	if !strings.Contains(blk, "噪音档位") || !strings.Contains(blk, "quiet") {
		t.Errorf("quiet 档位块应包含档位说明: %q", blk)
	}
	for _, flag := range []string{"--max-rate 2", "-rl 2", "--rate 2", "--threads 1"} {
		if !strings.Contains(blk, flag) {
			t.Errorf("档位块应含限速旗标 %s", flag)
		}
	}
	if noiseBlock(&tools.Limits{}) != "" {
		t.Error("未启用档位不应注入噪音块")
	}
	if noiseBlock(nil) != "" {
		t.Error("无 Limits 不应注入噪音块")
	}
	_, _, _, _, nb := contextBlocks(Brief{Limits: &tools.Limits{NoiseProfile: "balanced"}})
	if !strings.Contains(nb, "balanced") {
		t.Error("contextBlocks 应透传噪音块")
	}
}
