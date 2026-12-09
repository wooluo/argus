package scope

import (
	"net/netip"
	"testing"
)

// TestGuardCheckAddr 拨号时刻 IP 轴判定：IP/CIDR 规则内放行、外拒绝；
// 域名规则不参与地址轴（名字授权走 CheckHost）。
func TestGuardCheckAddr(t *testing.T) {
	g := New(1, []Rule{
		{Type: "ip", Value: "10.0.0.5"},
		{Type: "cidr", Value: "192.168.1.0/24"},
		{Type: "domain", Value: "example.com"},
	}, nil)

	cases := []struct {
		ip   string
		want bool
	}{
		{"10.0.0.5", true},
		{"192.168.1.77", true},
		{"192.168.2.1", false},
		{"10.0.0.6", false},
		{"93.184.216.34", false}, // example.com 的 A 记录也不该过地址轴
	}
	for _, c := range cases {
		a, err := netip.ParseAddr(c.ip)
		if err != nil {
			t.Fatalf("parse %s: %v", c.ip, err)
		}
		if got := g.CheckAddr(a); got != c.want {
			t.Errorf("CheckAddr(%s) = %v, want %v", c.ip, got, c.want)
		}
	}
}
