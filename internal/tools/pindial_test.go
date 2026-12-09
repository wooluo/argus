package tools

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

// ipScope 按 host 名单放行、按 IP 名单放行的范围护栏（带 CheckAddr）。
type ipScope struct {
	hosts map[string]bool
	ips   map[string]bool
}

func (s ipScope) CheckHost(h string) bool { return s.hosts[strings.ToLower(h)] }
func (s ipScope) CheckURL(raw string) bool {
	parsed, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return s.CheckHost(parsed.Hostname())
}
func (s ipScope) EnsureHost(h string) error {
	if !s.CheckHost(h) {
		return Errorf("目标 %s 不在授权范围内", h)
	}
	return nil
}
func (s ipScope) EnsureURL(u string) error {
	if !s.CheckURL(u) {
		return Errorf("目标 %s 不在授权范围内", u)
	}
	return nil
}
func (s ipScope) Describe() string { return "ipScope(test)" }
func (s ipScope) CheckAddr(a netip.Addr) bool {
	return s.ips[a.String()]
}

func TestSensitiveAddr(t *testing.T) {
	for _, c := range []struct {
		ip   string
		want bool
	}{
		{"127.0.0.1", true}, {"::1", true}, // 回环
		{"169.254.169.254", true}, {"fe80::1", true}, // 链路本地（云元数据）
		{"0.0.0.0", true}, {"224.0.0.1", true}, // 未指定 / 组播
		{"10.1.2.3", false}, {"192.168.1.10", false}, // 内网私网——不误拦
		{"93.184.216.34", false}, // 公网
	} {
		a, err := netip.ParseAddr(c.ip)
		if err != nil {
			t.Fatalf("parse %s: %v", c.ip, err)
		}
		if got := sensitiveAddr(a); got != c.want {
			t.Errorf("sensitiveAddr(%s) = %v, want %v", c.ip, got, c.want)
		}
	}
}

func TestPinnedDialerLiteralIP(t *testing.T) {
	// 范围只授权 127.0.0.1：拨范围外 IP 字面量应被拒
	tc := &Context{Scope: ipScope{
		hosts: map[string]bool{"127.0.0.1": true},
		ips:   map[string]bool{"127.0.0.1": true},
	}}
	dial := tc.pinnedDialer()
	if dial == nil {
		t.Fatal("pinnedDialer 不应为 nil（Scope 已接线）")
	}
	if _, err := dial(context.Background(), "tcp", "192.0.2.1:80"); err == nil {
		t.Error("拨范围外 IP 字面量应被范围钉扎拒绝")
	}

	// 授权 IP：真实监听 + 拨通
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("本地监听失败: %v", err)
	}
	defer ln.Close()
	conn, err := dial(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("拨授权 IP 应放行: %v", err)
	}
	conn.Close()
}

func TestPinnedDialerRebinding(t *testing.T) {
	// localhost 名字在范围内，但解析为 127.0.0.1（敏感地址）且未落 IP 范围
	// ——rebending 形态：授权域名解析到回环
	tc := &Context{Scope: ipScope{
		hosts: map[string]bool{"localhost": true, "127.0.0.1": true},
		ips:   map[string]bool{},
	}}
	dial := tc.pinnedDialer()
	_, err := dial(context.Background(), "tcp", "localhost:80")
	if err == nil {
		t.Fatal("域名解析到敏感地址且未授权应拒绝（疑似 DNS rebinding）")
	}
	if !strings.Contains(err.Error(), "rebinding") {
		t.Errorf("错误信息应指明 rebinding: %v", err)
	}
}

func TestRedirectScopeGate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://192.0.2.1/landing", http.StatusFound)
	}))
	defer srv.Close()

	tc := &Context{Scope: ipScope{
		hosts: map[string]bool{"127.0.0.1": true},
		ips:   map[string]bool{"127.0.0.1": true},
	}}

	// follow=true：302 跳范围外 → 当场截停报错
	_, _, _, _, err := tc.DoRequest(context.Background(), "GET", srv.URL, "", nil, true)
	if err == nil {
		t.Fatal("重定向到范围外目标应报错")
	}
	if !strings.Contains(err.Error(), "重定向越界") {
		t.Errorf("错误应注明重定向越界: %v", err)
	}

	// follow=false：不跟随，返回 302 本身（修复前默认策略会静默跟 10 跳）
	status, _, _, _, err := tc.DoRequest(context.Background(), "GET", srv.URL, "", nil, false)
	if err != nil {
		t.Fatalf("follow=false 不应报错: %v", err)
	}
	if status != http.StatusFound {
		t.Errorf("follow=false 应返回重定向响应本身（302），得到 %d", status)
	}
}
