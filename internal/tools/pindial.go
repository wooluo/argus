package tools

// pindial.go: 拨号时刻范围钉扎（参考 ARTEX PinnedDialer 语义，原创实现）。
//
// URL 字符串的范围检查发生在请求之前（工具侧 EnsureURL）；这里在**连接时刻**
// 按新鲜 DNS 再核一遍——防的是 DNS rebinding：范围内域名在检查时解析到正常
// 地址、实际拨号时解析到回环/链路本地（云元数据 169.254.169.254 等）。规则：
//
//   - 拨 IP 字面量：地址本身必须落 IP/CIDR 范围（CheckAddr）
//   - 拨域名（域名在范围内 / allow_hosts 白名单）：CheckHost 复核后按解析地址
//     筛选——公网地址与范围内地址放行；回环/链路本地/未指定/组播地址必须
//     自身落 IP/CIDR 范围，否则视为 rebinding 信号丢弃；全部被丢弃即拒绝连接
//   - Scope 未接线 / 未实现 CheckAddr：域名路径只做敏感地址兜底过滤
//
// 显式 ARGUS_TARGET_PROXY 时全量流量走代理、拨号对象是代理主机——钉扎跳过
// （规避 WAF 是操作者的主动决策，见 netpolicy.go）。

import (
	"context"
	"fmt"
	"net"
	"net/netip"
)

// addrChecker Scope 的可选能力（scope.Guard 已实现）；测试替身可不实现。
type addrChecker interface {
	CheckAddr(netip.Addr) bool
}

// sensitiveAddr rebinding 载荷地址：回环 / 链路本地（含云元数据）/ 未指定 /
// 组播。内网私网段（10/8 等）不算——对授权内网域目标做测试是 argus 的常见
// 用法，私网解析结果不应误拦。
func sensitiveAddr(a netip.Addr) bool {
	return a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsUnspecified() || a.IsMulticast()
}

// ipToAddr net.IP → netip.Addr（To4 归一，避免 4-in-6 形态与 scope 存储键
// 不一致——LookupIPAddr 可能给 4-in-6 映射地址）。
func ipToAddr(ip net.IP) (netip.Addr, bool) {
	if v4 := ip.To4(); v4 != nil {
		a, ok := netip.AddrFromSlice(v4)
		return a, ok
	}
	a, ok := netip.AddrFromSlice(ip)
	return a, ok
}

// pinnedDialer 拨号时刻范围复核的 DialContext；Scope 未接线返回 nil（调用方
// 不装）。每次请求独立解析 DNS，不跨请求缓存解析结果——rebinding 防御依赖
// 的就是「按当下解析判定」，缓存反而制造检查/拨号窗口差。
func (tc *Context) pinnedDialer() func(ctx context.Context, network, addr string) (net.Conn, error) {
	if tc == nil || tc.Scope == nil {
		return nil
	}
	ac, _ := tc.Scope.(addrChecker)
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("范围钉扎: 拨号地址无法解析 %s", addr)
		}
		d := net.Dialer{}
		// IP 字面量：拨到的地址本身必须落 IP/CIDR 范围
		if ip, perr := netip.ParseAddr(host); perr == nil {
			if ac != nil && !ac.CheckAddr(ip.Unmap()) {
				return nil, fmt.Errorf("范围钉扎: 拨号地址 %s 不在授权 IP/CIDR 范围内", ip)
			}
			return d.DialContext(ctx, network, addr)
		}
		// 域名：连接时刻复核名字仍在范围（对「正要拨的精确名字」 invariant）
		if !tc.Scope.CheckHost(host) {
			return nil, fmt.Errorf("范围钉扎: 拨号主机 %s 不在授权范围内", host)
		}
		ips, rerr := net.DefaultResolver.LookupIPAddr(ctx, host)
		if rerr != nil {
			return nil, rerr // DNS 失败原样返回，不伪造范围结论
		}
		for _, ia := range ips {
			a, ok := ipToAddr(ia.IP)
			if !ok {
				continue
			}
			// 敏感地址（回环/链路本地…）必须自身落 IP/CIDR 范围，否则丢弃
			if sensitiveAddr(a) && (ac == nil || !ac.CheckAddr(a)) {
				continue
			}
			return d.DialContext(ctx, network, net.JoinHostPort(a.String(), port))
		}
		return nil, fmt.Errorf(
			"范围钉扎: %s 解析出的全部地址均为敏感地址（回环/链路本地）且不在 IP/CIDR 范围内——疑似 DNS rebinding，拒绝连接", host)
	}
}
