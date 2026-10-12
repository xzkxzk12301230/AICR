// Package reponet is the shared, fail-closed repository egress boundary.
package reponet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var ErrDenied = errors.New("仓库地址被安全策略拒绝：仅允许 HTTP/HTTPS/SSH Git 地址，内网或非标准端口仓库须由部署管理员配置可信域名:端口或严格 CIDR 白名单")

// Explain deployment failures without echoing URLs, credentials, DNS answers or remote bodies.
func policyDenied(reason string) error {
	return fmt.Errorf("%w；%s", ErrDenied, reason)
}

var hostPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]*$`)
var sshUserPattern = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$`)
var scpPattern = regexp.MustCompile(`^([a-zA-Z0-9_][a-zA-Z0-9_.-]*)@([a-zA-Z0-9][a-zA-Z0-9.-]*):([^\s]+)$`)

type Target struct {
	URL        *url.URL
	Host, Port string
	IP         netip.Addr
}

func parse(raw string) (*Target, error) {
	if raw != strings.TrimSpace(raw) || strings.ContainsAny(raw, "\\\r\n\t\x00 ") {
		return nil, ErrDenied
	}
	if m := scpPattern.FindStringSubmatch(raw); m != nil {
		raw = "ssh://" + m[1] + "@" + m[2] + "/" + m[3]
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Host == "" {
		return nil, ErrDenied
	}
	port := u.Port()
	switch u.Scheme {
	case "http":
		if port == "" {
			port = "80"
		}
	case "https":
		if port == "" {
			port = "443"
		}
	case "ssh":
		if port == "" {
			port = "22"
		}
	default:
		return nil, ErrDenied
	}
	if u.User != nil {
		if u.Scheme != "ssh" || !sshUserPattern.MatchString(u.User.Username()) {
			return nil, ErrDenied
		}
		if _, password := u.User.Password(); password {
			return nil, ErrDenied
		}
	}
	host := strings.ToLower(u.Hostname())
	if strings.HasSuffix(host, ".") || strings.Contains(host, "%") {
		return nil, ErrDenied
	}
	if _, err := netip.ParseAddr(host); err != nil && !hostPattern.MatchString(host) {
		return nil, ErrDenied
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return nil, ErrDenied
	}
	return &Target{URL: u, Host: host, Port: port}, nil
}

// Loopback, link-local/metadata, transition and other special-use addresses can
// never be enabled by the private Git allowlist.
func forbidden(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return true
	}
	for _, raw := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "::/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16"} {
		if netip.MustParsePrefix(raw).Contains(ip) {
			return true
		}
	}
	return false
}

type lookupFunc func(context.Context, string, string) ([]netip.Addr, error)

func resolve(ctx context.Context, raw, allowJSON string, lookup lookupFunc) (*Target, error) {
	return resolvePolicy(ctx, raw, allowJSON, "", lookup)
}

// Trusted hosts are an explicit deployment trust decision: DNS may change within
// private/public unicast space, but special addresses remain forbidden. An exact
// CIDR entry takes precedence, so adding a host never weakens an existing pin.
func resolvePolicy(ctx context.Context, raw, allowJSON, trustedHosts string, lookup lookupFunc) (*Target, error) {
	t, err := parse(raw)
	if err != nil {
		return nil, err
	}
	allow := map[string][]string{}
	if strings.TrimSpace(allowJSON) != "" && json.Unmarshal([]byte(allowJSON), &allow) != nil {
		return nil, policyDenied("服务端 AICR_GIT_PRIVATE_ALLOWLIST 不是有效的 JSON 对象，应为域名:端口到 CIDR 数组的映射")
	}
	ranges, listed := allow[net.JoinHostPort(t.Host, t.Port)]
	trusted := false
	if strings.TrimSpace(trustedHosts) != "" {
		for _, entry := range strings.Split(trustedHosts, ",") {
			entry = strings.ToLower(strings.TrimSpace(entry))
			host, port, err := net.SplitHostPort(entry)
			n, portErr := strconv.Atoi(port)
			_, ipErr := netip.ParseAddr(host)
			if err != nil || portErr != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port ||
				!hostPattern.MatchString(host) || strings.HasSuffix(host, ".") || strings.Contains(host, "..") || ipErr == nil {
				return nil, policyDenied("服务端 AICR_GIT_TRUSTED_HOSTS 格式错误：使用逗号分隔的精确域名:端口，不允许 URL、IP 或通配符")
			}
			if entry == net.JoinHostPort(t.Host, t.Port) {
				trusted = true
			}
		}
	}
	var prefixes []netip.Prefix
	for _, value := range ranges {
		p, err := netip.ParsePrefix(value)
		if err != nil {
			return nil, policyDenied("服务端 AICR_GIT_PRIVATE_ALLOWLIST 的当前仓库条目包含无效 CIDR，单个 IPv4 地址须使用 /32")
		}
		prefixes = append(prefixes, p)
	}
	defaultPort := map[string]string{"http": "80", "https": "443", "ssh": "22"}[t.URL.Scheme]
	if t.Port != defaultPort && !listed && !trusted {
		return nil, policyDenied("当前仓库使用非标准端口，请超级管理员在系统设置 → Git 访问白名单添加精确域名:端口；公网非标准端口也需要显式放行，保存后重试，无须重启")
	}
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(t.Host); err == nil {
		ips = []netip.Addr{ip}
	} else {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		ips, err = lookup(ctx, "ip", t.Host)
		if err != nil || len(ips) == 0 {
			return nil, policyDenied("后端无法解析仓库域名，请检查后端容器的 DNS 和网络配置")
		}
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		if forbidden(ip) {
			return nil, policyDenied("仓库域名解析到本机、链路本地或其他禁止访问的特殊地址，不能通过白名单放行")
		}
		if listed || (ip.IsPrivate() && !trusted) {
			matched := false
			for _, p := range prefixes {
				if p.Contains(ip) {
					matched = true
					break
				}
			}
			if !listed {
				return nil, policyDenied("仓库域名解析到内网地址，请超级管理员在系统设置 → Git 访问白名单添加精确域名:端口，保存后重试")
			}
			if !matched {
				return nil, policyDenied("仓库解析地址不在当前白名单条目的 CIDR 范围内；请部署管理员核对容器 DNS 及所有 A/AAAA 地址，不要扩大为任意地址范围")
			}
		}
	}
	t.IP = ips[0].Unmap()
	return t, nil
}

func Resolve(ctx context.Context, raw string) (*Target, error) {
	if db := policyDB.Load(); db != nil {
		s, err := ReadSettings(ctx, db)
		if err != nil {
			return nil, policyDenied("无法读取 Git 访问策略，请超级管理员检查系统设置和数据库；为避免绕过防护，本次访问已拒绝")
		}
		strict, hosts := s.policyValues()
		return resolvePolicy(ctx, raw, strict, hosts, net.DefaultResolver.LookupNetIP)
	}
	return resolvePolicy(ctx, raw, os.Getenv("AICR_GIT_PRIVATE_ALLOWLIST"), os.Getenv("AICR_GIT_TRUSTED_HOSTS"), net.DefaultResolver.LookupNetIP)
}

func Validate(ctx context.Context, raw string) error { _, err := Resolve(ctx, raw); return err }

// No remote response body, credentials or internal service banners in errors.
func GitError() error {
	return errors.New("Git 仓库访问失败，请检查仓库地址、授权、网络或服务端仓库白名单配置")
}
