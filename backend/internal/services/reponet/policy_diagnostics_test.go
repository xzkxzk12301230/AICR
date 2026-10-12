package reponet

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestCustomPortGitDeploymentDiagnostics(t *testing.T) {
	const raw = "http://dev.redxun.cn:18080/project/qms/iqc.git"
	// Fixture address only; not a claim about the deployment's actual DNS.
	const allowed = `{"dev.redxun.cn:18080":["10.20.30.40/32"]}`
	for _, tc := range []struct{ policy, ip, message string }{
		{"", "10.20.30.40", "非标准端口"},
		{"", "8.8.8.8", "非标准端口"},
		{"invalid", "10.20.30.40", "JSON"},
		{`{"dev.redxun.cn:18080":["10.20.30.40"]}`, "10.20.30.40", "无效 CIDR"},
		{allowed, "10.20.30.41", "CIDR 范围"},
		{allowed, "127.0.0.1", "禁止访问"},
	} {
		_, err := resolve(context.Background(), raw, tc.policy, resolver(tc.ip))
		if !errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), tc.message) {
			t.Fatalf("expected %s, got %v", tc.message, err)
		}
		if strings.Contains(err.Error(), tc.ip) || strings.Contains(err.Error(), "/project/qms") {
			t.Fatal("diagnostic exposes target details")
		}
	}
	target, err := resolve(context.Background(), raw, allowed, resolver("10.20.30.40"))
	if err != nil || target.Port != "18080" || target.IP.String() != "10.20.30.40" {
		t.Fatal("explicitly approved custom-port repository rejected", err)
	}
}

func TestTrustedGitDomainsSupportChangingDNSWithoutCIDRMaintenance(t *testing.T) {
	const hosts = "dev.redxun.cn:18080,git.corp:443"
	const raw = "http://dev.redxun.cn:18080/project/qms/iqc.git"
	for _, ip := range []string{"10.20.30.40", "172.18.10.20", "192.168.1.20", "8.8.8.8", "fd12::10"} {
		target, err := resolvePolicy(context.Background(), raw, "", hosts, resolver(ip))
		if err != nil || target.IP.String() != ip {
			t.Fatalf("trusted DNS update rejected: %v", err)
		}
	}
	for _, unsafe := range []string{
		"http://other.corp:18080/r", "http://dev.redxun.cn:18081/r", "http://sub.dev.redxun.cn:18080/r",
		"http://dev.redxun.cn.evil:18080/r", "http://10.20.30.40:18080/r", "file:///etc/passwd",
	} {
		if _, err := resolvePolicy(context.Background(), unsafe, "", hosts, resolver("10.20.30.40")); err == nil {
			t.Fatal("trusted host boundary escaped", unsafe)
		}
	}
	for _, ip := range []string{"127.0.0.1", "::1", "::ffff:127.0.0.1", "169.254.169.254", "100.100.100.200", "0.0.0.0", "fe80::1"} {
		if _, err := resolvePolicy(context.Background(), raw, "", hosts, resolver("10.20.30.40", ip)); err == nil {
			t.Fatal("mixed DNS special address accepted", ip)
		}
	}
	if _, err := resolvePolicy(context.Background(), raw, `{"dev.redxun.cn:18080":["10.20.30.40/32"]}`, hosts, resolver("10.20.30.41")); err == nil {
		t.Fatal("trusted domain bypassed explicit CIDR")
	}
	for _, bad := range []string{"*.redxun.cn:18080", "http://dev.redxun.cn:18080", "dev.redxun.cn", "dev.redxun.cn:0", "dev.redxun.cn:65536", "10.20.30.40:18080"} {
		if _, err := resolvePolicy(context.Background(), raw, "", bad, resolver("10.20.30.40")); err == nil {
			t.Fatal("invalid trust configuration accepted", bad)
		}
	}
}
