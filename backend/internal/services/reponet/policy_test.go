package reponet

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func resolver(ips ...string) lookupFunc {
	return func(context.Context, string, string) ([]netip.Addr, error) {
		var out []netip.Addr
		for _, ip := range ips {
			out = append(out, netip.MustParseAddr(ip))
		}
		return out, nil
	}
}

func TestRepositoryPolicy(t *testing.T) {
	for _, raw := range []string{"file:///etc/passwd", "/etc/passwd", "C:/secret", "ext::sh -c whoami", "git://example.com/a.git", "ftp://example.com/a", "http://127.0.0.1:8080/", "https://[::1]/", "https://[::ffff:127.0.0.1]/", "http://169.254.169.254/", "http://100.100.100.200/", "http://0.0.0.0/", "https://10.1.2.3/a", "https://u:p@example.com/a", "http://example.com:8000/a", "https://example.com/a?x=1", "ssh://-oProxyCommand@example.com/a", "https://example.com./a", "https://example.com\\@localhost/a"} {
		t.Run(raw, func(t *testing.T) {
			if _, err := resolve(context.Background(), raw, "", resolver("8.8.8.8")); err == nil {
				t.Fatal("unsafe address accepted")
			}
		})
	}
	for _, raw := range []string{"https://github.com/org/repo.git", "http://git.example/org/repo.git", "git@git.example:org/repo.git", "ssh://git@git.example/org/repo.git"} {
		if _, err := resolve(context.Background(), raw, "", resolver("8.8.8.8")); err != nil {
			t.Fatalf("valid remote blocked: %s %v", raw, err)
		}
	}
	for _, ips := range [][]string{{"127.0.0.1"}, {"8.8.8.8", "10.0.0.1"}, {"::ffff:169.254.169.254"}, {"64:ff9b::7f00:1"}} {
		if _, err := resolve(context.Background(), "https://git.example/r", "", resolver(ips...)); err == nil {
			t.Fatal("DNS private/mixed/transition address accepted")
		}
	}
}

func TestPrivateRepositoryRequiresExactHostPortAndCIDR(t *testing.T) {
	allow := `{"git.corp:8443":["10.20.30.40/32"]}`
	if target, err := resolve(context.Background(), "https://git.corp:8443/team/repo.git", allow, resolver("10.20.30.40")); err != nil || target.IP.String() != "10.20.30.40" {
		t.Fatal("approved private Git blocked", err)
	}
	for _, raw := range []string{"https://git.corp/team/repo.git", "https://other.corp:8443/team/repo.git", "https://10.20.30.40:8443/team/repo.git"} {
		if _, err := resolve(context.Background(), raw, allow, resolver("10.20.30.40")); err == nil {
			t.Fatal("allowlist scope escaped")
		}
	}
	for _, ip := range []string{"10.20.30.41", "8.8.8.8"} {
		if _, err := resolve(context.Background(), "https://git.corp:8443/r", allow, resolver(ip)); err == nil {
			t.Fatal("CIDR restriction escaped")
		}
	}
	if _, err := resolve(context.Background(), "http://127.0.0.1/", `{"127.0.0.1:80":["127.0.0.0/8"]}`, resolver()); err == nil {
		t.Fatal("loopback allowlisted")
	}
	if _, err := resolve(context.Background(), "https://git.example/r", "invalid json", resolver("8.8.8.8")); err == nil {
		t.Fatal("bad deployment policy failed open")
	}
}

func TestGitPreparationRemovesEgressOverrides(t *testing.T) {
	t.Setenv("AICR_GIT_PRIVATE_ALLOWLIST", "")
	cmd := exec.Command("git", "ls-remote", "https://8.8.8.8/r.git")
	cmd.Env = []string{"PATH=test", "GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http.proxy", "GIT_CONFIG_VALUE_0=evil", "GIT_SSL_NO_VERIFY=1", "HTTPS_PROXY=http://evil", "NO_PROXY=*", "GIT_ASKPASS=trusted-helper", "AICR_GIT_TOKEN=test-token"}
	close, err := Prepare(context.Background(), cmd, "https://8.8.8.8/r.git")
	if err != nil {
		t.Fatal(err)
	}
	defer close()
	env := strings.Join(cmd.Env, "\n")
	args := strings.Join(cmd.Args, " ")
	for _, bad := range []string{"GIT_CONFIG_COUNT", "GIT_SSL_NO_VERIFY", "NO_PROXY=*", "http://evil"} {
		if strings.Contains(env, bad) {
			t.Fatal("unsafe env retained", bad)
		}
	}
	for _, want := range []string{"GIT_ALLOW_PROTOCOL=https", "GIT_LFS_SKIP_SMUDGE=1", "GIT_ASKPASS=trusted-helper"} {
		if !strings.Contains(env, want) {
			t.Fatal("missing protection/helper", want)
		}
	}
	if !strings.Contains(args, "http.followRedirects=false") || !strings.Contains(args, "http.proxy=http://127.0.0.1:") {
		t.Fatal("HTTP not confined")
	}
	ssh := exec.Command("git", "ls-remote", "ssh://git@8.8.8.8/r.git")
	closeSSH, err := Prepare(context.Background(), ssh, "ssh://git@8.8.8.8/r.git")
	if err != nil {
		t.Fatal(err)
	}
	defer closeSSH()
	for _, want := range []string{"HostName=8.8.8.8", "ProxyCommand=none", "ProxyJump=none", "CanonicalizeHostname=no"} {
		if !strings.Contains(strings.Join(ssh.Env, "\n"), want) {
			t.Fatal("SSH not pinned", want)
		}
	}
}

func TestAPIClientAllowsQueryButStillDeniesUnsafeOrigin(t *testing.T) {
	t.Setenv("AICR_GIT_PRIVATE_ALLOWLIST", "")
	client, close, err := HTTPClient(context.Background(), "https://8.8.8.8/api/branches?per_page=100")
	if err != nil {
		t.Fatal("API query rejected", err)
	}
	defer close()
	if client.CheckRedirect(&http.Request{}, nil) == nil {
		t.Fatal("API redirects allowed")
	}
	for _, raw := range []string{"http://127.0.0.1/api?x=1", "file:///etc/passwd?x=1"} {
		if _, close, err := HTTPClient(context.Background(), raw); err == nil {
			close()
			t.Fatal("unsafe API origin accepted")
		}
	}
}

func TestProxyPinsDestinationAndBlocksRedirectAlternates(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "http://127.0.0.1:12345/private", 302)
			return
		}
		if r.URL.RawQuery != "service=git-upload-pack" {
			t.Error("Git query lost")
		}
		io.WriteString(w, "git fixture")
	}))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	_, port, _ := net.SplitHostPort(u.Host)
	// Local fixture transport only; production Resolve forbids loopback.
	target := &Target{URL: &url.URL{Scheme: "http", Host: "git.fixture:" + port}, Host: "git.fixture", Port: port, IP: netip.MustParseAddr("127.0.0.1")}
	proxy, close, err := startProxy(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	defer close()
	p, _ := url.Parse(proxy)
	tr := &http.Transport{Proxy: http.ProxyURL(p)}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr}
	resp, err := client.Get("http://git.fixture:" + port + "/info/refs?service=git-upload-pack")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "git fixture" {
		t.Fatalf("valid Git request failed: %d %s", resp.StatusCode, body)
	}
	resp, err = client.Get("http://git.fixture:" + port + "/redirect")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 || hits.Load() != 2 {
		t.Fatal("redirect reached second destination")
	}
	resp, err = client.Get("http://other.fixture:" + port + "/objects/info/alternates")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 || hits.Load() != 2 {
		t.Fatal("alternate host permitted")
	}
}

func TestProxyHTTPSConnectTunnel(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "tls git") }))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	_, port, _ := net.SplitHostPort(u.Host)
	target := &Target{URL: &url.URL{Scheme: "https"}, Host: "git.fixture", Port: port, IP: netip.MustParseAddr("127.0.0.1")}
	proxy, close, err := startProxy(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	defer close()
	p, _ := url.Parse(proxy)
	tr := &http.Transport{Proxy: http.ProxyURL(p), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer tr.CloseIdleConnections() // fixture cert only
	resp, err := (&http.Client{Transport: tr}).Get("https://git.fixture:" + port + "/info/refs")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "tls git" {
		t.Fatal("TLS tunnel failed")
	}
}

func TestRealGitUsesPinnedProxyAndDoesNotFollowRedirect(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git executable unavailable")
	}
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if strings.HasPrefix(r.URL.Path, "/redirect") {
			http.Redirect(w, r, "http://127.0.0.1:12345/private", 302)
			return
		}
		if r.URL.RawQuery != "service=git-upload-pack" {
			t.Error("unexpected Git request", r.URL)
		}
		w.Header().Set("Content-Type", "application/x-git-upload-pack-advertisement")
		packet := func(s string) { fmt.Fprintf(w, "%04x%s", len(s)+4, s) }
		packet("# service=git-upload-pack\n")
		io.WriteString(w, "0000")
		packet(strings.Repeat("1", 40) + " refs/heads/main\n")
		io.WriteString(w, "0000")
	}))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	_, port, _ := net.SplitHostPort(u.Host)
	for _, path := range []string{"/repo.git", "/redirect.git"} {
		raw := "http://git.fixture:" + port + path
		parsed, _ := url.Parse(raw)
		// Test-only pinned loopback fixture, never reachable through Resolve.
		target := &Target{URL: parsed, Host: "git.fixture", Port: port, IP: netip.MustParseAddr("127.0.0.1")}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		cmd := exec.CommandContext(ctx, git, "ls-remote", "--heads", raw)
		close, err := prepareTarget(ctx, cmd, target)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		out, err := cmd.CombinedOutput()
		close()
		cancel()
		if path == "/repo.git" && (err != nil || !strings.Contains(string(out), "refs/heads/main")) {
			t.Fatalf("real Git integration failed: %v %s", err, out)
		}
		if path == "/redirect.git" && err == nil {
			t.Fatal("redirect unexpectedly succeeded")
		}
	}
	if hits.Load() != 2 {
		t.Fatalf("unexpected origin request count: %d", hits.Load())
	}
}
