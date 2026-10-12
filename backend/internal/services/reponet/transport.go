package reponet

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"
)

func (t *Target) authority() string { return net.JoinHostPort(t.Host, t.Port) }
func (t *Target) dial(ctx context.Context) (net.Conn, error) {
	return (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(t.IP.String(), t.Port))
}

// Resolve exactly once and connect to the validated numeric IP. No proxies,
// redirects or later DNS lookup can change the actual connection destination.
func HTTPClient(ctx context.Context, raw string) (*http.Client, func(), error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, func() {}, ErrDenied
	}
	// API query parameters are legitimate; they do not change the origin.
	u.RawQuery = ""
	u.ForceQuery = false
	t, err := Resolve(ctx, u.String())
	if err != nil || t.URL.Scheme == "ssh" {
		return nil, func() {}, ErrDenied
	}
	tr := &http.Transport{Proxy: nil, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 15 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if strings.ToLower(addr) != t.authority() {
				return nil, ErrDenied
			}
			return t.dial(ctx)
		}}
	return &http.Client{Transport: tr, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return ErrDenied }}, tr.CloseIdleConnections, nil
}

// A command-scoped proxy restricts *all* Git HTTP requests, including dumb-HTTP
// alternates/pack URLs, to one validated origin. curl DNS overrides alone do not
// constrain requests to a second host supplied by a malicious Git server.
func startProxy(parent context.Context, t *Target) (string, func(), error) {
	ctx, cancel := context.WithCancel(parent)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		cancel()
		return "", func() {}, err
	}
	tr := &http.Transport{Proxy: nil, ResponseHeaderTimeout: 20 * time.Second, DialContext: func(c context.Context, _, addr string) (net.Conn, error) {
		if strings.ToLower(addr) != t.authority() {
			return nil, ErrDenied
		}
		return t.dial(c)
	}}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			if t.URL.Scheme != "https" || strings.ToLower(r.Host) != t.authority() {
				http.Error(w, "denied", 403)
				return
			}
			up, err := t.dial(ctx)
			if err != nil {
				http.Error(w, "unavailable", 502)
				return
			}
			defer up.Close()
			client, rw, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer client.Close()
			stop := context.AfterFunc(ctx, func() { client.Close(); up.Close() })
			defer stop()
			if _, err = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
				return
			}
			if rw.Flush() != nil {
				return
			}
			done := make(chan struct{})
			go func() { io.Copy(up, rw); up.Close(); close(done) }()
			io.Copy(client, up)
			client.Close()
			<-done
			return
		}
		p, err := proxyTarget(r.URL)
		if err != nil || t.URL.Scheme != "http" || p.URL.Scheme != "http" || p.authority() != t.authority() {
			http.Error(w, "denied", 403)
			return
		}
		// Git smart HTTP includes a query; parse() intentionally rejects queries
		// for user repository inputs, so the request is checked separately below.
		forward := r.Clone(ctx)
		forward.RequestURI = ""
		forward.Header.Del("Proxy-Authorization")
		resp, err := tr.RoundTrip(forward)
		if err != nil {
			http.Error(w, "unavailable", 502)
			return
		}
		defer resp.Body.Close()
		for k, values := range resp.Header {
			for _, v := range values {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, resp.Body)
	})
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 64 << 10}
	go srv.Serve(ln)
	stop := context.AfterFunc(ctx, func() { srv.Close(); tr.CloseIdleConnections() })
	return "http://" + ln.Addr().String(), func() { cancel(); stop(); srv.Close(); tr.CloseIdleConnections() }, nil
}

// Prepare runs AFTER AICR's credential helper configuration and before exec.
// Its cleanup must remain alive through CombinedOutput/checkout/fetch.
func Prepare(ctx context.Context, cmd *exec.Cmd, raw string) (func(), error) {
	t, err := Resolve(ctx, raw)
	if err != nil {
		return func() {}, err
	}
	return prepareTarget(ctx, cmd, t)
}

func prepareTarget(ctx context.Context, cmd *exec.Cmd, t *Target) (func(), error) {
	var err error
	base := cmd.Env
	if len(base) == 0 {
		base = os.Environ()
	}
	var env []string
	ssh := "ssh"
	for _, s := range base {
		key, _, _ := strings.Cut(s, "=")
		k := strings.ToUpper(key)
		if k == "GIT_SSH_COMMAND" && strings.HasPrefix(s, "GIT_SSH_COMMAND=ssh -i ") {
			ssh = strings.TrimPrefix(s, "GIT_SSH_COMMAND=")
		}
		if strings.HasPrefix(k, "GIT_") && k != "GIT_ASKPASS" {
			continue
		}
		if k == "HTTP_PROXY" || k == "HTTPS_PROXY" || k == "ALL_PROXY" || k == "NO_PROXY" || k == "SSH_AUTH_SOCK" {
			continue
		}
		env = append(env, s)
	}
	// Ignore host Git configuration, interactive prompts and LFS smudge fetches.
	env = append(env, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_SYSTEM="+os.DevNull, "GIT_TERMINAL_PROMPT=0", "GIT_LFS_SKIP_SMUDGE=1", "GIT_ALLOW_PROTOCOL="+t.URL.Scheme, "NO_PROXY=", "no_proxy=")
	flags := []string{"-c", "protocol.allow=never", "-c", "protocol." + t.URL.Scheme + ".allow=always", "-c", "http.followRedirects=false", "-c", "http.sslVerify=true", "-c", "credential.helper=", "-c", "core.hooksPath=" + os.DevNull, "-c", "submodule.recurse=false"}
	cleanup := func() {}
	if t.URL.Scheme == "ssh" {
		// Options precede the caller's trusted key options: OpenSSH uses the first
		// obtained value. No ssh_config ProxyCommand/ProxyJump/hostname rewrite.
		ssh = "ssh -F " + os.DevNull + " -o HostName=" + t.IP.String() + " -o HostKeyAlias=" + t.Host + " -o ProxyCommand=none -o ProxyJump=none -o CanonicalizeHostname=no -o BatchMode=yes -o PermitLocalCommand=no " + strings.TrimPrefix(ssh, "ssh")
		env = append(env, "GIT_SSH_COMMAND="+ssh, "GIT_SSH_VARIANT=ssh")
	} else {
		var proxy string
		proxy, cleanup, err = startProxy(ctx, t)
		if err != nil {
			return func() {}, err
		}
		flags = append(flags, "-c", "http.proxy="+proxy, "-c", "remote.origin.proxy="+proxy, "-c", "http."+t.URL.Scheme+"://"+t.URL.Host+"/.proxy="+proxy)
	}
	cmd.Env = env
	cmd.Args = append([]string{cmd.Args[0]}, append(flags, cmd.Args[1:]...)...)
	return cleanup, nil
}

// Kept local to proxy verification: the query does not influence the authority.
func proxyTarget(u *url.URL) (*Target, error) {
	c := *u
	c.RawQuery = ""
	c.ForceQuery = false
	return parse(c.String())
}

func Output(ctx context.Context, cmd *exec.Cmd, raw string) ([]byte, error) {
	cleanup, err := Prepare(ctx, cmd, raw)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, GitCommandError(out)
	}
	return out, nil
}
