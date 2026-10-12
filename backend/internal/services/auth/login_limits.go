package auth

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"gorm.io/gorm"
)

type LoginLimitResult struct {
	Attempts    int
	WaitSeconds int
}

func LoginBucketKey(scope, value string) string {
	return fmt.Sprintf("%s:%x", scope, sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(value)))))
}

// Atomic PostgreSQL upsert reserves attempts BEFORE password/TOTP evaluation.
// Shared across workers/restarts. Exhausted windows never extend on retries.
// A bounded purge removes old distinct identities without retaining emails/IPs.
func ReserveLoginAttempt(ctx context.Context, db *gorm.DB, key string, limit int, window time.Duration) (LoginLimitResult, error) {
	var result LoginLimitResult
	if db == nil {
		return result, fmt.Errorf("login rate store unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	query := `WITH purge AS (
 DELETE FROM login_attempt_buckets WHERE key IN
 (SELECT key FROM login_attempt_buckets WHERE key <> ? AND expires_at < CURRENT_TIMESTAMP - INTERVAL '1 day' LIMIT 16 FOR UPDATE SKIP LOCKED)
)
INSERT INTO login_attempt_buckets AS b (key, attempts, expires_at)
VALUES (?, 1, CURRENT_TIMESTAMP + CAST(? AS integer) * INTERVAL '1 second')
ON CONFLICT (key) DO UPDATE SET
 attempts = CASE WHEN b.expires_at <= CURRENT_TIMESTAMP THEN 1 ELSE LEAST(b.attempts + 1, ?) END,
 expires_at = CASE WHEN b.expires_at <= CURRENT_TIMESTAMP THEN CURRENT_TIMESTAMP + CAST(? AS integer) * INTERVAL '1 second' ELSE b.expires_at END
RETURNING attempts, GREATEST(1, CEIL(EXTRACT(EPOCH FROM (expires_at - CURRENT_TIMESTAMP))))::integer AS wait_seconds`
	seconds := int(window / time.Second)
	tx := db.WithContext(ctx).Raw(query, key, key, seconds, limit+1, seconds).Scan(&result)
	if tx.Error != nil {
		return result, tx.Error
	}
	if tx.RowsAffected != 1 || result.Attempts < 1 || result.WaitSeconds < 1 {
		return result, fmt.Errorf("invalid rate limit result")
	}
	return result, nil
}

// Trust forwarded addresses only from explicitly configured immediate proxies.
// Walk X-Forwarded-For right-to-left; attacker supplied leftmost entries cannot
// override the first untrusted hop. Invalid chains use the socket peer instead.
func LoginClientIP(r *http.Request, trustedCIDRs string) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return "unknown"
	}
	peer = peer.Unmap()
	trusted := func(ip netip.Addr) bool {
		for _, raw := range strings.Split(trustedCIDRs, ",") {
			if p, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil && p.Contains(ip.Unmap()) {
				return true
			}
		}
		return false
	}
	actual := peer
	if trusted(peer) {
		chain := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
		if len(chain) <= 20 {
			for i := len(chain) - 1; i >= 0; i-- {
				ip, err := netip.ParseAddr(strings.TrimSpace(chain[i]))
				if err != nil {
					actual = peer
					break
				}
				actual = ip.Unmap()
				if !trusted(actual) {
					break
				}
			}
		}
	}
	// IPv6 clients cannot bypass the IP budget simply by rotating interface IDs.
	if actual.Is6() {
		return netip.PrefixFrom(actual, 64).Masked().String()
	}
	return actual.String()
}
