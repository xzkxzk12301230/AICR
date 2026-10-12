package auth

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func TestLoginReservationUsesAtomicSharedWindow(t *testing.T) {
	sqlDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	db, err := gorm.Open(postgres.New(postgres.Config{Conn: sqlDB}), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	key := LoginBucketKey("identifier", " User@Example.com ")
	if key != LoginBucketKey("identifier", "user@example.com") {
		t.Fatal("case/space bypass")
	}
	mock.ExpectQuery(`(?s)WITH purge AS.*FOR UPDATE SKIP LOCKED.*ON CONFLICT \(key\) DO UPDATE SET.*LEAST.*RETURNING attempts`).WithArgs(key, key, 900, 6, 900).WillReturnRows(sqlmock.NewRows([]string{"attempts", "wait_seconds"}).AddRow(6, 42))
	result, err := ReserveLoginAttempt(context.Background(), db, key, 5, 15*time.Minute)
	if err != nil || result.Attempts != 6 || result.WaitSeconds != 42 {
		t.Fatal(result, err)
	}
	if err = mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestProxyTrustAndIPv6LoginBudget(t *testing.T) {
	for _, tc := range []struct{ peer, forward, trust, want string }{
		{"8.8.8.8:123", "1.1.1.1", "", "8.8.8.8"},
		{"10.0.0.2:123", "1.1.1.1, 9.9.9.9, 10.0.0.3", "10.0.0.2/32,10.0.0.3/32", "9.9.9.9"},
		{"10.0.0.2:123", "not an ip", "10.0.0.2/32", "10.0.0.2"},
		{"[2001:4860:1234:abcd::99]:123", "", "", "2001:4860:1234:abcd::/64"},
		{"[::ffff:8.8.8.8]:123", "", "", "8.8.8.8"},
	} {
		r := httptest.NewRequest("POST", "/login", nil)
		r.RemoteAddr = tc.peer
		r.Header.Set("X-Forwarded-For", tc.forward)
		if got := LoginClientIP(r, tc.trust); got != tc.want {
			t.Fatalf("%+v got %s", tc, got)
		}
	}
}
