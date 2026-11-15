package handlers

import (
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/config"
	"github.com/gin-gonic/gin"
)

func withFakeLDAP(t *testing.T, ok bool) {
	t.Helper()
	oldCfg := config.Config
	oldAuth := ldapAuthenticate
	config.Config = &config.AppConfig{AuthLDAPEnabled: true}
	ldapAuthenticate = func(string, string) bool { return ok }
	t.Cleanup(func() {
		config.Config = oldCfg
		ldapAuthenticate = oldAuth
	})
}

func TestLDAPLoginRejectsSameNamedLocalAccount(t *testing.T) {
	withFakeLDAP(t, true)
	db, mock := securityDB(t)
	expectLoginReservation(mock, 1) // ip
	expectLoginReservation(mock, 1) // identifier
	mock.ExpectQuery(`SELECT .*users`).WillReturnRows(
		sqlmock.NewRows([]string{"id", "email", "username", "role", "is_active", "is_ldap"}).
			AddRow("local-admin", "admin@example.com", "admin", "super_admin", true, false))
	r := gin.New()
	r.POST("/ldap", (&Handler{DB: db}).LDAPLogin)
	w := securityRequest(r, "POST", "/ldap", `{"username":"admin","password":"directory-password"}`)
	if w.Code != 409 || !strings.Contains(w.Body.String(), "local_account_conflict") {
		t.Fatalf("expected 409 local_account_conflict, got %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "access_token") {
		t.Fatal("tokens issued for local account via LDAP")
	}
}

func TestLDAPLoginStillUsesExistingLDAPAccount(t *testing.T) {
	withFakeLDAP(t, true)
	db, mock := securityDB(t)
	expectLoginReservation(mock, 1)
	expectLoginReservation(mock, 1)
	mock.ExpectQuery(`SELECT .*users`).WillReturnRows(
		sqlmock.NewRows([]string{"id", "email", "username", "role", "is_active", "is_ldap"}).
			AddRow("ldap-user", "alice@example.com", "alice", "member", false, true))
	expectLoginReservation(mock, 1) // account
	r := gin.New()
	r.POST("/ldap", (&Handler{DB: db}).LDAPLogin)
	w := securityRequest(r, "POST", "/ldap", `{"username":"alice","password":"directory-password"}`)
	// Existing LDAP account is accepted and proceeds to the normal checks
	// (here: pending activation).
	if w.Code != 403 || !strings.Contains(w.Body.String(), "account_disabled") {
		t.Fatalf("expected existing LDAP account to reach activation check, got %d %s", w.Code, w.Body.String())
	}
}
