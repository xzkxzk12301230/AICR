package handlers

import (
	"errors"
	"github.com/DATA-DOG/go-sqlmock"
	"github.com/gin-gonic/gin"
	"testing"
)

func TestRepositorySettingsRequireSuperAdmin(t *testing.T) {
	for _, role := range []string{"", "member", "auditor", "dept_admin"} {
		h := &Handler{}
		r := gin.New()
		r.Use(func(c *gin.Context) { c.Set("user_role", role) })
		r.GET("/policy", h.GetRepositoryAccessSettings)
		r.PUT("/policy", h.UpdateRepositoryAccessSettings)
		for _, method := range []string{"GET", "PUT"} {
			w := securityRequest(r, method, "/policy", `{"entries":[{"host":"dev.redxun.cn:18080","cidrs":[]}]}`)
			if w.Code != 403 {
				t.Fatal(role, method, w.Code)
			}
		}
	}
}

func TestRepositorySettingsValidateBeforeWrite(t *testing.T) {
	for _, body := range []string{`{}`, `{"entries":null}`, `{"entries":[{"host":"*.redxun.cn:18080"}]}`, `{"entries":[{"host":"git.corp:443","cidrs":["bad"]}]}`, `{"entries":[{"host":"git.corp:443"},{"host":"GIT.corp:443"}]}`} {
		r := gin.New()
		r.Use(func(c *gin.Context) { c.Set("user_role", "super_admin") })
		r.PUT("/policy", (&Handler{}).UpdateRepositoryAccessSettings)
		w := securityRequest(r, "PUT", "/policy", body)
		if w.Code != 400 {
			t.Fatal(body, w.Code)
		}
	}
}

func TestRepositorySettingsSaveAndClear(t *testing.T) {
	for _, body := range []string{`{"entries":[{"host":"dev.redxun.cn:18080","cidrs":[]}]}`, `{"entries":[]}`} {
		db, mock := securityDB(t)
		mock.ExpectExec(`INSERT INTO "system_settings" .*ON CONFLICT`).WillReturnResult(sqlmock.NewResult(1, 1))
		mock.ExpectExec(`INSERT INTO "audit_logs"`).WillReturnResult(sqlmock.NewResult(1, 1))
		r := gin.New()
		r.Use(func(c *gin.Context) { c.Set("user_role", "super_admin"); c.Set("user_id", "admin") })
		r.PUT("/policy", (&Handler{DB: db}).UpdateRepositoryAccessSettings)
		w := securityRequest(r, "PUT", "/policy", body)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
}

func TestRepositorySettingsDBWriteFailureNotReportedAsSuccess(t *testing.T) {
	db, mock := securityDB(t)
	mock.ExpectExec(`INSERT INTO "system_settings"`).WillReturnError(errors.New("offline"))
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set("user_role", "super_admin") })
	r.PUT("/policy", (&Handler{DB: db}).UpdateRepositoryAccessSettings)
	w := securityRequest(r, "PUT", "/policy", `{"entries":[]}`)
	if w.Code != 500 {
		t.Fatal(w.Code)
	}
}
