package reponet

import (
	"context"
	"errors"
	"github.com/DATA-DOG/go-sqlmock"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"testing"
)

func TestPersistedRepositoryPolicyOverridesEnvironmentAndRefreshes(t *testing.T) {
	sqlDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	db, err := gorm.Open(postgres.New(postgres.Config{Conn: sqlDB}), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	ConfigureStore(db)
	defer ConfigureStore(nil)
	t.Setenv("AICR_GIT_TRUSTED_HOSTS", "stale.corp:443")
	// Reads of the same process observe new shared DB values without a restart.
	for _, body := range []string{`{"entries":[{"host":"dev.redxun.cn:18080","cidrs":[]}]}`, `{"entries":[]}`} {
		mock.ExpectQuery(`SELECT .*system_settings`).WillReturnRows(sqlmock.NewRows([]string{"key", "value"}).AddRow(SettingsKey, body))
		s, err := ReadSettings(context.Background(), db)
		if err != nil {
			t.Fatal(err)
		}
		_, hosts := s.policyValues()
		if hosts == "stale.corp:443" {
			t.Fatal("persisted policy did not override environment")
		}
		if body == `{"entries":[]}` && (len(s.Entries) != 0 || s.Entries == nil) {
			t.Fatal("clear not persisted")
		}
	}
	mock.ExpectQuery(`SELECT .*system_settings`).WillReturnError(errors.New("database down"))
	if _, err := Resolve(context.Background(), "https://8.8.8.8/r.git"); !errors.Is(err, ErrDenied) {
		t.Fatal("database failure failed open", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestRepositorySettingsEmptyDefaultNeedsNoEnvironment(t *testing.T) {
	sqlDB, mock, _ := sqlmock.New()
	defer sqlDB.Close()
	db, err := gorm.Open(postgres.New(postgres.Config{Conn: sqlDB}), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("AICR_GIT_TRUSTED_HOSTS", "")
	t.Setenv("AICR_GIT_PRIVATE_ALLOWLIST", "")
	mock.ExpectQuery(`SELECT .*system_settings`).WillReturnRows(sqlmock.NewRows([]string{"key", "value"}))
	s, err := ReadSettings(context.Background(), db)
	if err != nil || s.Entries == nil || len(s.Entries) != 0 {
		t.Fatal("empty defaults not API-safe", s, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
