package internal

import (
	"path/filepath"
	"testing"

	"github.com/casbin/casbin/v2"
	"github.com/casbin/casbin/v2/model"
	"gorm.io/gorm"
)

func newDeleteScopeFixture(t *testing.T) (*gormAdapter, *gormAdapter) {
	t.Helper()
	db, err := gorm.Open(openSQLite(filepath.Join(t.TempDir(), "delete-scope.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	all, err := newGORMAdapter(db, "policy_fixture", "", "")
	if err != nil {
		t.Fatal(err)
	}
	tenant, err := newGORMAdapter(db, "policy_fixture", "v0", "tenant_a")
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range [][]string{
		{"tenant_a", "/shared", "GET"},
		{"tenant_b", "/shared", "GET"},
		{"tenant_a", "/keep", "POST"},
	} {
		if err := all.AddPolicy("p", "p", rule); err != nil {
			t.Fatal(err)
		}
	}
	return all, tenant
}

func assertDeleteScopeRows(t *testing.T, all *gormAdapter, want ...[]string) {
	t.Helper()
	var rows []casbinRule
	if err := all.table().Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	if len(rows) != len(want) {
		t.Errorf("stored rule count = %d, want %d", len(rows), len(want))
	}
	for _, rule := range want {
		expected := lineToRule("p", rule)
		found := false
		for _, actual := range rows {
			actual.ID = 0
			if actual == expected {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected exact synthetic rule not retained: %v", rule)
		}
	}
}

func TestGORMAdapter_FilteredDeletePreservesTenantThroughCasbin(t *testing.T) {
	all, tenant := newDeleteScopeFixture(t)
	md, err := model.NewModelFromString(testModel)
	if err != nil {
		t.Fatal(err)
	}
	e, err := casbin.NewEnforcer(md, tenant)
	if err != nil {
		t.Fatal(err)
	}
	// The Casbin callback omits the tenant dimension. Only tenant_a's
	// matching row is loaded into this enforcer and may be deleted.
	removed, err := e.RemoveFilteredPolicy(1, "/shared", "GET")
	if err != nil || !removed {
		t.Fatalf("Casbin RemoveFilteredPolicy: removed=%v err=%v", removed, err)
	}
	assertDeleteScopeRows(t, all, []string{"tenant_b", "/shared", "GET"}, []string{"tenant_a", "/keep", "POST"})
}

func TestGORMAdapter_FilteredDeleteInvalidDoesNotMutate(t *testing.T) {
	tests := []struct {
		name, ptype string
		index       int
		values      []string
	}{
		{"negative-index", "p", -1, []string{"tenant_a"}},
		{"index-overrun", "p", 6, []string{"tenant_a"}},
		{"value-overrun", "p", 5, []string{"x", "y"}},
		{"no-values", "p", 0, nil},
		{"empty-ptype", "", 0, []string{"tenant_a"}},
		{"foreign-tenant", "p", 0, []string{"tenant_b"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			all, tenant := newDeleteScopeFixture(t)
			defer func() {
				if recover() != nil {
					t.Error("invalid filter panicked; expected a typed error before any delete")
				}
				assertDeleteScopeRows(t, all, []string{"tenant_a", "/shared", "GET"}, []string{"tenant_b", "/shared", "GET"}, []string{"tenant_a", "/keep", "POST"})
			}()
			if err := tenant.RemoveFilteredPolicy("p", tt.ptype, tt.index, tt.values...); err == nil {
				t.Error("invalid filtered deletion returned success")
			}
		})
	}
}

func TestGORMAdapter_FilteredDeleteWildcardRemainsTenantBound(t *testing.T) {
	all, tenant := newDeleteScopeFixture(t)
	if err := tenant.RemoveFilteredPolicy("p", "p", 0, "", "", "GET"); err != nil {
		t.Fatal(err)
	}
	assertDeleteScopeRows(t, all, []string{"tenant_b", "/shared", "GET"}, []string{"tenant_a", "/keep", "POST"})
}

func TestGORMAdapter_RemovePolicyUsesExactStoredTuple(t *testing.T) {
	all, tenant := newDeleteScopeFixture(t)
	// Same prefix but a distinct stored tuple. GORM struct Where would
	// omit empty padded columns and delete this row with the shorter one.
	longer := []string{"tenant_a", "/shared", "GET", "extra"}
	if err := all.AddPolicy("p", "p", longer); err != nil {
		t.Fatal(err)
	}
	if err := tenant.RemovePolicy("p", "p", []string{"tenant_a", "/shared", "GET"}); err != nil {
		t.Fatal(err)
	}
	assertDeleteScopeRows(t, all, []string{"tenant_b", "/shared", "GET"}, []string{"tenant_a", "/keep", "POST"}, longer)
}
