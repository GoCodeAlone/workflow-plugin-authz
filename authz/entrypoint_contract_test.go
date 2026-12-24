package authz

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/GoCodeAlone/modular"
	"github.com/GoCodeAlone/workflow"
	"github.com/GoCodeAlone/workflow/config"
	"github.com/GoCodeAlone/workflow/plugin"
	pluginpipeline "github.com/GoCodeAlone/workflow/plugins/pipelinesteps"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// Use the public engine-native factories exactly as documented for a host
// plugin embedding authz. No RecordStep, mocked authorization, or alternate
// decision implementation is involved in the YAML path.
type authzContractHostPlugin struct{ plugin.BaseEnginePlugin }

func (p *authzContractHostPlugin) ModuleFactories() map[string]plugin.ModuleFactory {
	return map[string]plugin.ModuleFactory{"authz.casbin": NewCasbinModuleFactory()}
}
func (p *authzContractHostPlugin) StepFactories() map[string]plugin.StepFactory {
	return StepFactories()
}

func authzContractSeed() *SeedConfig {
	return &SeedConfig{
		Policies: [][]string{
			{"tenant_a_reader", "tenant/a/jobs", "read"},
			{"tenant_a_operator", "tenant/a/jobs", "cancel"},
			{"tenant_b_operator", "tenant/b/jobs", "cancel"},
			{"individual", "tenant/a/jobs", "read"},
		},
		RoleAssignments: [][]string{
			{"reader", "tenant_a_reader"},
			{"operator", "tenant_a_operator"},
			{"operator", "tenant_a_reader"},
			{"other-tenant", "tenant_b_operator"},
		},
	}
}

func authzContractModuleConfig(t *testing.T, cfg RuntimeConfig) string {
	t.Helper()
	if cfg.Seed != nil {
		p, err := json.Marshal(cfg.Seed.Policies)
		if err != nil {
			t.Fatal(err)
		}
		g, err := json.Marshal(cfg.Seed.RoleAssignments)
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("      model: %s\n      policies: %s\n      roleAssignments: %s\n", strconv.Quote(cfg.Model), p, g)
	}
	return fmt.Sprintf("      model: %s\n      adapter:\n        type: gorm\n        driver: %s\n        dsn: %s\n        table_name: %s\n        migration_mode: %s\n", strconv.Quote(cfg.Model), strconv.Quote(cfg.Storage.Driver), strconv.Quote(cfg.Storage.DSN), strconv.Quote(cfg.Storage.TableName), strconv.Quote(string(cfg.Storage.MigrationMode)))
}

func runAuthzDecisionEntrypointContract(t *testing.T, cfg RuntimeConfig) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	direct, err := NewRuntime(ctx, cfg)
	if err != nil {
		t.Fatal("construct direct runtime:", err)
	}
	t.Cleanup(func() {
		if err := direct.Close(); err != nil {
			t.Error(err)
		}
	})

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	app := modular.NewStdApplication(nil, log)
	engine := workflow.NewStdEngine(app, log)
	if err := engine.LoadPlugin(pluginpipeline.New()); err != nil {
		t.Fatal(err)
	}
	host := &authzContractHostPlugin{plugin.BaseEnginePlugin{
		BaseNativePlugin: plugin.BaseNativePlugin{PluginName: "authz-contract-host", PluginVersion: "1.0.0", PluginDescription: "Native Authz consumer contract"},
		Manifest: plugin.PluginManifest{
			Name: "authz-contract-host", Version: "1.0.0", Author: "GoCodeAlone", Description: "Native Authz consumer contract", ModuleTypes: []string{"authz.casbin"},
			StepTypes: []string{"step.authz_check_casbin", "step.authz_add_policy", "step.authz_remove_policy", "step.authz_role_assign"},
		},
	}}
	if err := engine.LoadPlugin(host); err != nil {
		t.Fatal(err)
	}

	// The native module currently uses a name-keyed registry. Isolate names
	// across the memory and database fixtures; do not depend on stale entries.
	moduleName := fmt.Sprintf("authz-contract-%d", time.Now().UnixNano())
	yaml := "modules:\n  - name: " + moduleName + "\n    type: authz.casbin\n    config:\n" + authzContractModuleConfig(t, cfg) + fmt.Sprintf(`pipelines:
  decision:
    steps:
      - name: check
        type: step.authz_check_casbin
        config:
          module: %s
          subject_key: auth_user_id
          object: "{{.request_object}}"
          action: "{{.request_action}}"
          audit: true
      - name: protected_action
        type: step.set
        config:
          values:
            proceeded: true
`, moduleName)
	parsed, err := config.LoadFromString(yaml)
	if err != nil {
		t.Fatal("parse authz contract YAML")
	}
	if err := engine.BuildFromConfig(parsed); err != nil {
		t.Fatal("build actual authz YAML:", err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := engine.Stop(cleanup); err != nil {
			t.Error(err)
		}
	})
	if err := engine.Start(ctx); err != nil {
		t.Fatal("start actual authz YAML:", err)
	}

	// The service represents the same native module directly exposed to
	// programmatic embedded-engine callers; it is not an independent policy
	// evaluator. The standalone runtime remains an immutable snapshot.
	enforcer, ok := app.SvcRegistry()[moduleName].(interface {
		Enforce(string, string, string, ...string) (bool, error)
	})
	if !ok {
		t.Fatal("registered authz module does not expose native Enforce")
	}

	for _, tc := range []struct {
		name, subject, object, action string
		allow                         bool
	}{
		{"role-read", "reader", "tenant/a/jobs", "read", true},
		{"role-wrong-action", "reader", "tenant/a/jobs", "cancel", false},
		{"multiple-roles-read", "operator", "tenant/a/jobs", "read", true},
		{"multiple-roles-cancel", "operator", "tenant/a/jobs", "cancel", true},
		{"cross-tenant-deny", "operator", "tenant/b/jobs", "cancel", false},
		{"distinct-tenant-allow", "other-tenant", "tenant/b/jobs", "cancel", true},
		{"distinct-tenant-deny", "other-tenant", "tenant/a/jobs", "cancel", false},
		{"direct-policy", "individual", "tenant/a/jobs", "read", true},
		{"unassigned-default-deny", "unknown", "tenant/a/jobs", "read", false},
		{"unknown-resource-deny", "operator", "tenant/a/admin", "cancel", false},
		{"empty-subject-deny", "", "tenant/a/jobs", "read", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			decision, err := direct.Decide(ctx, DecisionRequest{Subject: tc.subject, Object: tc.object, Action: tc.action})
			if err != nil || decision.Allowed != tc.allow {
				t.Fatalf("standalone decision=%v want=%t err=%v", decision.Allowed, tc.allow, err)
			}
			allowed, err := enforcer.Enforce(tc.subject, tc.object, tc.action)
			if err != nil || allowed != tc.allow {
				t.Fatalf("native Go decision=%t want=%t err=%v", allowed, tc.allow, err)
			}
			pc, err := engine.ExecutePipelineContext(ctx, "decision", map[string]any{"auth_user_id": tc.subject, "request_object": tc.object, "request_action": tc.action})
			if err != nil {
				t.Fatal("YAML decision failed:", err)
			}
			check := pc.StepOutputs["check"]
			if check["authz_allowed"] != tc.allow {
				t.Fatalf("YAML decision=%v want=%t", check, tc.allow)
			}
			_, proceeded := pc.StepOutputs["protected_action"]
			if proceeded != tc.allow {
				t.Fatalf("downstream protected step executed=%t want=%t", proceeded, tc.allow)
			}
			if !tc.allow && check["response_status"] != 403 {
				t.Fatalf("denied YAML did not return 403: %v", check)
			}
			if tc.subject != "" {
				event, ok := check["audit_event"].(map[string]any)
				if !ok || event["allowed"] != tc.allow || event["subject"] != tc.subject || event["object"] != tc.object || event["action"] != tc.action {
					t.Fatalf("YAML decision audit did not bind evaluated request: %v", event)
				}
			}
		})
	}
	t.Run("caller-context-already-canceled", func(t *testing.T) {
		canceled, stop := context.WithCancel(ctx)
		stop()
		req := DecisionRequest{Subject: "operator", Object: "tenant/a/jobs", Action: "cancel"}
		if decision, err := direct.Decide(canceled, req); !errors.Is(err, context.Canceled) || decision.Allowed {
			t.Fatalf("canceled standalone decision=%v err=%v", decision, err)
		}
		if _, err := engine.ExecutePipelineContext(canceled, "decision", map[string]any{"auth_user_id": req.Subject, "request_object": req.Object, "request_action": req.Action}); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled YAML decision err=%v", err)
		}
	})
}

func TestAuthzDecisionEntrypointContract(t *testing.T) {
	runAuthzDecisionEntrypointContract(t, RuntimeConfig{Model: runtimeTestModel, Seed: authzContractSeed()})
}

// Follow the existing TestRuntimePostgresRestart fixture schema and use only
// one unique owned table. Both entrypoints validate and load the same
// committed policy and role rows, with no schema mutation in the consumers.
func TestAuthzDecisionEntrypointContractPostgres(t *testing.T) {
	dsn := os.Getenv("AUTHZ_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("AUTHZ_TEST_POSTGRES_DSN is not set")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal("open disposable PostgreSQL fixture")
	}
	raw, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := raw.Close(); err != nil {
			t.Error(err)
		}
	})
	table := fmt.Sprintf("authz_entrypoint_%d", time.Now().UnixNano())
	index := "uidx_" + table
	if err := db.WithContext(ctx).Exec(fmt.Sprintf(`CREATE TABLE %s (
		id bigserial PRIMARY KEY, ptype varchar(80) NOT NULL,
		v0 varchar(80) NOT NULL, v1 varchar(80) NOT NULL, v2 varchar(80) NOT NULL,
		v3 varchar(80) NOT NULL, v4 varchar(80) NOT NULL, v5 varchar(80) NOT NULL,
		CONSTRAINT %s UNIQUE (ptype,v0,v1,v2,v3,v4,v5)
	)`, table, index)).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := db.WithContext(cleanup).Exec("DROP TABLE " + table).Error; err != nil {
			t.Error(err)
		}
	})
	seed := authzContractSeed()
	for _, r := range seed.Policies {
		if err := db.WithContext(ctx).Exec("INSERT INTO "+table+" (ptype,v0,v1,v2,v3,v4,v5) VALUES (?, ?, ?, ?, '', '', '')", "p", r[0], r[1], r[2]).Error; err != nil {
			t.Fatal(err)
		}
	}
	for _, r := range seed.RoleAssignments {
		if err := db.WithContext(ctx).Exec("INSERT INTO "+table+" (ptype,v0,v1,v2,v3,v4,v5) VALUES (?, ?, ?, '', '', '', '')", "g", r[0], r[1]).Error; err != nil {
			t.Fatal(err)
		}
	}
	runAuthzDecisionEntrypointContract(t, RuntimeConfig{Model: runtimeTestModel, Storage: &StorageConfig{Driver: "postgres", DSN: dsn, TableName: table, MigrationMode: MigrationModeValidate}})
}
