package internal

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestPublicDependencyReleaseCredentials(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	root := filepath.Join(filepath.Dir(file), "..")
	for _, path := range []string{".github/workflows/ci.yml", ".github/workflows/release.yml", ".goreleaser.yml"} {
		t.Run(path, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(path)))
			if err != nil {
				t.Fatal(err)
			}
			content := string(raw)
			for _, violation := range publicDependencyCredentialViolations(content) {
				t.Errorf("public Go dependency fetch must not use %s", violation)
			}
			switch path {
			case ".github/workflows/ci.yml":
				if strings.Contains(content, "secrets.RELEASES_TOKEN") || strings.Count(content, "persist-credentials: false") != 3 {
					t.Error("CI checkouts must not retain dependency credentials")
				}
				for _, required := range []string{
					"permissions:\n  contents: read",
					"    name: Lint",
					"    name: Test",
					"    name: Cross-platform Build",
					"(cd authzcontract && go mod tidy)",
					"(cd authzcontract && go vet ./...)",
					"(cd authzcontract && go test ./... -v -race)",
					"go vet ./...",
					"go test ./... -v -race",
					"TestStoragePostgresIntegrationContract",
					"TestAuthzDecisionEntrypointContractPostgres",
					"! grep -Eq '^[[:space:]]*--- (SKIP|FAIL):'",
					"go build -o bin/workflow-plugin-authz-",
				} {
					if !strings.Contains(content, required) {
						t.Errorf("existing CI contract missing %q", required)
					}
				}
			case ".github/workflows/release.yml":
				if strings.Count(content, "persist-credentials: false") != 1 || strings.Count(content, "secrets.RELEASES_TOKEN") != 2 {
					t.Error("release checkout and scoped publish credentials changed")
				}
				for _, required := range []string{
					"contents: write",
					"fetch-depth: 0",
					"https://github.com/GoCodeAlone/workflow/releases/download/v0.80.25/wfctl-linux-amd64",
					"plugin validate-contract --for-publish",
					"plugin verify-capabilities --binary",
					"--release-dir . .",
					"args: release --clean",
					"GITHUB_TOKEN: ${{ secrets.RELEASES_TOKEN }}",
					"GITHUB_TOKEN: ${{ secrets.RELEASES_TOKEN || github.token }}",
					"token: ${{ secrets.repo_dispatch_token }}",
					"event-type: plugin-release",
				} {
					if !strings.Contains(content, required) {
						t.Errorf("existing release contract missing %q", required)
					}
				}
			case ".goreleaser.yml":
				if !strings.Contains(content, "go mod tidy") || !strings.Contains(content, "draft: false") {
					t.Error("existing public GoReleaser contract changed")
				}
			}
		})
	}
}

func TestPublicDependencyCredentialViolations(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content string
		want    int
	}{
		{"public", "permissions: contents: read\nrun: go mod tidy", 0},
		{"scoped-publish", "GITHUB_TOKEN: ${{ secrets.RELEASES_TOKEN }}", 0},
		{"private", "GOPRIVATE: github.com/GoCodeAlone/*", 1},
		{"sumdb", "GONOSUMDB: github.com/GoCodeAlone/*", 1},
		{"sumcheck", "GONOSUMCHECK: github.com/GoCodeAlone/*", 1},
		{"proxy", "GONOPROXY: github.com/GoCodeAlone/*", 1},
		{"global-rewrite", "git config --global url.credential.insteadOf https://github.com/", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := len(publicDependencyCredentialViolations(tc.content)); got != tc.want {
				t.Fatalf("violations = %d, want %d", got, tc.want)
			}
		})
	}
}

func publicDependencyCredentialViolations(content string) []string {
	content = strings.ToLower(content)
	var violations []string
	for _, name := range []string{"goprivate", "gonosumdb", "gonosumcheck", "gonoproxy", "insteadof"} {
		if strings.Contains(content, name) {
			violations = append(violations, name)
		}
	}
	return violations
}
