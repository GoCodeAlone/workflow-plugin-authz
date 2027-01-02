package internal

import (
	"encoding/json"
	"fmt"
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
				if strings.Count(content, "persist-credentials: false") != 1 || strings.Count(content, "secrets.RELEASES_TOKEN") != 3 {
					t.Error("release checkout and scoped publish credentials changed")
				}
				for _, required := range []string{
					"permissions:\n  contents: read",
					"fetch-depth: 0",
					"GoCodeAlone/setup-wfctl@4e13a33aa45854f7f457847b02c6ee86e1e51ea0",
					"version: v0.104.0",
					"token: ''",
					"expected-sha256:",
					"plugin verify-release-archives --plan",
					`archives:4,members:16,metadata:2`,
					"plugin validate-contract --for-publish",
					"plugin verify-capabilities --binary",
					"--release-dir .release .",
					"args: release --clean",
					"args: release --clean --skip=publish",
					"qualification_head:",
					`git tag "$tag" "$GITHUB_SHA"`,
					`git tag -d "$RELEASE_TAG"`,
					`releases/$release_id`,
					`(.assets|map({id,name,size,digest})|sort_by(.name))==$draft[0].assets`,
					`name: authz-draft-custody`,
					".immutable==true",
					"GITHUB_TOKEN: ${{ secrets.RELEASES_TOKEN }}",
					"GH_TOKEN: ${{ secrets.RELEASES_TOKEN }}",
					"token: ${{ secrets.repo_dispatch_token }}",
					"event-type: plugin-release",
				} {
					if !strings.Contains(content, required) {
						t.Errorf("existing release contract missing %q", required)
					}
				}
			case ".goreleaser.yml":
				for _, required := range []string{
					"go mod tidy",
					"draft: true",
					".release/plugin.json",
					"/releases/download/{{ .Tag }}/",
					"dst: plugin.json",
					"plugin.contracts.json",
				} {
					if !strings.Contains(content, required) {
						t.Errorf("staged release producer missing %q", required)
					}
				}
				if strings.Contains(content, "draft: false") {
					t.Error("producer must not publish before the release validation steps")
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

func TestReleaseManifestMatchesSupportedBinaryPlatforms(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	root := filepath.Join(filepath.Dir(file), "..")
	raw, err := os.ReadFile(filepath.Join(root, "plugin.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Version   string `json:"version"`
		Downloads []struct {
			OS   string `json:"os"`
			Arch string `json:"arch"`
			URL  string `json:"url"`
		} `json:"downloads"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Version != "0.0.0" {
		t.Fatal("source version must remain the development sentinel")
	}
	want := map[string]bool{"linux/amd64": true, "linux/arm64": true, "darwin/amd64": true, "darwin/arm64": true}
	for _, download := range manifest.Downloads {
		key := download.OS + "/" + download.Arch
		if !want[key] {
			t.Errorf("unsupported or duplicate binary platform %s", key)
		}
		delete(want, key)
		url := fmt.Sprintf("https://github.com/GoCodeAlone/workflow-plugin-authz/releases/download/v0.0.0/workflow-plugin-authz-%s-%s.tar.gz", download.OS, download.Arch)
		if download.URL != url {
			t.Errorf("source download for %s does not use canonical release placeholder and archive name", key)
		}
	}
	if len(want) != 0 || len(manifest.Downloads) != 4 {
		t.Errorf("source download platforms differ from producer: missing %v", want)
	}
}

func TestNonpublishingReleaseQualificationUsesExistingProducer(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	workflow := string(raw)
	begin := strings.Index(workflow, "- name: Build nonpublishing qualification artifacts")
	end := strings.Index(workflow, "- name: Build and stage GitHub release draft")
	if begin < 0 || end <= begin {
		t.Fatal("qualification and publication steps not separated")
	}
	qualification := workflow[begin:end]
	if !strings.Contains(qualification, "if: github.event_name == 'workflow_dispatch'") ||
		!strings.Contains(qualification, "args: release --clean --skip=publish") ||
		strings.Contains(qualification, "RELEASES_TOKEN") {
		t.Fatal("nonpublishing qualification must use same producer without publication credentials")
	}
	if strings.Contains(workflow, "gh release edit") || strings.Contains(workflow, "contents: write") ||
		!strings.Contains(workflow, "name: authz-draft-custody") ||
		!strings.Contains(workflow, "github.event_name == 'release'") {
		t.Fatal("verified draft producer must leave immutable publication to the existing separate coordinator")
	}
	for _, step := range []string{"Verify signed tag and release absence", "Build and stage GitHub release draft", "Observe exact draft assets without publication"} {
		if !strings.Contains(workflow, "- name: "+step+"\n        if: github.event_name == 'push'") {
			t.Errorf("release credential step %s must be push-only", step)
		}
	}
	if !strings.Contains(workflow, "name: authz-nonpublishing-custody") || !strings.Contains(workflow, "expected-sha256:") ||
		!strings.Contains(workflow, "token: ''") || !strings.Contains(workflow, "plugin verify-release-archives --plan") {
		t.Fatal("nonpublishing qualification must use the same verified owner archive contract")
	}
}
