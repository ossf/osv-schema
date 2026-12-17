package internal

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/ossf/osv-schema/tools/osv-linter/internal/checks"
)

func TestLint_WithdrawnRecords(t *testing.T) {
	// We'll use the REC:004 check (CheckRecordHasValidRelated) to verify whether
	// linting is executed or skipped since it is not bypassed by withdrawn records.
	testChecks := []*checks.CheckDef{
		checks.CheckRecordHasValidRelated,
	}

	tests := []struct {
		name             string
		filename         string
		makeInvalid      bool
		includeWithdrawn bool
		wantFindingsLen  int
	}{
		{
			name:             "Withdrawn record skipped when includeWithdrawn is false",
			filename:         "../testdata/RHSA-2022_0216-withdrawn.json",
			includeWithdrawn: false,
			wantFindingsLen:  0, // Correctly skipped, so 0 findings
		},
		{
			name:             "Withdrawn record linted and fails when includeWithdrawn is true",
			filename:         "../testdata/RHSA-2022_0216-withdrawn.json",
			includeWithdrawn: true,
			wantFindingsLen:  1, // Validation runs and catches the duplicate related ID finding
		},
		{
			name:             "Regular record without withdrawn field should not be skipped",
			filename:         "../testdata/RHSA-2022_0216.json",
			includeWithdrawn: false,
			wantFindingsLen:  1, // Should not be skipped and identify the finding
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			contentBytes, err := os.ReadFile(tt.filename)
			if err != nil {
				t.Fatalf("failed to read test file %q: %v", tt.filename, err)
			}

			// Parse JSON and replace with duplicated related values to ensure we have findings.
			var parsed map[string]any
			if err := json.Unmarshal(contentBytes, &parsed); err != nil {
				t.Fatalf("failed to unmarshal test JSON: %v", err)
			}
			parsed["related"] = []string{"CVE-2021-44832", "CVE-2021-44832"}
			contentBytes, err = json.Marshal(parsed)
			if err != nil {
				t.Fatalf("failed to marshal modified JSON: %v", err)
			}

			content := &Content{
				filename: tt.filename,
				bytes:    contentBytes,
			}
			config := &Config{
				checks:           testChecks,
				includeWithdrawn: tt.includeWithdrawn,
			}

			gotFindings := lint(content, config)
			if len(gotFindings) != tt.wantFindingsLen {
				t.Errorf("lint(%q, {includeWithdrawn: %t}) = %d findings, want %d; findings: %v",
					tt.filename, config.includeWithdrawn, len(gotFindings), tt.wantFindingsLen, gotFindings)
			}
		})
	}
}

func TestCheckPaths(t *testing.T) {
	validBytes, err := os.ReadFile("../testdata/GHSA-9v2f-6vcg-3hgv.json")
	if err != nil {
		t.Fatalf("failed to read valid testdata: %v", err)
	}
	invalidBytes, err := os.ReadFile("../testdata/RHSA-2022_0216.json")
	if err != nil {
		t.Fatalf("failed to read invalid testdata: %v", err)
	}

	rootDir := t.TempDir()
	nestedDir := filepath.Join(rootDir, "nested")
	if err := os.MkdirAll(nestedDir, 0o755); err != nil {
		t.Fatalf("failed to create nested dir: %v", err)
	}

	validFile := filepath.Join(rootDir, "valid.json")
	invalidTop := filepath.Join(rootDir, "invalid.json")
	invalidNested := filepath.Join(nestedDir, "nested-invalid.json")
	nonJSON := filepath.Join(nestedDir, "notes.txt")

	if err := os.WriteFile(validFile, validBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(invalidTop, invalidBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(invalidNested, invalidBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nonJSON, []byte(`{"not":"a record"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := &Config{
		checks: []*checks.CheckDef{checks.CheckRecordHasAffected},
	}
	missingPath := filepath.Join(rootDir, "does-not-exist.json")

	for _, parallel := range []int{1, 4} {
		t.Run(fmt.Sprintf("parallel=%d", parallel), func(t *testing.T) {
			findings := checkPaths([]string{rootDir, missingPath}, cfg, parallel)
			if len(findings) != 2 {
				t.Fatalf("expected 2 files with findings, got %d: %v", len(findings), findings)
			}
			if _, ok := findings[invalidTop]; !ok {
				t.Errorf("expected findings for %q", invalidTop)
			}
			if _, ok := findings[invalidNested]; !ok {
				t.Errorf("expected findings for %q", invalidNested)
			}
			if _, ok := findings[validFile]; ok {
				t.Errorf("did not expect findings for clean file %q", validFile)
			}
			if _, ok := findings[nonJSON]; ok {
				t.Errorf("did not expect non-JSON file %q to be checked", nonJSON)
			}
		})
	}
}
