package checks

import (
	"strings"
	"sync"
	"testing"

	"github.com/ossf/osv-schema/tools/osv-linter/internal/schema"

	"github.com/tidwall/gjson"
)

// gjson tolerates the trailing comma and keeps it in Raw, so the schema
// validator's parser is the first thing that rejects this record.
const unparseableRecord = `{"id":"CVE-2018-5407","modified":"2024-05-29T23:34:56Z",}`

func TestSchemaCheck(t *testing.T) {
	t.Parallel()

	unparseable := gjson.Parse(unparseableRecord)

	tests := []struct {
		name         string
		json         *gjson.Result
		config       *Config
		wantFindings int
	}{
		{
			name:         "A compliant file",
			json:         LoadTestData("../../testdata/CVE-2018-5407.json"),
			config:       &Config{},
			wantFindings: 0,
		},
		{
			name:         "A record the schema validator cannot parse",
			json:         &unparseable,
			config:       &Config{},
			wantFindings: 1,
		},
		{
			name:         "Compliant record with x_ prefix and null aliases",
			json:         parseJSON(`{"id": "x_CUSTOM-0001", "modified": "2024-05-29T23:34:56Z", "aliases": null}`),
			config:       &Config{},
			wantFindings: 0,
		},
		{
			name:         "Compliant record with valid aliases, upstream, and related",
			json:         parseJSON(`{"id": "CVE-2023-0001", "modified": "2024-05-29T23:34:56Z", "aliases": ["SNYK-JS-YARN-537806", "CVE-2023-0002"], "upstream": ["CVE-2023-0003"], "related": ["GHSA-xxxx-yyyy-zzzz"]}`),
			config:       &Config{},
			wantFindings: 0,
		},
		{
			name:         "ID with trailing comma",
			json:         parseJSON(`{"id": "GHSA-jf66-3q76-h5p5,", "modified": "2024-05-29T23:34:56Z"}`),
			config:       &Config{},
			wantFindings: 1,
		},
		{
			name:         "ID with trailing space",
			json:         parseJSON(`{"id": "CVE-2023-0001 ", "modified": "2024-05-29T23:34:56Z"}`),
			config:       &Config{},
			wantFindings: 1,
		},
		{
			name:         "ID with invalid prefix",
			json:         parseJSON(`{"id": "SNYK-JS-YARN-537806", "modified": "2024-05-29T23:34:56Z"}`),
			config:       &Config{},
			wantFindings: 1,
		},
		{
			name:         "Alias with trailing comma (GHSA)",
			json:         parseJSON(`{"id": "GHSA-jf66-3q76-h5p5", "modified": "2024-05-29T23:34:56Z", "aliases": ["GHSA-jf66-3q76-h5p5,"]}`),
			config:       &Config{},
			wantFindings: 1,
		},
		{
			name:         "Alias with trailing comma (SNYK)",
			json:         parseJSON(`{"id": "GHSA-5xf4-f2fq-f69j", "modified": "2024-05-29T23:34:56Z", "aliases": ["SNYK-JS-YARN-537806,"]}`),
			config:       &Config{},
			wantFindings: 1,
		},
		{
			name:         "Alias with outer spaces",
			json:         parseJSON(`{"id": "DRUPAL-CONTRIB-2026-040", "modified": "2024-05-29T23:34:56Z", "aliases": [" CVE-2026-49977 "]}`),
			config:       &Config{},
			wantFindings: 1,
		},
		{
			name:         "Empty string alias",
			json:         parseJSON(`{"id": "CVE-2023-0001", "modified": "2024-05-29T23:34:56Z", "aliases": [""]}`),
			config:       &Config{},
			wantFindings: 1,
		},
		{
			name:         "Malformed upstream entry",
			json:         parseJSON(`{"id": "CVE-2023-0001", "modified": "2024-05-29T23:34:56Z", "upstream": ["CVE-2026-0001,"]}`),
			config:       &Config{},
			wantFindings: 1,
		},
		{
			name:         "Malformed related entry",
			json:         parseJSON(`{"id": "CVE-2024-3566", "modified": "2024-05-29T23:34:56Z", "related": ["VU#123335"]}`),
			config:       &Config{},
			wantFindings: 1,
		},
		{
			name:         "NewEcosystem suppresses new id prefix and package.ecosystem pattern errors",
			json:         parseJSON(`{"id": "NEWDB-2026-001", "modified": "2024-05-29T23:34:56Z", "affected": [{"package": {"ecosystem": "NewEco:1.0", "name": "pkg"}, "versions": ["1.0.0"]}]}`),
			config:       &Config{NewEcosystem: true},
			wantFindings: 0,
		},
		{
			name:         "NewEcosystem still enforces idFormat on id with new prefix",
			json:         parseJSON(`{"id": "NEWDB-2026-001,", "modified": "2024-05-29T23:34:56Z"}`),
			config:       &Config{NewEcosystem: true},
			wantFindings: 1,
		},
		{
			name:         "NewEcosystem still enforces idFormat on aliases",
			json:         parseJSON(`{"id": "NEWDB-2026-001", "modified": "2024-05-29T23:34:56Z", "aliases": [" CVE-2026-49977 "]}`),
			config:       &Config{NewEcosystem: true},
			wantFindings: 1,
		},
		{
			name:         "NewEcosystem still enforces non-ecosystem pattern checks",
			json:         parseJSON(`{"id": "NEWDB-2026-001", "modified": "not-a-timestamp"}`),
			config:       &Config{NewEcosystem: true},
			wantFindings: 1,
		},
		{
			name:         "NewEcosystem still enforces severity pattern checks",
			json:         parseJSON(`{"id": "NEWDB-2026-001", "modified": "2024-05-29T23:34:56Z", "severity": [{"type": "CVSS_V3", "score": "invalid"}]}`),
			config:       &Config{NewEcosystem: true},
			wantFindings: 1,
		},
		{
			name:         "NewEcosystem does not suppress invalid id type",
			json:         parseJSON(`{"id": 123, "modified": "2024-05-29T23:34:56Z"}`),
			config:       &Config{NewEcosystem: true},
			wantFindings: 1,
		},
		{
			name:         "NewEcosystem does not suppress missing required fields",
			json:         parseJSON(`{"id": "CVE-2023-0001"}`),
			config:       &Config{NewEcosystem: true},
			wantFindings: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotFindings := SchemaCheck(tt.json, tt.config)
			if len(gotFindings) != tt.wantFindings {
				t.Errorf("SchemaCheck() returned %d findings, wanted %d: %v",
					len(gotFindings), tt.wantFindings, gotFindings)
			}
		})
	}
}

func BenchmarkSchemaCheck(b *testing.B) {
	record := LoadTestData("../../testdata/GHSA-9v2f-6vcg-3hgv.json")
	cfg := &Config{}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if findings := SchemaCheck(record, cfg); len(findings) != 0 {
			b.Fatalf("unexpected findings: %v", findings)
		}
	}
}

func BenchmarkSchemaCheckParallel(b *testing.B) {
	record := LoadTestData("../../testdata/GHSA-9v2f-6vcg-3hgv.json")
	cfg := &Config{}
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if findings := SchemaCheck(record, cfg); len(findings) != 0 {
				b.Fatalf("unexpected findings: %v", findings)
			}
		}
	})
}

func TestSchemaCheck_LoadedSchemaInvalidation(t *testing.T) {
	orig := schema.LoadedSchema
	defer func() {
		schema.LoadedSchema = orig
	}()

	record := LoadTestData("../../testdata/GHSA-9v2f-6vcg-3hgv.json")
	if findings := SchemaCheck(record, &Config{}); len(findings) != 0 {
		t.Fatalf("expected compliant record under embedded schema, got %v", findings)
	}

	// Swap schema to require a field not present in the record.
	schema.LoadedSchema = []byte(`{"type": "object", "required": ["custom_required_field"]}`)
	findings := SchemaCheck(record, &Config{})
	if len(findings) != 1 || !strings.Contains(findings[0].Message, "custom_required_field") {
		t.Fatalf("expected custom schema failure, got %v", findings)
	}

	// Swap schema to invalid JSON schema and confirm compile error is surfaced.
	schema.LoadedSchema = []byte(`{invalid`)
	findings = SchemaCheck(record, &Config{})
	if len(findings) != 1 || !strings.Contains(findings[0].Message, "Record could not be validated against the schema") {
		t.Fatalf("expected schema compile error, got %v", findings)
	}

	// Restoring the original schema restores compliant validation.
	schema.LoadedSchema = orig
	if findings := SchemaCheck(record, &Config{}); len(findings) != 0 {
		t.Fatalf("expected compliant record after restoring schema, got %v", findings)
	}
}

func TestSchemaCheck_Concurrent(t *testing.T) {
	valid := LoadTestData("../../testdata/GHSA-9v2f-6vcg-3hgv.json")
	invalid := parseJSON(`{"id": "CVE-2023-0001"}`)
	newEco := parseJSON(`{"id": "NEWDB-2026-001", "modified": "2024-05-29T23:34:56Z", "affected": [{"package": {"ecosystem": "NewEco:1.0", "name": "pkg"}, "versions": ["1.0.0"]}]}`)

	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				if findings := SchemaCheck(valid, &Config{}); len(findings) != 0 {
					t.Errorf("unexpected findings for valid record: %v", findings)
					return
				}
				if findings := SchemaCheck(invalid, &Config{}); len(findings) != 1 {
					t.Errorf("expected 1 finding for invalid record, got %d", len(findings))
					return
				}
				if findings := SchemaCheck(newEco, &Config{NewEcosystem: true}); len(findings) != 0 {
					t.Errorf("unexpected findings for NewEcosystem record: %v", findings)
					return
				}
			}
		}()
	}
	wg.Wait()
}
