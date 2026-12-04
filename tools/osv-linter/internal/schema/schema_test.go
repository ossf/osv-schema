package schema_test

import (
	"encoding/json"
	"os"
	"slices"
	"sync"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/ossf/osv-schema/tools/osv-linter/internal/schema"
)

func TestSchemaHasBeenGenerated(t *testing.T) {
	want, err := os.ReadFile("../../../../validation/schema.json")
	if err != nil {
		t.Fatal(err)
	}

	got, err := os.ReadFile("schema_generated.json")
	if err != nil {
		t.Fatal(err)
	}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Schema needs to be regenerated (-want +got):\n%s", diff)
	}
}

func TestSchemaEcosystems_MatchesEcosystemsJSON(t *testing.T) {
	data, err := os.ReadFile("../../../../ecosystems.json")
	if err != nil {
		t.Fatalf("failed to read ecosystems.json: %v", err)
	}

	var ecosystemsMap map[string]string
	if err := json.Unmarshal(data, &ecosystemsMap); err != nil {
		t.Fatalf("failed to unmarshal ecosystems.json: %v", err)
	}

	ecosystems := schema.Ecosystems()
	for eco := range ecosystemsMap {
		if !slices.Contains(ecosystems, eco) {
			t.Errorf("ecosystem %q from ecosystems.json is missing from schema.Ecosystems()", eco)
		}
	}
	if len(ecosystems) != len(ecosystemsMap) {
		t.Errorf("schema.Ecosystems() length (%d) != ecosystems.json length (%d)", len(ecosystems), len(ecosystemsMap))
	}
}

func TestEcosystems_PanicsOnMissingOrInvalidSchema(t *testing.T) {
	orig := schema.LoadedSchema
	defer func() {
		schema.LoadedSchema = orig
	}()

	tests := []struct {
		name        string
		schemaBytes []byte
	}{
		{
			name:        "empty schema",
			schemaBytes: nil,
		},
		{
			name:        "missing enum",
			schemaBytes: []byte(`{}`),
		},
		{
			name:        "enum not array",
			schemaBytes: []byte(`{"$defs": {"ecosystemName": {"enum": "not-an-array"}}}`),
		},
		{
			name:        "empty enum array",
			schemaBytes: []byte(`{"$defs": {"ecosystemName": {"enum": []}}}`),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			schema.LoadedSchema = tt.schemaBytes
			defer func() {
				if r := recover(); r == nil {
					t.Errorf("expected panic, got none")
				}
			}()
			_ = schema.Ecosystems()
		})
	}
}

func BenchmarkEcosystems(b *testing.B) {
	for i := 0; i < b.N; i++ {
		if len(schema.Ecosystems()) == 0 {
			b.Fatal("expected ecosystems")
		}
	}
}

func BenchmarkIsEcosystem(b *testing.B) {
	for i := 0; i < b.N; i++ {
		if !schema.IsEcosystem("PyPI") {
			b.Fatal("expected PyPI to be an ecosystem")
		}
		if schema.IsEcosystem("NotAnEcosystem") {
			b.Fatal("expected NotAnEcosystem not to be an ecosystem")
		}
	}
}

func TestEcosystems_CacheAndInvalidation(t *testing.T) {
	orig := schema.LoadedSchema
	defer func() {
		schema.LoadedSchema = orig
	}()

	if !schema.IsEcosystem("PyPI") {
		t.Fatal("expected PyPI to be an ecosystem in embedded schema")
	}
	if !schema.IsEcosystem("GIT") {
		t.Fatal("expected GIT to always be treated as an ecosystem")
	}
	if schema.IsEcosystem("CustomTestEco") {
		t.Fatal("did not expect CustomTestEco in embedded schema")
	}

	schema.LoadedSchema = []byte(`{"$defs": {"ecosystemName": {"enum": ["CustomTestEco", "AlphaEco"]}}}`)
	got := schema.Ecosystems()
	want := []string{"CustomTestEco", "AlphaEco"}
	if !slices.Equal(got, want) {
		t.Fatalf("Ecosystems() = %v, want %v", got, want)
	}
	if !schema.IsEcosystem("CustomTestEco") || schema.IsEcosystem("PyPI") {
		t.Fatal("expected IsEcosystem to reflect updated LoadedSchema")
	}

	schema.LoadedSchema = []byte(`{"$defs": {"ecosystemName": {"enum": ["SecondCustomEco"]}}}`)
	got2 := schema.Ecosystems()
	if !slices.Equal(got2, []string{"SecondCustomEco"}) {
		t.Fatalf("Ecosystems() after second swap = %v, want [SecondCustomEco]", got2)
	}
	if schema.IsEcosystem("CustomTestEco") || !schema.IsEcosystem("SecondCustomEco") {
		t.Fatal("expected IsEcosystem to reflect second LoadedSchema update")
	}
}

func TestEcosystems_ReturnedSliceMutationDoesNotCorruptCache(t *testing.T) {
	list := schema.Ecosystems()
	if len(list) == 0 {
		t.Fatal("expected non-empty ecosystem list")
	}
	origFirst := list[0]
	list[0] = "CORRUPTED_ECOSYSTEM"

	listAgain := schema.Ecosystems()
	if listAgain[0] != origFirst {
		t.Fatalf("cache corrupted by caller slice mutation: got %q, want %q", listAgain[0], origFirst)
	}
	if schema.IsEcosystem("CORRUPTED_ECOSYSTEM") {
		t.Fatal("IsEcosystem reported mutated value")
	}
}

func TestEcosystems_Concurrent(t *testing.T) {
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				if !schema.IsEcosystem("PyPI") || !schema.IsEcosystem("GIT") || schema.IsEcosystem("NotAnEcosystem") {
					t.Error("unexpected IsEcosystem result")
					return
				}
				if len(schema.Ecosystems()) == 0 {
					t.Error("expected non-empty Ecosystems")
					return
				}
			}
		}()
	}
	wg.Wait()
}
