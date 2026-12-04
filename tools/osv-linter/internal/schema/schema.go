package schema

import (
	_ "embed"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/tidwall/gjson"
)

// Please run 'go generate ./...' to sync schema.json.
//go:generate cp ../../../../validation/schema.json schema_generated.json

//go:embed schema_generated.json
var LoadedSchema []byte

type cachedEcosystems struct {
	raw  []byte
	list []string
	set  map[string]struct{}
}

var (
	ecosystemsCache   atomic.Pointer[cachedEcosystems]
	ecosystemsCacheMu sync.Mutex
)

func sameBackingBytes(a, b []byte) bool {
	return len(a) == len(b) && (len(a) == 0 || &a[0] == &b[0])
}

func getEcosystems() *cachedEcosystems {
	raw := LoadedSchema
	if cached := ecosystemsCache.Load(); cached != nil && sameBackingBytes(cached.raw, raw) {
		return cached
	}

	ecosystemsCacheMu.Lock()
	defer ecosystemsCacheMu.Unlock()

	raw = LoadedSchema
	if cached := ecosystemsCache.Load(); cached != nil && sameBackingBytes(cached.raw, raw) {
		return cached
	}

	if len(raw) == 0 {
		panic("schema is not loaded")
	}

	res := gjson.GetBytes(raw, "$defs.ecosystemName.enum")
	if !res.Exists() || !res.IsArray() {
		panic("schema is missing $defs.ecosystemName.enum array")
	}

	items := res.Array()
	list := make([]string, 0, len(items))
	set := make(map[string]struct{}, len(items))
	for _, item := range items {
		eco := item.String()
		list = append(list, eco)
		set[eco] = struct{}{}
	}

	if len(list) == 0 {
		panic("schema contains no ecosystems in $defs.ecosystemName.enum")
	}

	parsed := &cachedEcosystems{
		raw:  raw,
		list: list,
		set:  set,
	}
	ecosystemsCache.Store(parsed)
	return parsed
}

// Ecosystems returns the list of all ecosystems defined in the loaded JSON schema.
// It panics if the schema is not loaded, has an invalid structure, or defines no ecosystems.
func Ecosystems() []string {
	return slices.Clone(getEcosystems().list)
}

// IsEcosystem reports whether ecosystem is defined in the loaded schema or is "GIT".
func IsEcosystem(ecosystem string) bool {
	if ecosystem == "GIT" {
		return true
	}
	_, ok := getEcosystems().set[ecosystem]
	return ok
}
