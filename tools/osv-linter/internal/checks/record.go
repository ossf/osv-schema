package checks

import (
	"fmt"
	"regexp"
	"time"

	"github.com/tidwall/gjson"
)

// validIDPattern is the set of characters permitted in OSV vulnerability
// identifiers (id, aliases, upstream, and related).
// Restricting ids to this ASCII subset avoids the need for URL encoding and
// prevents shell-scripting errors caused by spaces or other punctuation.
var validIDPattern = regexp.MustCompile(`^[a-zA-Z0-9:_.-]+$`)

var referencedIDFields = [...]struct {
	name    string
	errType string
	label   string
}{
	{name: "aliases", errType: "Invalid Aliases", label: "alias"},
	{name: "upstream", errType: "Invalid Upstream", label: "upstream"},
	{name: "related", errType: "Invalid Related", label: "related"},
}

var timestampOrderFields = [...]string{"published", "withdrawn"}

var CheckRecordHasAffected = &CheckDef{
	Code:        "REC:001",
	Name:        "affected-data-exists",
	Description: "every record has affected data",
	Check:       RecordHasAffected,
}

var CheckRecordHasValidAliases = &CheckDef{
	Code:        "REC:002",
	Name:        "valid-aliases",
	Description: "aliases field validates",
	Check:       AliasesCheck,
}

var CheckRecordHasValidUpstream = &CheckDef{
	Code:        "REC:003",
	Name:        "valid-upstream",
	Description: "upstream field validates",
	Check:       UpstreamCheck,
}

var CheckRecordHasValidRelated = &CheckDef{
	Code:        "REC:004",
	Name:        "valid-related",
	Description: "related field validates",
	Check:       RelatedCheck,
}

var CheckRecordHasValidID = &CheckDef{
	Code:        "REC:005",
	Name:        "record-id-valid",
	Description: "id field uses only permitted characters",
	Check:       IDCheck,
}

var CheckRecordHasValidReferencedIDs = &CheckDef{
	Code:        "REC:006",
	Name:        "referenced-ids-valid",
	Description: "aliases, upstream, and related fields use only permitted characters",
	Check:       ReferencedIDsCheck,
}

var CheckRecordHasOrderedTimestamps = &CheckDef{
	Code:        "REC:007",
	Name:        "timestamps-ordered",
	Description: "published and withdrawn are not later than modified",
	Check:       TimestampOrderCheck,
}

var CheckAffectedHasVersions = &CheckDef{
	Code:        "REC:008",
	Name:        "affected-versions-exist",
	Description: "every affected package lists ranges or versions",
	Check:       AffectedHasVersionsCheck,
}

// RecordHasAffected checks if the 'affected' field exists in the JSON and is not an empty array.
func RecordHasAffected(json *gjson.Result, config *Config) (findings []CheckError) {
	// Withdrawn records are fine to not contain affected field
	isWithdrawn := json.Get("withdrawn")
	if isWithdrawn.Exists() {
		return
	}

	affectedEntries := json.Get("affected")
	if !affectedEntries.Exists() || (affectedEntries.IsArray() && !nonEmptyArray(affectedEntries)) {
		findings = append(findings, CheckError{Message: "Invalid Affected: affected field cannot be null or empty"})
	}
	return findings
}

func UpstreamCheck(json *gjson.Result, config *Config) (findings []CheckError) {
	upstream := json.Get("upstream")
	if !upstream.Exists() {
		return
	}

	hasDup, unique := hasDuplicate(upstream)
	if hasDup {
		findings = append(findings, CheckError{Message: "Invalid Upstream: upstream should not contain duplicate entries"})
	}
	if len(unique) == 0 {
		return findings
	}

	bug := json.Get("id")
	if _, exists := unique[bug.String()]; exists {
		findings = append(findings, CheckError{Message: "Invalid Upstream: upstream should not contain itself"})
	}

	aliases := json.Get("aliases")
	if aliases.Exists() && aliases.IsArray() {
		aliases.ForEach(func(_, alias gjson.Result) bool {
			if _, exists := unique[alias.String()]; exists {
				findings = append(findings, CheckError{Message: "Invalid Upstream: upstream should not contain aliases"})
				return false
			}
			return true
		})
	}

	related := json.Get("related")
	if related.Exists() && related.IsArray() {
		related.ForEach(func(_, rel gjson.Result) bool {
			if _, exists := unique[rel.String()]; exists {
				findings = append(findings, CheckError{Message: "Invalid Upstream: upstream should not contain related IDs"})
				return false
			}
			return true
		})
	}

	return findings
}

func AliasesCheck(json *gjson.Result, config *Config) (findings []CheckError) {
	aliases := json.Get("aliases")
	if !aliases.Exists() {
		return
	}

	hasDup, unique := hasDuplicate(aliases)
	if hasDup {
		findings = append(findings, CheckError{Message: "Invalid Aliases: aliases should not contain duplicate entries"})
	}
	if len(unique) == 0 {
		return findings
	}

	bug := json.Get("id")
	if _, exists := unique[bug.String()]; exists {
		findings = append(findings, CheckError{Message: "Invalid Aliases: aliases should not contain itself"})
	}

	return findings
}

func RelatedCheck(json *gjson.Result, config *Config) (findings []CheckError) {
	related := json.Get("related")
	if !related.Exists() {
		return
	}

	hasDup, unique := hasDuplicate(related)
	if hasDup {
		findings = append(findings, CheckError{Message: "Invalid Related: Related should not contain duplicate entries"})
	}
	if len(unique) == 0 {
		return findings
	}

	bug := json.Get("id")
	if _, exists := unique[bug.String()]; exists {
		findings = append(findings, CheckError{Message: "Invalid Related: Related should not contain itself"})
	}

	return findings
}

// IDCheck verifies that the 'id' field only contains characters from the
// permitted set (^[a-zA-Z0-9:_.-]+$).
func IDCheck(json *gjson.Result, config *Config) (findings []CheckError) {
	id := json.Get("id")
	if !id.Exists() {
		return
	}

	if !validIDPattern.MatchString(id.String()) {
		findings = append(findings, CheckError{Message: fmt.Sprintf("Invalid ID: id %q contains characters outside the permitted set [a-zA-Z0-9:_.-]", id.String())})
	}

	return findings
}

// ReferencedIDsCheck verifies that identifier entries in the 'aliases',
// 'upstream', and 'related' fields only contain characters from the
// permitted set (^[a-zA-Z0-9:_.-]+$).
func ReferencedIDsCheck(json *gjson.Result, config *Config) (findings []CheckError) {
	for _, f := range referencedIDFields {
		field := json.Get(f.name)
		if !field.Exists() || !field.IsArray() {
			continue
		}

		field.ForEach(func(_, entry gjson.Result) bool {
			if entry.Type != gjson.String {
				return true
			}
			if !validIDPattern.MatchString(entry.String()) {
				findings = append(findings, CheckError{
					Message: fmt.Sprintf("%s: %s %q contains characters outside the permitted set [a-zA-Z0-9:_.-]", f.errType, f.label, entry.String()),
				})
			}
			return true
		})
	}

	return findings
}

func hasDuplicate(json gjson.Result) (bool, map[string]struct{}) {
	if !json.IsArray() {
		return false, nil
	}

	var (
		seen   map[string]struct{}
		hasDup bool
	)
	json.ForEach(func(_, bugResult gjson.Result) bool {
		if seen == nil {
			seen = make(map[string]struct{})
		}
		id := bugResult.String()
		if _, exists := seen[id]; exists {
			hasDup = true
		} else {
			seen[id] = struct{}{}
		}
		return true
	})

	return hasDup, seen
}

// TimestampOrderCheck verifies that the 'published' and 'withdrawn' times are
// not later than the 'modified' time, since publishing or withdrawing an entry
// is itself a modification. Timestamps that do not parse are left to the
// schema check.
func TimestampOrderCheck(json *gjson.Result, config *Config) (findings []CheckError) {
	modifiedRaw := json.Get("modified")
	modified, ok := parseTimestamp(modifiedRaw)
	if !ok {
		return
	}

	for _, field := range timestampOrderFields {
		raw := json.Get(field)
		t, ok := parseTimestamp(raw)
		if !ok {
			continue
		}
		if t.After(modified) {
			findings = append(findings, CheckError{
				Message: fmt.Sprintf("Invalid Timestamps: %s %q is later than modified %q", field, raw.String(), modifiedRaw.String()),
			})
		}
	}

	return findings
}

func parseTimestamp(value gjson.Result) (time.Time, bool) {
	if !value.Exists() || value.Type != gjson.String {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, value.String())
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

// AffectedHasVersionsCheck verifies that every 'affected' entry with a
// 'package' also has a non-empty 'ranges' or 'versions' field. A version is
// only affected if it is in one of the ranges or in the versions list, so an
// entry with neither does not match any version.
func AffectedHasVersionsCheck(json *gjson.Result, config *Config) (findings []CheckError) {
	affected := json.Get("affected")
	if !affected.IsArray() {
		return
	}

	i := 0
	affected.ForEach(func(_, entry gjson.Result) bool {
		pkg := entry.Get("package")
		if pkg.IsObject() && !nonEmptyArray(entry.Get("ranges")) && !nonEmptyArray(entry.Get("versions")) {
			findings = append(findings, CheckError{
				Message: fmt.Sprintf("Invalid Affected: affected[%d] (%s/%s) has no ranges or versions, so it matches no version", i, pkg.Get("ecosystem").String(), pkg.Get("name").String()),
			})
		}
		i++
		return true
	})

	return findings
}

func nonEmptyArray(value gjson.Result) bool {
	if !value.IsArray() {
		return false
	}
	hasElem := false
	value.ForEach(func(_, _ gjson.Result) bool {
		hasElem = true
		return false
	})
	return hasElem
}
