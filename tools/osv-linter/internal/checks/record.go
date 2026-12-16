package checks

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/tidwall/gjson"
)

// validIDPattern is the set of characters permitted in OSV vulnerability
// identifiers (id, aliases, upstream, and related).
// Restricting ids to this ASCII subset avoids the need for URL encoding and
// prevents shell-scripting errors caused by spaces or other punctuation.
var validIDPattern = regexp.MustCompile(`^[a-zA-Z0-9:_.-]+$`)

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

var CheckAliasesHaveDistinctPrefixes = &CheckDef{
	Code:        "REC:009",
	Name:        "aliases-distinct-prefixes",
	Description: "aliases come from different databases than each other and the record",
	Check:       AliasPrefixCheck,
}

// RecordHasAffected checks if the 'affected' field exists in the JSON and is not an empty array.
func RecordHasAffected(json *gjson.Result, config *Config) (findings []CheckError) {
	// Withdrawn records are fine to not contain affected field
	isWithdrawn := json.Get("withdrawn")
	if isWithdrawn.Exists() {
		return
	}

	affectedEntries := json.Get("affected")
	if !affectedEntries.Exists() || affectedEntries.String() == "[]" {
		findings = append(findings, CheckError{Message: "Invalid Affected: affected field cannot be null or empty"})
	}
	return findings
}

func UpstreamCheck(json *gjson.Result, config *Config) (findings []CheckError) {
	upstream := json.Get("upstream")
	bug := json.Get("id")
	if !upstream.Exists() {
		return
	}

	hasDup, unique := hasDuplicate(upstream)
	if hasDup {
		findings = append(findings, CheckError{Message: "Invalid Upstream: upstream should not contain duplicate entries"})
	}

	if _, exists := unique[bug.String()]; exists {
		findings = append(findings, CheckError{Message: "Invalid Upstream: upstream should not contain itself"})
	}

	aliases := json.Get("aliases")
	if aliases.Exists() && aliases.IsArray() {
		for _, bug := range aliases.Array() {
			if _, exists := unique[bug.String()]; exists {
				findings = append(findings, CheckError{Message: "Invalid Upstream: upstream should not contain aliases"})
				break
			}
		}
	}

	related := json.Get("related")
	if related.Exists() && related.IsArray() {
		for _, bug := range related.Array() {
			if _, exists := unique[bug.String()]; exists {
				findings = append(findings, CheckError{Message: "Invalid Upstream: upstream should not contain related IDs"})
				break
			}
		}
	}

	return findings
}

func AliasesCheck(json *gjson.Result, config *Config) (findings []CheckError) {
	aliases := json.Get("aliases")
	bug := json.Get("id")
	if !aliases.Exists() {
		return
	}

	hasDup, unique := hasDuplicate(aliases)
	if hasDup {
		findings = append(findings, CheckError{Message: "Invalid Aliases: aliases should not contain duplicate entries"})
	}

	if _, exists := unique[bug.String()]; exists {
		findings = append(findings, CheckError{Message: "Invalid Aliases: aliases should not contain itself"})
	}

	return findings
}

func RelatedCheck(json *gjson.Result, config *Config) (findings []CheckError) {
	related := json.Get("related")
	bug := json.Get("id")
	if !related.Exists() {
		return
	}

	hasDup, unique := hasDuplicate(related)
	if hasDup {
		findings = append(findings, CheckError{Message: "Invalid Related: Related should not contain duplicate entries"})
	}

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
	fields := []struct {
		name    string
		errType string
		label   string
	}{
		{name: "aliases", errType: "Invalid Aliases", label: "alias"},
		{name: "upstream", errType: "Invalid Upstream", label: "upstream"},
		{name: "related", errType: "Invalid Related", label: "related"},
	}

	for _, f := range fields {
		field := json.Get(f.name)
		if !field.Exists() || !field.IsArray() {
			continue
		}

		for _, entry := range field.Array() {
			if entry.Type != gjson.String {
				continue
			}
			if !validIDPattern.MatchString(entry.String()) {
				findings = append(findings, CheckError{
					Message: fmt.Sprintf("%s: %s %q contains characters outside the permitted set [a-zA-Z0-9:_.-]", f.errType, f.label, entry.String()),
				})
			}
		}
	}

	return findings
}

func hasDuplicate(json gjson.Result) (bool, map[string]struct{}) {
	var bugIDs []string
	if json.IsArray() { // Check if it's actually a JSON array
		for _, bugResult := range json.Array() {
			bugIDs = append(bugIDs, bugResult.String())
		}
	} else {
		return false, nil
	}

	seen := make(map[string]struct{})
	for _, bugID := range bugIDs {
		seen[bugID] = struct{}{}
	}

	return len(seen) != len(bugIDs), seen
}

// TimestampOrderCheck verifies that the 'published' and 'withdrawn' times are
// not later than the 'modified' time, since publishing or withdrawing an entry
// is itself a modification. Timestamps that do not parse are left to the
// schema check.
func TimestampOrderCheck(json *gjson.Result, config *Config) (findings []CheckError) {
	modified, ok := parseTimestamp(json.Get("modified"))
	if !ok {
		return
	}

	for _, field := range []string{"published", "withdrawn"} {
		t, ok := parseTimestamp(json.Get(field))
		if !ok {
			continue
		}
		if t.After(modified) {
			findings = append(findings, CheckError{
				Message: fmt.Sprintf("Invalid Timestamps: %s %q is later than modified %q", field, json.Get(field).String(), json.Get("modified").String()),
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

	for i, entry := range affected.Array() {
		pkg := entry.Get("package")
		if !pkg.IsObject() {
			continue
		}
		if nonEmptyArray(entry.Get("ranges")) || nonEmptyArray(entry.Get("versions")) {
			continue
		}
		findings = append(findings, CheckError{
			Message: fmt.Sprintf("Invalid Affected: affected[%d] (%s/%s) has no ranges or versions, so it matches no version", i, pkg.Get("ecosystem").String(), pkg.Get("name").String()),
		})
	}

	return findings
}

func nonEmptyArray(value gjson.Result) bool {
	return value.IsArray() && len(value.Array()) > 0
}

// AliasPrefixCheck flags aliases that share an ID prefix with the record or
// with each other. A database normally fixes its own record instead of
// aliasing another one of its records, so this usually means the aliases were
// merged from several sources or two entries describe the same thing. There
// can be legitimate reasons for it, so it is not part of the fatal checks.
func AliasPrefixCheck(json *gjson.Result, config *Config) (findings []CheckError) {
	aliases := json.Get("aliases")
	if !aliases.IsArray() {
		return
	}

	id := json.Get("id").String()
	ownPrefix := idPrefix(id)

	byPrefix := map[string][]string{}
	for _, alias := range aliases.Array() {
		if alias.Type != gjson.String || alias.String() == id {
			continue
		}
		prefix := idPrefix(alias.String())
		if prefix == "" || slices.Contains(byPrefix[prefix], alias.String()) {
			continue
		}
		byPrefix[prefix] = append(byPrefix[prefix], alias.String())
	}

	prefixes := make([]string, 0, len(byPrefix))
	for prefix := range byPrefix {
		prefixes = append(prefixes, prefix)
	}
	slices.Sort(prefixes)

	for _, prefix := range prefixes {
		ids := byPrefix[prefix]
		switch {
		case prefix == ownPrefix:
			findings = append(findings, CheckError{
				Message: fmt.Sprintf("Suspicious Aliases: %s aliases %s from its own database", id, strings.Join(ids, ", ")),
			})
		case len(ids) > 1:
			findings = append(findings, CheckError{
				Message: fmt.Sprintf("Suspicious Aliases: aliases has %d IDs from the %s database (%s)", len(ids), prefix, strings.Join(ids, ", ")),
			})
		}
	}

	return findings
}

// idPrefix returns the database prefix of an OSV ID, or "" if the ID has no
// prefix. The prefix is the first "-" segment plus any following segments
// that are all uppercase letters, so "ASB-A-1234" gives "ASB-A" and
// "openSUSE-SU-2024:1234-1" gives "openSUSE-SU". GCVE IDs carry the numbering
// authority in the second segment ("GCVE-<GNA>-<YEAR>-<NUM>"), so it is kept
// to tell different authorities apart.
func idPrefix(id string) string {
	segments := strings.Split(id, "-")
	if len(segments) < 2 || segments[0] == "" {
		return ""
	}
	if segments[0] == "GCVE" && len(segments) > 2 {
		return segments[0] + "-" + segments[1]
	}
	n := 1
	for n < len(segments)-1 && isUpperLetters(segments[n]) {
		n++
	}
	return strings.Join(segments[:n], "-")
}

// isUpperLetters reports whether s is non-empty and only has the letters A to Z.
func isUpperLetters(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < 'A' || r > 'Z' {
			return false
		}
	}
	return true
}
