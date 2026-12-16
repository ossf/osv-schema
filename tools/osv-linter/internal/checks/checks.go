// Package checks defines and implements all checks and collections of checks.
//
// To add additional checks:
// 1. define a new instance of `Check`
// 2. add it to the `checks` array
// 3. add it to the relevant collections defined in `checkCollections`
//
// Checks that shouldn't run by default go in `OptInChecks` instead of step 3.
//
// To add additional collections of checks:
// 1. add to the `checkCollections` array.
package checks

import (
	"fmt"
	"slices"

	"github.com/tidwall/gjson"
)

// CheckError describes when a check fails.
type CheckError struct {
	Code    string
	Message string
}

// Error returns the error message, including the code.
func (ce *CheckError) Error() string {
	if ce.Code == "" {
		return fmt.Sprintf("%s", ce.Message)
	}
	return fmt.Sprintf("[%s]: %s", ce.Code, ce.Message)
}

// CheckDef defines a single check.
type CheckDef struct {
	Code        string
	Name        string
	Description string
	Check       Check
}

// Config defines the configuration for a check.
type Config struct {
	Verbose      bool
	Ecosystems   []string
	JSON         bool
	NewEcosystem bool
}

// Check defines how to run the check.
type Check func(*gjson.Result, *Config) []CheckError

// Run runs the check, returning any findings.
// The check has no awareness of the check's Code,
// this merges that with the check's findings.
func (c *CheckDef) Run(json *gjson.Result, config *Config) (findings []CheckError) {
	if c.Check == nil {
		return findings
	}

	for _, finding := range c.Check(json, config) {
		findings = append(findings, CheckError{
			Code:    c.Code,
			Message: finding.Error(),
		})
	}
	return findings
}

// CheckCollection defines a named collection of checks.
type CheckCollection struct {
	Name        string
	Description string
	Checks      []*CheckDef
}

// Registry returns every defined check: the ones in the ALL collection plus
// the opt-in ones that only run when asked for by code or collection.
func Registry() []*CheckDef {
	return slices.Concat(CollectionFromName("ALL").Checks, OptInChecks)
}

// OptInChecks are checks that can have legitimate exceptions, so they are
// left out of ALL and offline until findings can be reported at a lower
// severity. Run them with --checks or the "advisory" collection.
var OptInChecks = []*CheckDef{
	CheckAliasesHaveDistinctPrefixes,
}

// FromCode returns the check with a specific code.
func FromCode(code string) *CheckDef {
	for _, check := range Registry() {
		if check.Code == code {
			return check
		}
	}
	return nil
}

// FromName returns the check with a specific name.
func FromName(name string) *CheckDef {
	for _, check := range Registry() {
		if check.Name == name {
			return check
		}
	}
	return nil
}

var Collections = []CheckCollection{
	{
		Name:        "ALL",
		Description: "all checks enabled by default",
		Checks: []*CheckDef{
			// Schema checks
			CheckInvalidSchema,
			// Record checks
			CheckRecordHasAffected,
			CheckRecordHasValidAliases,
			CheckRecordHasValidUpstream,
			CheckRecordHasValidRelated,
			CheckRecordHasValidID,
			CheckRecordHasValidReferencedIDs,
			CheckRecordHasOrderedTimestamps,
			CheckAffectedHasVersions,
			// Range checks
			CheckRangeHasIntroducedEvent,
			CheckRangeIsDistinct,
			CheckRangeVersionsValid,
			CheckRangeEventsOrdered,
			// Package checks
			CheckPackageExists,
			CheckPackageVersionsExist,
			CheckPackagePurlValid,
		},
	},
	{
		Name: "offline",
		Description: "Checks that do not have remote data dependencies. " +
			"These can be run without network access.",
		Checks: []*CheckDef{
			CheckInvalidSchema,
			CheckRecordHasAffected,
			CheckRecordHasValidAliases,
			CheckRecordHasValidUpstream,
			CheckRecordHasValidRelated,
			CheckRecordHasValidID,
			CheckRecordHasValidReferencedIDs,
			CheckRecordHasOrderedTimestamps,
			CheckAffectedHasVersions,
			CheckRangeHasIntroducedEvent,
			CheckRangeIsDistinct,
			CheckRangeVersionsValid,
			CheckRangeEventsOrdered,
			CheckPackagePurlValid,
		},
	},
	{
		Name:        "fatal",
		Description: "Checks considered critical. Failures indicate fundamental issues with the OSV record.",
		Checks: []*CheckDef{
			CheckInvalidSchema,
			CheckRecordHasAffected,
			CheckRecordHasValidAliases,
			CheckRecordHasValidUpstream,
			CheckRangeIsDistinct,
		},
	},
	{
		Name: "advisory",
		Description: "Opt-in checks that flag likely mistakes with legitimate exceptions. " +
			"Not part of ALL or offline.",
		Checks: OptInChecks,
	},
}

// CollectionFromName returns the CheckCollection with the given name.
func CollectionFromName(name string) *CheckCollection {
	for _, checkcollection := range Collections {
		if checkcollection.Name == name {
			return &checkcollection
		}
	}
	return nil
}
