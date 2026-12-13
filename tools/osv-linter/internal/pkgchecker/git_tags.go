package pkgchecker

import (
	"bufio"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/ossf/osv-schema/tools/osv-linter/internal/faulttolerant"
)

// Cache of tag lists by repository URL.
var tagsByRepoURL sync.Map

// GitHub Actions packages are named "owner/repo", optionally followed by the
// path of an action inside the repository, e.g. "github/codeql-action/init".
func gitHubActionsRepoURL(pkg string) (string, bool) {
	parts := strings.Split(pkg, "/")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" || strings.Contains(parts[0], ":") {
		return "", false
	}

	return fmt.Sprintf("%s/%s/%s", EcosystemBaseURLs["GitHub Actions"], parts[0], parts[1]), true
}

// SwiftURL packages are named by their repository URL without the scheme,
// e.g. "github.com/apple/swift-nio".
func swiftURLRepoURL(pkg string) (string, bool) {
	host, path, ok := strings.Cut(pkg, "/")
	if !ok || path == "" || !strings.Contains(host, ".") || strings.Contains(host, ":") {
		return "", false
	}

	return "https://" + pkg, true
}

// Fetch and cache the tags of a git repository using the smart HTTP
// protocol's ref advertisement, which needs no API token.
func fetchGitTags(repoURL string) ([]string, error) {
	if tags, ok := tagsByRepoURL.Load(repoURL); ok {
		return tags.([]string), nil
	}

	resp, err := faulttolerant.Get(repoURL + "/info/refs?service=git-upload-pack")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unable to list tags: %q for %s", resp.Status, repoURL)
	}

	tags := []string{}
	seen := map[string]bool{}
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		// Smart HTTP ref lines are "<pkt-len><sha> <ref>", and the first one
		// also carries the capabilities after a NUL byte. Static HTTP serves
		// the info/refs file as "<sha>\t<ref>" instead.
		line, _, _ := strings.Cut(scanner.Text(), "\x00")
		i := strings.Index(line, "refs/tags/")
		if i < 1 || (line[i-1] != ' ' && line[i-1] != '\t') {
			continue
		}
		ref := line[i+len("refs/tags/"):]
		ref = strings.TrimSuffix(ref, "^{}")
		if !seen[ref] {
			seen[ref] = true
			tags = append(tags, ref)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	tagsByRepoURL.Store(repoURL, tags)

	return tags, nil
}

// Validate the existence of a package in GitHub Actions.
func existsInGitHubActions(pkg string) bool {
	repoURL, ok := gitHubActionsRepoURL(pkg)
	if !ok {
		return false
	}
	_, err := fetchGitTags(repoURL)

	return err == nil
}

// Validate the existence of a package in SwiftURL.
func existsInSwiftURL(pkg string) bool {
	repoURL, ok := swiftURLRepoURL(pkg)
	if !ok {
		return false
	}
	_, err := fetchGitTags(repoURL)

	return err == nil
}

// Confirm that all specified versions of a package exist in GitHub Actions.
func versionsExistInGitHubActions(pkg string, versions []string) error {
	repoURL, ok := gitHubActionsRepoURL(pkg)
	if !ok {
		return fmt.Errorf("unable to validate package: %q is not an owner/repo name", pkg)
	}

	return versionsExistInGitTags(pkg, versions, "GitHub Actions", repoURL)
}

// Confirm that all specified versions of a package exist in SwiftURL.
func versionsExistInSwiftURL(pkg string, versions []string) error {
	repoURL, ok := swiftURLRepoURL(pkg)
	if !ok {
		return fmt.Errorf("unable to validate package: %q is not a repository URL", pkg)
	}

	return versionsExistInGitTags(pkg, versions, "SwiftURL", repoURL)
}

// Confirm that every version matches a tag of the repository. Tags are
// commonly prefixed with "v" while advisories use the bare version, so
// "1.2.3" matches a "v1.2.3" tag and the other way around.
func versionsExistInGitTags(pkg string, versions []string, eco string, repoURL string) error {
	tags, err := fetchGitTags(repoURL)
	if err != nil {
		return fmt.Errorf("unable to retrieve tags for %q: %v", pkg, err)
	}

	versionsMissing := []string{}
	for _, version := range versions {
		bare := strings.TrimPrefix(version, "v")
		if slices.Contains(tags, version) || slices.Contains(tags, bare) || slices.Contains(tags, "v"+bare) {
			continue
		}
		versionsMissing = append(versionsMissing, version)
	}

	if len(versionsMissing) > 0 {
		return MissingVersionsError{
			Package:   pkg,
			Ecosystem: eco,
			Missing:   versionsMissing,
			Known:     slices.Clone(tags),
		}
	}

	return nil
}
