package pkgchecker

import (
	"bufio"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"

	"github.com/ossf/osv-schema/tools/osv-linter/internal/faulttolerant"
)

// Cache of tags by repository URL.
var tagsByRepoURL sync.Map

type gitTags struct {
	list []string
	set  map[string]bool
}

// A git ref line from a static info/refs file: "<sha1 or sha256>\t<ref>".
var staticRefLine = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})\trefs/`)

// Report whether s can be used as one path segment of a repository URL.
func repoPathSegment(s string) bool {
	return s != "" && s != "." && s != ".." && !strings.ContainsAny(s, "?#@:%\\") &&
		!strings.ContainsFunc(s, unicode.IsSpace)
}

// GitHub Actions packages are named "owner/repo", optionally followed by the
// path of an action inside the repository, e.g. "github/codeql-action/init".
// Only the repository is looked up, so the action path itself isn't checked
// beyond its syntax.
func gitHubActionsRepoURL(pkg string) (string, bool) {
	parts := strings.Split(pkg, "/")
	if len(parts) < 2 {
		return "", false
	}
	for _, part := range parts {
		if !repoPathSegment(part) {
			return "", false
		}
	}

	return fmt.Sprintf("%s/%s/%s", EcosystemBaseURLs["GitHub Actions"], parts[0], parts[1]), true
}

// SwiftURL packages are named by their repository URL without the scheme,
// e.g. "github.com/apple/swift-nio".
func swiftURLRepoURL(pkg string) (string, bool) {
	host, path, ok := strings.Cut(pkg, "/")
	if !ok || !strings.Contains(host, ".") || strings.ContainsAny(host, "@:?#") ||
		strings.ContainsFunc(host, unicode.IsSpace) {
		return "", false
	}
	for _, part := range strings.Split(path, "/") {
		if !repoPathSegment(part) {
			return "", false
		}
	}
	u, err := url.Parse("https://" + pkg)
	if err != nil || u.User != nil || u.Host != host || u.RawQuery != "" || u.Fragment != "" {
		return "", false
	}

	return "https://" + pkg, true
}

// Fetch and cache the tags of a git repository from its info/refs, which
// needs no API token. Servers that speak the smart HTTP protocol answer with
// a ref advertisement, static ones serve the info/refs file as is. Anything
// else, like an HTML login or soft-404 page, is an error.
func fetchGitTags(repoURL string) (gitTags, error) {
	if tags, ok := tagsByRepoURL.Load(repoURL); ok {
		return tags.(gitTags), nil
	}

	resp, err := faulttolerant.Get(repoURL + "/info/refs?service=git-upload-pack")
	if err != nil {
		return gitTags{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return gitTags{}, fmt.Errorf("unable to list tags: %q for %s", resp.Status, repoURL)
	}
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	smart := mediaType == "application/x-git-upload-pack-advertisement"
	if !smart && strings.Contains(mediaType, "html") {
		return gitTags{}, fmt.Errorf("unable to list tags: %s is not a git repository", repoURL)
	}

	tags := gitTags{list: []string{}, set: map[string]bool{}}
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	first := true
	for scanner.Scan() {
		line := scanner.Text()
		if smart {
			// Smart HTTP starts with a "# service=git-upload-pack" pkt-line,
			// then ref lines are "<pkt-len><sha> <ref>", and the first one
			// also carries the capabilities after a NUL byte.
			if first && !strings.HasSuffix(line, "# service=git-upload-pack") {
				return gitTags{}, fmt.Errorf("unable to list tags: unexpected response from %s", repoURL)
			}
			line, _, _ = strings.Cut(line, "\x00")
		} else if line != "" && !staticRefLine.MatchString(line) {
			return gitTags{}, fmt.Errorf("unable to list tags: %s is not a git repository", repoURL)
		}
		first = false
		i := strings.Index(line, "refs/tags/")
		if i < 1 || (line[i-1] != ' ' && line[i-1] != '\t') {
			continue
		}
		ref := strings.TrimSuffix(line[i+len("refs/tags/"):], "^{}")
		if !tags.set[ref] {
			tags.set[ref] = true
			tags.list = append(tags.list, ref)
		}
	}
	if err := scanner.Err(); err != nil {
		return gitTags{}, err
	}
	if smart && first {
		return gitTags{}, fmt.Errorf("unable to list tags: empty response from %s", repoURL)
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
		if tags.set[version] {
			continue
		}
		// Strip a single "v" only, so "vv1.2.3" doesn't match "v1.2.3".
		if bare, ok := strings.CutPrefix(version, "v"); ok {
			if !strings.HasPrefix(bare, "v") && tags.set[bare] {
				continue
			}
		} else if tags.set["v"+version] {
			continue
		}
		versionsMissing = append(versionsMissing, version)
	}

	if len(versionsMissing) > 0 {
		return MissingVersionsError{
			Package:   pkg,
			Ecosystem: eco,
			Missing:   versionsMissing,
			Known:     slices.Clone(tags.list),
		}
	}

	return nil
}
