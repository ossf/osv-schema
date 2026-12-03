package pkgchecker

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/ossf/osv-schema/tools/osv-linter/internal/faulttolerant"
)

// Validate the existence of a package in CRAN.
func existsInCran(pkg string) bool {
	ecosystem := "CRAN"
	packageInstanceURL := fmt.Sprintf("%s/%s", EcosystemBaseURLs[ecosystem], pkg)

	return checkPackageExists(packageInstanceURL)
}

// Validate the existence of a package in crates.io.
func existsInCrates(pkg string) bool {
	// Handle special case for rust standard library
	if pkg == "std" {
		return true
	}

	ecosystem := "crates.io"
	packageInstanceURL := fmt.Sprintf("%s/%s", EcosystemBaseURLs[ecosystem], pkg)

	if isPackageInDepsDev(ecosystem, pkg) {
		return true
	}

	return checkPackageExists(packageInstanceURL)
}

// Validate the existence of a package in Go.
func existsInGo(pkg string) bool {
	// Of course the Go runtime exists :-)
	if pkg == "stdlib" || pkg == "toolchain" {
		return true
	}

	// The Go Module Proxy seems to require package names to be lowercase.
	// GitHub URLs are known to be case-insensitive.
	if strings.HasPrefix(pkg, "github.com/") {
		pkg = strings.ToLower(pkg)
	}

	ecosystem := "Go"
	packageInstanceURL := fmt.Sprintf("%s/%s/@v/list", EcosystemBaseURLs[ecosystem], pkg)

	if isPackageInDepsDev(ecosystem, pkg) {
		return true
	}

	return checkPackageExists(packageInstanceURL)
}

// Validate the existence of a package in Hackage.
func existsInHackage(pkg string) bool {
	packageInstanceURL := fmt.Sprintf("%s/%s", EcosystemBaseURLs["Hackage"], pkg)

	return checkPackageExists(packageInstanceURL)
}

// Validate the existence of a package in Hex.
func existsInHex(pkg string) bool {
	packageInstanceURL := fmt.Sprintf("%s/%s", EcosystemBaseURLs["Hex"], pkg)

	return checkPackageExists(packageInstanceURL)
}

// Validate the existence of a package in Julia.
func existsInJulia(pkg string) bool {
	packageInstanceURL := fmt.Sprintf("%s/%s/versions.json", EcosystemBaseURLs["Julia"], pkg)

	return checkPackageExists(packageInstanceURL)
}

// Validate the existence of a package in Maven.
func existsInMaven(pkg string) bool {
	if !strings.Contains(pkg, ":") {
		return false
	}
	group_id := strings.Split(pkg, ":")[0]
	artifact_id := strings.Split(pkg, ":")[1]

	ecosystem := "Maven"
	packageInstanceURL := fmt.Sprintf("%s/?q=g:%s%%20AND%%20a:%s", EcosystemBaseURLs[ecosystem], group_id, artifact_id)

	if isPackageInDepsDev(ecosystem, pkg) {
		return true
	}

	// Needs to use GET instead of HEAD for Maven
	resp, err := faulttolerant.Get(packageInstanceURL)
	if err != nil {
		return false
	}

	return resp.StatusCode == http.StatusOK
}

// Validate the existence of a package in npm.
func existsInNpm(pkg string) bool {
	ecosystem := "npm"
	packageInstanceURL := fmt.Sprintf("%s/%s", EcosystemBaseURLs[ecosystem], pkg)

	if isPackageInDepsDev(ecosystem, pkg) {
		return true
	}

	return checkPackageExists(packageInstanceURL)
}

// Validate the existence of a package in NuGet.
func existsInNuget(pkg string) bool {
	ecosystem := "NuGet"
	packageInstanceURL := fmt.Sprintf("%s/%s/index.json", EcosystemBaseURLs[ecosystem], pkg)

	if isPackageInDepsDev(ecosystem, pkg) {
		return true
	}

	return checkPackageExists(packageInstanceURL)
}

// opam-repository-archive holds the packages and versions that have been
// removed from opam-repository.
const opamArchiveRepo = "ocaml/opam-repository-archive"

// Escape a package name or version for use in an opam URL path segment.
// opam.ocaml.org serves a static directory index and decodes %2F, so "", ".",
// ".." and anything containing "/" would resolve to an existing directory
// and are rejected.
func opamPathSegment(s string) (string, bool) {
	if s == "" || s == "." || s == ".." || strings.Contains(s, "/") {
		return "", false
	}

	return url.PathEscape(s), true
}

// Validate the existence of a package in opam.
func existsInOpam(pkg string) bool {
	pkg, ok := opamPathSegment(pkg)
	if !ok {
		return false
	}

	// opam.ocaml.org does not list packages that have been moved to
	// opam-repository-archive. The archive is checked via github.com rather
	// than api.github.com, which has a low unauthenticated rate limit.
	return checkAnyPackageExists(
		fmt.Sprintf("%s/%s/", EcosystemBaseURLs["opam"], pkg),
		fmt.Sprintf("https://github.com/%s/tree/main/packages/%s", opamArchiveRepo, pkg),
	)
}

// Validate the existence of a package in Packagist.
func existsInPackagist(pkg string, repo string) bool {
	packageInstanceURL, err := resolvePackagistPackageInstanceURL(pkg, repo)

	if err != nil {
		return false
	}

	return checkPackageExists(packageInstanceURL)
}

// Validate the existence of a package in Pub.
func existsInPub(pkg string) bool {
	packageInstanceURL := fmt.Sprintf("%s/%s", EcosystemBaseURLs["Pub"], pkg)

	return checkPackageExists(packageInstanceURL)
}

// Validate the existence of a package in PyPI.
func existsInPyPI(pkg string) bool {
	ecosystem := "PyPI"
	packageInstanceURL := fmt.Sprintf("%s/%s/json", EcosystemBaseURLs[ecosystem], strings.ToLower(pkg))

	if isPackageInDepsDev(ecosystem, pkg) {
		return true
	}

	return checkPackageExists(packageInstanceURL)
}

// Validate the existence of a package in RubyGems.
func existsInRubyGems(pkg string) bool {
	packageInstanceURL := fmt.Sprintf("%s/gems/%s.json", EcosystemBaseURLs["RubyGems"], pkg)

	return checkPackageExists(packageInstanceURL)
}

// Cache package URLs known to exist.
var knownPackageURLs sync.Map

// Makes an HTTP HEAD request to check package existence, with fault tolerance.
func checkPackageExists(packageInstanceURL string) bool {
	if _, ok := knownPackageURLs.Load(packageInstanceURL); ok {
		return true
	}
	// This 404's for non-existent packages.
	resp, err := faulttolerant.Head(packageInstanceURL)
	if err != nil || resp.StatusCode != http.StatusOK {
		return false
	}
	knownPackageURLs.Store(packageInstanceURL, true)

	return true
}

// Check whether a package exists at any of the given URLs, in order. URLs
// already known to exist are checked first, so a package found at a later URL
// doesn't cost a request to the earlier ones on repeat lookups.
func checkAnyPackageExists(packageInstanceURLs ...string) bool {
	for _, packageInstanceURL := range packageInstanceURLs {
		if _, ok := knownPackageURLs.Load(packageInstanceURL); ok {
			return true
		}
	}
	for _, packageInstanceURL := range packageInstanceURLs {
		if checkPackageExists(packageInstanceURL) {
			return true
		}
	}

	return false
}

func isPackageInDepsDev(ecosystem string, pkg string) bool {
	url := fmt.Sprintf("https://api.deps.dev/v3/systems/%s/packages/%s", ecosystem, pkg)
	return checkPackageExists(url)
}
