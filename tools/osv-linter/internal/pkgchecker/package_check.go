package pkgchecker

import (
	"fmt"
	"io"
	"net/http"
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
	groupID, artifactID, ok := strings.Cut(pkg, ":")
	if !ok {
		return false
	}

	ecosystem := "Maven"
	if isPackageInDepsDev(ecosystem, pkg) {
		return true
	}

	packageInstanceURL := fmt.Sprintf("%s/?q=g:%s%%20AND%%20a:%s", EcosystemBaseURLs[ecosystem], groupID, artifactID)

	// Needs to use GET instead of HEAD for Maven
	return checkPackageExistsWith(packageInstanceURL, faulttolerant.Get)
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
	return checkPackageExistsWith(packageInstanceURL, faulttolerant.Head)
}

func checkPackageExistsWith(packageInstanceURL string, req func(string) (*http.Response, error)) bool {
	if _, ok := knownPackageURLs.Load(packageInstanceURL); ok {
		return true
	}
	// This 404's for non-existent packages.
	resp, err := req(packageInstanceURL)
	if err != nil {
		return false
	}
	if resp.Body != nil {
		defer func() {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			resp.Body.Close()
		}()
	}
	if resp.StatusCode != http.StatusOK {
		return false
	}
	knownPackageURLs.Store(packageInstanceURL, true)

	return true
}

func isPackageInDepsDev(ecosystem string, pkg string) bool {
	url := fmt.Sprintf("https://api.deps.dev/v3/systems/%s/packages/%s", ecosystem, pkg)
	return checkPackageExists(url)
}
