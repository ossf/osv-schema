package pkgchecker

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
)

func Test_existsInGitHubActions(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		pkg  string
		want bool
	}{
		{
			name: "existing action",
			pkg:  "actions/checkout",
			want: true,
		},
		{
			name: "action in a subdirectory",
			pkg:  "github/codeql-action/upload-sarif",
			want: true,
		},
		{
			name: "non-existing action",
			pkg:  "actions/non-existing-action-osv-linter",
			want: false,
		},
		{
			name: "url instead of owner/repo",
			pkg:  "https://github.com/actions/checkout",
			want: false,
		},
		{
			name: "no repository",
			pkg:  "checkout",
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := existsInGitHubActions(tt.pkg); got != tt.want {
				t.Errorf("existsInGitHubActions() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_existsInSwiftURL(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		pkg  string
		want bool
	}{
		{
			name: "existing package",
			pkg:  "github.com/apple/swift-nio",
			want: true,
		},
		{
			name: "non-existing package",
			pkg:  "github.com/apple/non-existing-package-osv-linter",
			want: false,
		},
		{
			name: "bare name instead of url",
			pkg:  "swift-crypto",
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := existsInSwiftURL(tt.pkg); got != tt.want {
				t.Errorf("existsInSwiftURL() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_versionsExistInGitHubActions(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		pkg      string
		versions []string
		wantErr  bool
	}{
		{
			name:     "versions with and without the v prefix",
			pkg:      "actions/checkout",
			versions: []string{"4.1.0", "v4.1.0", "2.0.0"},
			wantErr:  false,
		},
		{
			name:     "a version that does not exist",
			pkg:      "actions/checkout",
			versions: []string{"4.1.0", "4.99.99"},
			wantErr:  true,
		},
		{
			name:     "a package that does not exist",
			pkg:      "actions/non-existing-action-osv-linter",
			versions: []string{"1.0.0"},
			wantErr:  true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if err := versionsExistInGitHubActions(tt.pkg, tt.versions); (err != nil) != tt.wantErr {
				t.Errorf("versionsExistInGitHubActions() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func Test_versionsExistInSwiftURL(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		pkg      string
		versions []string
		wantErr  bool
	}{
		{
			name:     "versions that exist",
			pkg:      "github.com/apple/swift-nio",
			versions: []string{"2.42.0", "1.14.0"},
			wantErr:  false,
		},
		{
			name:     "a short version that is not a tag",
			pkg:      "github.com/apple/swift-nio",
			versions: []string{"2.42"},
			wantErr:  true,
		},
		{
			name:     "bare name instead of url",
			pkg:      "swift-crypto",
			versions: []string{"1.0.0"},
			wantErr:  true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if err := versionsExistInSwiftURL(tt.pkg, tt.versions); (err != nil) != tt.wantErr {
				t.Errorf("versionsExistInSwiftURL() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func Test_fetchGitTagsStaticHTTP(t *testing.T) {
	t.Parallel()

	// info/refs as written by git update-server-info: tab separated, with a
	// peeled entry for the annotated tag.
	body := "1111111111111111111111111111111111111111\trefs/heads/main\n" +
		"2222222222222222222222222222222222222222\trefs/tags/v1.2.3\n" +
		"3333333333333333333333333333333333333333\trefs/tags/v2.0.0\n" +
		"4444444444444444444444444444444444444444\trefs/tags/v2.0.0^{}\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, body)
	}))
	defer srv.Close()

	got, err := fetchGitTags(srv.URL)
	if err != nil {
		t.Fatalf("fetchGitTags() error = %v", err)
	}
	if want := []string{"v1.2.3", "v2.0.0"}; !slices.Equal(got.list, want) {
		t.Errorf("fetchGitTags() = %v, want %v", got, want)
	}
}

func Test_repoURLsRejectMalformedNames(t *testing.T) {
	t.Parallel()

	for _, pkg := range []string{
		"actions/checkout?foo",
		"actions/checkout#frag",
		"actions/checkout/",
		"actions//checkout",
		"actions/./checkout",
		"actions/../checkout",
		"actions/check out",
		"evil.com@127.0.0.1/checkout",
	} {
		if got, ok := gitHubActionsRepoURL(pkg); ok {
			t.Errorf("gitHubActionsRepoURL(%q) = %q, want rejected", pkg, got)
		}
	}
	for _, pkg := range []string{
		"evil.com@127.0.0.1/repo",
		"github.com:8080/apple/swift-nio",
		"github.com/apple/swift-nio/",
		"github.com/apple/swift-nio?x=1",
		"github.com/apple/swift-nio#frag",
		"github.com/apple/../swift-nio",
		"github.com/apple/swift nio",
	} {
		if got, ok := swiftURLRepoURL(pkg); ok {
			t.Errorf("swiftURLRepoURL(%q) = %q, want rejected", pkg, got)
		}
	}
	if got, ok := swiftURLRepoURL("github.com/apple/swift-nio"); !ok || got != "https://github.com/apple/swift-nio" {
		t.Errorf("swiftURLRepoURL() = %q, %v", got, ok)
	}
}

func Test_fetchGitTagsSmartHTTP(t *testing.T) {
	t.Parallel()

	body := "001e# service=git-upload-pack\n" +
		"0000009b1111111111111111111111111111111111111111 HEAD\x00multi_ack side-band-64k\n" +
		"003f2222222222222222222222222222222222222222 refs/tags/v1.0.0\n" +
		"00423333333333333333333333333333333333333333 refs/tags/v1.0.0^{}\n" +
		"0000"
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/x-git-upload-pack-advertisement")
		fmt.Fprint(w, body)
	}))
	defer srv.Close()

	for range 2 {
		got, err := fetchGitTags(srv.URL)
		if err != nil {
			t.Fatalf("fetchGitTags() error = %v", err)
		}
		if want := []string{"v1.0.0"}; !slices.Equal(got.list, want) {
			t.Errorf("fetchGitTags() = %v, want %v", got.list, want)
		}
	}
	if n := hits.Load(); n != 1 {
		t.Errorf("server was called %d times, want 1 (cached)", n)
	}
}

func Test_fetchGitTagsRejectsNonGitResponses(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		contentType string
		body        string
	}{
		{"html page", "text/html; charset=utf-8", "<html><body>Sign in</body></html>"},
		{"plain text that isn't info/refs", "text/plain", "not found\n"},
		{"smart content type without the service line", "application/x-git-upload-pack-advertisement", "hello\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", tt.contentType)
				fmt.Fprint(w, tt.body)
			}))
			defer srv.Close()

			if got, err := fetchGitTags(srv.URL); err == nil {
				t.Errorf("fetchGitTags() = %v, want an error", got.list)
			}
			if err := versionsExistInGitTags("pkg", []string{"1.0.0"}, "SwiftURL", srv.URL); err == nil {
				t.Error("versionsExistInGitTags() = nil, want a lookup error")
			} else if _, missing := err.(MissingVersionsError); missing {
				t.Errorf("versionsExistInGitTags() = %v, want a lookup error, not missing versions", err)
			}
		})
	}
}

func Test_versionsExistInGitTagsVPrefix(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "2222222222222222222222222222222222222222\trefs/tags/v1.2.3\n"+
			"3333333333333333333333333333333333333333\trefs/tags/2.0.0\n")
	}))
	defer srv.Close()

	for _, version := range []string{"1.2.3", "v1.2.3", "2.0.0", "v2.0.0"} {
		if err := versionsExistInGitTags("pkg", []string{version}, "SwiftURL", srv.URL); err != nil {
			t.Errorf("versionsExistInGitTags(%q) error = %v", version, err)
		}
	}
	if err := versionsExistInGitTags("pkg", []string{"vv1.2.3"}, "SwiftURL", srv.URL); err == nil {
		t.Error(`versionsExistInGitTags("vv1.2.3") = nil, want missing`)
	}
}
