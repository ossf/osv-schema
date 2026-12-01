package pkgchecker

import "testing"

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
