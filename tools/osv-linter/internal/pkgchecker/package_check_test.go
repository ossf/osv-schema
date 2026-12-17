package pkgchecker

import (
	"testing"
)

func Test_existsInCran(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		pkg  string
		want bool
	}{
		{
			name: "existing package",
			pkg:  "igraph",
			want: true,
		},
		{
			name: "non-existing package",
			pkg:  "non-existing-package",
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := existsInCran(tt.pkg); got != tt.want {
				t.Errorf("existsInCran() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_existsInCrates(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		pkg  string
		want bool
	}{
		{
			name: "existing package",
			pkg:  "surrealdb-core",
			want: true,
		},
		{
			name: "non-existing package",
			pkg:  "non-existing-package",
			want: false,
		},
		{
			name: "rust standard library",
			pkg:  "std",
			want: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := existsInCrates(tt.pkg); got != tt.want {
				t.Errorf("existsInCrates() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_existsInNpm(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		pkg  string
		want bool
	}{
		{
			name: "existing package",
			pkg:  "ip",
			want: true,
		},
		{
			name: "existing package with a special name",
			pkg:  "@posthog/plugin-server",
			want: true,
		},
		{
			name: "non-existent package",
			pkg:  "non-existing-package",
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := existsInNpm(tt.pkg); got != tt.want {
				t.Errorf("existsInNpm() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_existsInNuget(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		pkg  string
		want bool
	}{
		{
			name: "existing package",
			pkg:  "System.Formats.Nrbf",
			want: true,
		},
		{
			name: "non-existing package",
			pkg:  "non-existing-package",
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := existsInNuget(tt.pkg); got != tt.want {
				t.Errorf("existsInNuget() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_existsInRubyGems(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		pkg  string
		want bool
	}{
		{
			name: "existing package",
			pkg:  "rails-html-sanitizer",
			want: true,
		},
		{
			name: "non-existing package",
			pkg:  "non-existing-package",
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := existsInRubyGems(tt.pkg); got != tt.want {
				t.Errorf("existsInRubyGems() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_existsInPackagist(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		pkg  string
		repo string
		want bool
	}{
		{
			name: "existing package",
			pkg:  "composer/installers",
			want: true,
		},
		{
			name: "existing drupal packagist package with packagist repo",
			pkg:  "drupal/core",
			want: true,
		},
		{
			// the drupal repo has advisories for this package, so it is technically
			// considered as existing even though the versions live in packagist
			name: "existing drupal packagist package with drupal repo",
			pkg:  "drupal/core",
			repo: "https://packages.drupal.org/8",
			want: true,
		},
		{
			name: "existing drupal repo package with packagist repo",
			pkg:  "drupal/simple_sitemap",
			want: false,
		},
		{
			name: "existing drupal repo package with drupal repo",
			pkg:  "drupal/simple_sitemap",
			repo: "https://packages.drupal.org/8",
			want: true,
		},
		{
			name: "existing drupal repo package with uppercase letters",
			pkg:  "drupal/Simple_Sitemap",
			repo: "https://packages.drupal.org/8",
			want: true,
		},
		{
			name: "non-existing package",
			pkg:  "non-existing-package",
			want: false,
		},
		{
			name: "non-existing drupal package",
			pkg:  "drupal/non-existing-package",
			want: false,
		},
		{
			name: "non-existing drupal package with packagist repo",
			pkg:  "drupal/non-existing-package",
			want: false,
		},
		{
			name: "non-existing drupal package with drupal repo",
			pkg:  "drupal/non-existing-package",
			repo: "https://packages.drupal.org/8",
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := existsInPackagist(tt.pkg, tt.repo); got != tt.want {
				t.Errorf("existsInPackagist() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_existsInPub(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		pkg  string
		want bool
	}{
		{
			name: "existing package",
			pkg:  "serverpod_client",
			want: true,
		},
		{
			name: "non-existing package",
			pkg:  "non-existing-package",
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := existsInPub(tt.pkg); got != tt.want {
				t.Errorf("existsInPub() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_existsInHackage(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		pkg  string
		want bool
	}{
		{
			name: "existing package",
			pkg:  "git-annex",
			want: true,
		},
		{
			name: "non-existing package",
			pkg:  "non-existing-package",
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := existsInHackage(tt.pkg); got != tt.want {
				t.Errorf("existsInHackage() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_existsInHex(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		pkg  string
		want bool
	}{
		{
			name: "existing package",
			pkg:  "jason",
			want: true,
		},
		{
			name: "non-existing package",
			pkg:  "non-existing-package",
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := existsInHex(tt.pkg); got != tt.want {
				t.Errorf("existsInHex() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_existsInJulia(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		pkg  string
		want bool
	}{
		{
			name: "existing package",
			pkg:  "Example",
			want: true,
		},
		{
			name: "non-existing package",
			pkg:  "NonExistingPackage",
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := existsInJulia(tt.pkg); got != tt.want {
				t.Errorf("existsInJulia() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_existsInMaven(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		pkg  string
		want bool
	}{
		{
			name: "existing package",
			pkg:  "de.gematik.refv.commons:commons",
			want: true,
		},
		{
			name: "non-existing package",
			pkg:  "non-existing-package",
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := existsInMaven(tt.pkg); got != tt.want {
				t.Errorf("existsInMaven() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_existsInPyPI(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		pkg  string
		want bool
	}{
		{
			name: "existing package",
			pkg:  "python-libarchive",
			want: true,
		},
		{
			name: "non-existing package",
			pkg:  "non-existing-package",
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := existsInPyPI(tt.pkg); got != tt.want {
				t.Errorf("existsInPyPI() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_existsInGo(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		pkg  string
		want bool
	}{
		{
			name: "existing package",
			pkg:  "cosmossdk.io/math",
			want: true,
		},
		{
			name: "stdlib",
			pkg:  "stdlib",
			want: true,
		},
		{
			name: "github package",
			pkg:  "github.com/mattermost/mattermost/server/v8",
			want: true,
		},
		{
			name: "non-existing package",
			pkg:  "non-existing-package",
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := existsInGo(tt.pkg); got != tt.want {
				t.Errorf("existsInGo() = %v, want %v", got, tt.want)
			}

		})
	}
}

func Test_existsInOpam(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		pkg  string
		want bool
	}{
		{
			name: "existing package",
			pkg:  "lwt",
			want: true,
		},
		{
			name: "archived package",
			pkg:  "netchannel",
			want: true,
		},
		{
			name: "package with a plus",
			pkg:  "conf-g++",
			want: true,
		},
		{
			name: "non-existing package",
			pkg:  "non-existing-package",
			want: false,
		},
		{
			name: "empty package",
			pkg:  "",
			want: false,
		},
		{
			name: "dot package",
			pkg:  ".",
			want: false,
		},
		{
			name: "dot dot package",
			pkg:  "..",
			want: false,
		},
		{
			name: "package with a slash",
			pkg:  "lwt/lwt.5.7.0",
			want: false,
		},
		{
			name: "package with a query",
			pkg:  "lwt?foo",
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := existsInOpam(tt.pkg); got != tt.want {
				t.Errorf("existsInOpam() = %v, want %v", got, tt.want)
			}
		})
	}
}
