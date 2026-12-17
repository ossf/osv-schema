package pkgchecker

import "testing"

func Test_versionsExistInCran(t *testing.T) {
	t.Parallel()

	type args struct {
		pkg      string
		versions []string
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
	}{
		{
			name: "multiple_versions_which_all_exist",
			args: args{
				pkg:      "gdata",
				versions: []string{"2.7.1", "2.12.0.2", "2.18.0.1", "2.19.0"},
			},
			wantErr: false,
		},
		{
			name: "multiple_versions_with_one_that_does_not_exist",
			args: args{
				pkg:      "gdata",
				versions: []string{"2.4.1", "2.9.1", "2.12.0"},
			},
			wantErr: true,
		},
		{
			name: "an_invalid_version",
			args: args{
				pkg:      "gdata",
				versions: []string{"!"},
			},
			wantErr: true,
		},
		{
			name: "an_invalid_package",
			args: args{
				pkg:      "!",
				versions: []string{"1.0.0"},
			},
			wantErr: true,
		},
		{
			name: "a_package_that_does_not_exit",
			args: args{
				pkg:      "not-a-real-package-hopefully",
				versions: []string{"1.0.0"},
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if err := versionsExistInCran(tt.args.pkg, tt.args.versions); (err != nil) != tt.wantErr {
				t.Errorf("versionsExistInCran() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func Test_versionsExistInCrates(t *testing.T) {
	t.Parallel()

	type args struct {
		pkg      string
		versions []string
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
	}{
		{
			name: "multiple_versions_which_all_exist",
			args: args{
				pkg:      "defmt",
				versions: []string{"0.0.0", "0.3.0", "0.3.100-rc.1", "1.0.0-rc.1", "1.0.1"},
			},
			wantErr: false,
		},
		{
			name: "multiple_versions_with_one_that_does_not_exist",
			args: args{
				pkg:      "defmt",
				versions: []string{"1.1", "0.3.6-beta", "1.1.2"},
			},
			wantErr: true,
		},
		{
			name: "an_invalid_version",
			args: args{
				pkg:      "defmt",
				versions: []string{"!"},
			},
			wantErr: true,
		},
		{
			name: "an_invalid_package",
			args: args{
				pkg:      "!",
				versions: []string{"1.0.0"},
			},
			wantErr: true,
		},
		{
			name: "a_package_that_does_not_exit",
			args: args{
				pkg:      "not-a-real-package-hopefully",
				versions: []string{"1.0.0"},
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if err := versionsExistInCrates(tt.args.pkg, tt.args.versions); (err != nil) != tt.wantErr {
				t.Errorf("versionsExistInCrates() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func Test_versionsExistInGo(t *testing.T) {
	t.Parallel()

	type args struct {
		pkg      string
		versions []string
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
	}{
		{
			name: "an unreleased package",
			args: args{
				pkg:      "github.com/nanobox-io/golang-nanoauth",
				versions: nil,
			},
			wantErr: false,
		},
		{
			name: "a released package",
			args: args{
				pkg:      "github.com/oauth2-proxy/oauth2-proxy",
				versions: []string{"1.1.1"},
			},
			wantErr: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := versionsExistInGo(tt.args.pkg, tt.args.versions); (err != nil) != tt.wantErr {
				t.Errorf("versionsExistInGo() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func Test_versionsExistInHackage(t *testing.T) {
	t.Parallel()

	type args struct {
		pkg      string
		versions []string
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
	}{
		{
			name: "multiple_versions_which_all_exist",
			args: args{
				pkg:      "aeson",
				versions: []string{"0.1.0.0", "1.4.7.1", "2.2.2.0"},
			},
			wantErr: false,
		},
		{
			name: "multiple_versions_with_one_that_does_not_exist",
			args: args{
				pkg:      "aeson",
				versions: []string{"1.1", "2.0.0-beta1", "3.1.5", "2.2.2.2"},
			},
			wantErr: true,
		},
		{
			name: "an_invalid_version",
			args: args{
				pkg:      "aeson",
				versions: []string{"!"},
			},
			wantErr: true,
		},
		{
			name: "an_invalid_package",
			args: args{
				pkg:      "!",
				versions: []string{"1.0.0"},
			},
			wantErr: true,
		},
		{
			name: "a_package_that_does_not_exit",
			args: args{
				pkg:      "not-a-real-package-hopefully",
				versions: []string{"1.0.0"},
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if err := versionsExistInHackage(tt.args.pkg, tt.args.versions); (err != nil) != tt.wantErr {
				t.Errorf("versionsExistInHackage() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func Test_versionsExistInHex(t *testing.T) {
	t.Parallel()

	type args struct {
		pkg      string
		versions []string
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
	}{
		{
			name: "multiple_versions_which_all_exist",
			args: args{
				pkg:      "jason",
				versions: []string{"1.0.0-rc.2", "1.0.0", "1.2.2", "1.5.0-alpha.2"},
			},
			wantErr: false,
		},
		{
			name: "multiple_versions_with_one_that_does_not_exist",
			args: args{
				pkg:      "jason",
				versions: []string{"1.0.0-rc.3", "1.3.3", "1.4.4"},
			},
			wantErr: true,
		},
		{
			name: "an_invalid_version",
			args: args{
				pkg:      "jason",
				versions: []string{"!"},
			},
			wantErr: true,
		},
		{
			name: "an_invalid_package",
			args: args{
				pkg:      "!",
				versions: []string{"1.0.0"},
			},
			wantErr: true,
		},
		{
			name: "a_package_that_does_not_exit",
			args: args{
				pkg:      "not-a-real-package-hopefully",
				versions: []string{"1.0.0"},
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if err := versionsExistInHex(tt.args.pkg, tt.args.versions); (err != nil) != tt.wantErr {
				t.Errorf("versionsExistInHex() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func Test_versionsExistInJulia(t *testing.T) {
	t.Parallel()

	type args struct {
		pkg      string
		versions []string
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
	}{
		{
			name: "multiple_versions_which_all_exist",
			args: args{
				pkg:      "Example",
				versions: []string{"0.5.3", "0.5.4", "0.5.5"},
			},
			wantErr: false,
		},
		{
			name: "multiple_versions_with_one_that_does_not_exist",
			args: args{
				pkg:      "Example",
				versions: []string{"0.5.3", "0.5.4", "0.5.5", "8.6.7-530+9"},
			},
			wantErr: true,
		},
		{
			name: "an_invalid_version",
			args: args{
				pkg:      "Example",
				versions: []string{"!"},
			},
			wantErr: true,
		},
		{
			name: "an_invalid_package",
			args: args{
				pkg:      "!",
				versions: []string{"1.0.0"},
			},
			wantErr: true,
		},
		{
			name: "a_package_that_does_not_exit",
			args: args{
				pkg:      "not-a-real-package-definitely",
				versions: []string{"1.0.0"},
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if err := versionsExistInJulia(tt.args.pkg, tt.args.versions); (err != nil) != tt.wantErr {
				t.Errorf("versionsExistInJulia() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func Test_versionsExistInMaven(t *testing.T) {
	t.Parallel()

	type args struct {
		pkg      string
		versions []string
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
	}{
		{
			name: "multiple_versions_which_all_exist",
			args: args{
				pkg:      "io.quarkus:quarkus-vertx-http",
				versions: []string{"3.20.6.1", "3.27.3.1", "3.34.0"},
			},
			wantErr: false,
		},
		{
			name: "multiple_versions_with_one_that_does_not_exist",
			args: args{
				pkg:      "io.quarkus:quarkus-vertx-http",
				versions: []string{"3.34.0", "3.35.1.1"},
			},
			wantErr: true,
		},
		{
			name: "a_version_matching_a_release_qualifier",
			args: args{
				pkg:      "org.springframework.cloud:spring-cloud-gateway",
				versions: []string{"2.2.0"},
			},
			wantErr: false,
		},
		{
			name: "an_invalid_version",
			args: args{
				pkg:      "io.quarkus:quarkus-vertx-http",
				versions: []string{"!"},
			},
			wantErr: true,
		},
		{
			name: "an_invalid_package",
			args: args{
				pkg:      "!",
				versions: []string{"1.0.0"},
			},
			wantErr: true,
		},
		{
			name: "a_package_that_does_not_exist",
			args: args{
				pkg:      "org.example.not-a-real-group:not-a-real-artifact-hopefully",
				versions: []string{"1.0.0"},
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if err := versionsExistInMaven(tt.args.pkg, tt.args.versions, ""); (err != nil) != tt.wantErr {
				t.Errorf("versionsExistInMaven() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func Test_versionsExistInNpm(t *testing.T) {
	t.Parallel()

	type args struct {
		pkg      string
		versions []string
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
	}{
		{
			name: "multiple_versions_which_all_exist",
			args: args{
				pkg:      "semver",
				versions: []string{"1.0.1", "2.0.0-beta", "5.7.1"},
			},
			wantErr: false,
		},
		{
			name: "multiple_versions_with_one_that_does_not_exist",
			args: args{
				pkg:      "semver",
				versions: []string{"1.1", "2.0.0-beta1", "3.1.5", "5.1rc1"},
			},
			wantErr: true,
		},
		{
			name: "an_invalid_version",
			args: args{
				pkg:      "semver",
				versions: []string{"!"},
			},
			wantErr: true,
		},
		{
			name: "an_invalid_package",
			args: args{
				pkg:      "!",
				versions: []string{"1.0.0"},
			},
			wantErr: true,
		},
		{
			name: "a_package_that_does_not_exit",
			args: args{
				pkg:      "not-a-real-package-hopefully",
				versions: []string{"1.0.0"},
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if err := versionsExistInNpm(tt.args.pkg, tt.args.versions); (err != nil) != tt.wantErr {
				t.Errorf("versionsExistInNpm() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func Test_versionsExistInNuGet(t *testing.T) {
	t.Parallel()

	type args struct {
		pkg      string
		versions []string
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
	}{
		{
			name: "multiple_versions_which_all_exist",
			args: args{
				pkg:      "CouchbaseNetClient",
				versions: []string{"0.9.0", "1.2.0-beta-2", "3.6.5-buildbot-r8718", "3.6.5"},
			},
			wantErr: false,
		},
		{
			name: "multiple_versions_with_one_that_does_not_exist",
			args: args{
				pkg:      "CouchbaseNetClient",
				versions: []string{"0.9.1", "2.0.0-beta", "2.2.0-dp2", "2.7.27"},
			},
			wantErr: true,
		},
		{
			name: "an_invalid_version",
			args: args{
				pkg:      "CouchbaseNetClient",
				versions: []string{"!"},
			},
			wantErr: true,
		},
		{
			name: "an_invalid_package",
			args: args{
				pkg:      "!",
				versions: []string{"1.0.0"},
			},
			wantErr: true,
		},
		{
			name: "a_package_that_does_not_exit",
			args: args{
				pkg:      "not-a-real-package-hopefully",
				versions: []string{"1.0.0"},
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if err := versionsExistInNuGet(tt.args.pkg, tt.args.versions); (err != nil) != tt.wantErr {
				t.Errorf("versionsExistInNuGet() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func Test_versionsExistInOpam(t *testing.T) {
	t.Parallel()

	type args struct {
		pkg      string
		versions []string
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
	}{
		{
			name: "multiple_versions_which_all_exist",
			args: args{
				pkg:      "lwt",
				versions: []string{"5.7.0", "5.9.0"},
			},
			wantErr: false,
		},
		{
			name: "multiple_versions_which_have_been_archived",
			args: args{
				pkg:      "cohttp",
				versions: []string{"0.9.1", "6.0.0~alpha0"},
			},
			wantErr: false,
		},
		{
			name: "a_version_of_an_archived_package",
			args: args{
				pkg:      "netchannel",
				versions: []string{"1.10.0"},
			},
			wantErr: false,
		},
		{
			name: "versions_with_a_plus",
			args: args{
				pkg:      "ocaml",
				versions: []string{"3.07+1"},
			},
			wantErr: false,
		},
		{
			name: "an_archived_version_with_a_plus",
			args: args{
				pkg:      "ocaml-variants",
				versions: []string{"4.00.0+fp"},
			},
			wantErr: false,
		},
		{
			name: "multiple_versions_with_one_that_does_not_exist",
			args: args{
				pkg:      "ocaml",
				versions: []string{"4.14.0", "5"},
			},
			wantErr: true,
		},
		{
			name: "an_invalid_version",
			args: args{
				pkg:      "lwt",
				versions: []string{"!"},
			},
			wantErr: true,
		},
		{
			name: "malformed_versions",
			args: args{
				pkg:      "lwt",
				versions: []string{"", ".", "..", "5.7.0/..", "5.7.0?foo", "5.7.0#foo"},
			},
			wantErr: true,
		},
		{
			name: "an_invalid_package",
			args: args{
				pkg:      "!",
				versions: []string{"1.0.0"},
			},
			wantErr: true,
		},
		{
			name: "a_package_that_does_not_exist",
			args: args{
				pkg:      "not-a-real-package-hopefully",
				versions: []string{"1.0.0"},
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if err := versionsExistInOpam(tt.args.pkg, tt.args.versions); (err != nil) != tt.wantErr {
				t.Errorf("versionsExistInOpam() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func Test_versionsExistInPackagist_DefaultRepo(t *testing.T) {
	t.Parallel()

	type args struct {
		pkg      string
		versions []string
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
	}{
		{
			name: "multiple_versions_which_all_exist",
			args: args{
				pkg:      "composer/installers",
				versions: []string{"1.0.7", "2.0.0-alpha1", "2.3.0"},
			},
			wantErr: false,
		},
		{
			name: "multiple_versions_which_all_exist_prefixed_with_v",
			args: args{
				pkg:      "composer/installers",
				versions: []string{"v1.0.7", "v2.0.0-alpha1", "v2.3.0"},
			},
			wantErr: false,
		},
		{
			name: "multiple_versions_with_one_that_does_not_exist",
			args: args{
				pkg:      "composer/installers",
				versions: []string{"1.1.1", "2.3rc9", "3.1.5", "5.1rc1"},
			},
			wantErr: true,
		},
		{
			name: "an_invalid_version",
			args: args{
				pkg:      "composer/installers",
				versions: []string{"!"},
			},
			wantErr: true,
		},
		{
			name: "a_package_that_does_not_exit",
			args: args{
				pkg:      "not-a-real-package",
				versions: []string{"1.0.0"},
			},
			wantErr: true,
		},

		// drupal packages
		{
			name: "drupal_package_with_multiple_versions_which_all_exist_on_packagist_repo",
			args: args{
				pkg:      "drupal/core-recommended",
				versions: []string{"8.0.3", "10.1.0-rc1", "11.2.0"},
			},
			wantErr: false,
		},
		{
			name: "drupal_package_with_multiple_versions_which_all_exist_on_both_repos",
			args: args{
				pkg:      "drupal/core",
				versions: []string{"8.0.1", "9.4.0-beta1", "11.0.2"},
			},
			wantErr: false,
		},
		{
			name: "drupal_package_with_multiple_versions_with_one_that_does_not_exist_on_packagist_repo",
			args: args{
				pkg:      "drupal/core-recommended",
				versions: []string{"8.9.14", "9.5.0-rc3", "10.5.1"},
			},
			wantErr: true,
		},

		// wpackagist packages
		{
			name: "wpackagist_plugin_with_multiple_versions_which_all_exist_on_packagist_repo",
			args: args{
				pkg:      "wpackagist-plugin/wpal-autoload",
				versions: []string{"1.0.1", "1.0.7", "1.1.2"},
			},
			wantErr: false,
		},
		{
			name: "wpackagist_theme_with_one_version_on_packagist_repo",
			args: args{
				pkg:      "wpackagist-theme/twentytwentytwo",
				versions: []string{"1.0.0"},
			},
			wantErr: false,
		},
		{
			name: "wpackagist_plugin_with_no_versions_that_exist_on_packagist_repo",
			args: args{
				pkg:      "drupal/core-recommended",
				versions: []string{"8.9.14", "9.5.0-rc3", "10.5.1"},
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if err := versionsExistInPackagist(tt.args.pkg, tt.args.versions, ""); (err != nil) != tt.wantErr {
				t.Errorf("versionsExistInPackagist() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func Test_versionsExistInPackagist_DrupalRepo(t *testing.T) {
	t.Parallel()

	type args struct {
		pkg      string
		versions []string
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
	}{
		{
			// the drupal repo has advisories for this package, but not versions
			name: "multiple_versions_which_only_exist_on_packagist_repo",
			args: args{
				pkg:      "drupal/core-recommended",
				versions: []string{"8.0.3", "10.1.0-rc1", "11.2.0"},
			},
			wantErr: true,
		},
		{
			name: "multiple_versions_which_all_exist_on_drupal_repo",
			args: args{
				pkg:      "drupal/simple_sitemap",
				versions: []string{"1.3.0", "3.0.0-rc3", "4.1.3"},
			},
			wantErr: false,
		},
		{
			name: "multiple_versions_with_one_that_does_not_exist_on_drupal_repo",
			args: args{
				pkg:      "drupal/simple_sitemap",
				versions: []string{"1.1.0", "3.0.0-rc5", "4.1.1"},
			},
			wantErr: true,
		},
		{
			name: "an_invalid_version",
			args: args{
				pkg:      "drupal/simple_sitemap",
				versions: []string{"!"},
			},
			wantErr: true,
		},
		{
			name: "a_package_that_does_not_exit",
			args: args{
				pkg:      "drupal/not-a-real-package",
				versions: []string{"1.0.0"},
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if err := versionsExistInPackagist(tt.args.pkg, tt.args.versions, "https://packages.drupal.org/8"); (err != nil) != tt.wantErr {
				t.Errorf("versionsExistInPackagist() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func Test_versionsExistInPackagist_WPackagistRepo(t *testing.T) {
	t.Skip("wpackagist uses the composer v1 api, which we don't support (i.e. providers-url & providers-includes)")
	t.Parallel()

	type args struct {
		pkg      string
		versions []string
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
	}{
		{
			name: "multiple_plugin_versions_which_all_exist_on_wpackagist_repo",
			args: args{
				pkg:      "wpackagist-plugin/akismet",
				versions: []string{"2.3.0", "3.0.0-RC1", "5.4"},
			},
			wantErr: false,
		},
		{
			name: "multiple_plugin_versions_with_one_that_does_not_exist_on_wpackagist_repo",
			args: args{
				pkg:      "wpackagist-plugin/akismet",
				versions: []string{"1.1.0", "2.3.4", "4.0.6"},
			},
			wantErr: true,
		},
		{
			name: "multiple_theme_versions_which_all_exist_on_wpackagist_repo",
			args: args{
				pkg:      "wpackagist-theme/hueman",
				versions: []string{"1.2.8", "3.4.11", "3.7.26"},
			},
			wantErr: false,
		},
		{
			name: "multiple_theme_versions_with_one_that_does_not_exist_on_wpackagist_repo",
			args: args{
				pkg:      "wpackagist-theme/hueman",
				versions: []string{"1.0.4", "2.3.4", "3.3.27"},
			},
			wantErr: true,
		},
		{
			name: "an_invalid_version",
			args: args{
				pkg:      "wpackagist-plugin/simple_sitemap",
				versions: []string{"!"},
			},
			wantErr: true,
		},
		{
			name: "a_package_that_does_not_exit",
			args: args{
				pkg:      "wpackagist-plugin/not-a-real-package",
				versions: []string{"1.0.0"},
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if err := versionsExistInPackagist(tt.args.pkg, tt.args.versions, "https://wpackagist.org"); (err != nil) != tt.wantErr {
				t.Errorf("versionsExistInPackagist() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func Test_versionsExistInPub(t *testing.T) {
	t.Parallel()

	type args struct {
		pkg      string
		versions []string
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
	}{
		{
			name: "multiple_versions_which_all_exist",
			args: args{
				pkg:      "agent_dart",
				versions: []string{"0.0.1", "0.1.14+1", "0.1.24", "1.0.0-dev.11"},
			},
			wantErr: false,
		},
		{
			name: "multiple_versions_with_one_that_does_not_exist",
			args: args{
				pkg:      "agent_dart",
				versions: []string{"0.1.1", "0.1.15+4", "1.0.0-dev.17"},
			},
			wantErr: true,
		},
		{
			name: "an_invalid_version",
			args: args{
				pkg:      "agent_dart",
				versions: []string{"!"},
			},
			wantErr: true,
		},
		{
			name: "a_package_that_does_not_exit",
			args: args{
				pkg:      "not-a-real-package",
				versions: []string{"1.0.0"},
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if err := versionsExistInPub(tt.args.pkg, tt.args.versions); (err != nil) != tt.wantErr {
				t.Errorf("versionsExistInPub() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func Test_versionsExistInPyPI(t *testing.T) {
	t.Parallel()

	type args struct {
		pkg      string
		versions []string
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
	}{
		{
			name: "multiple_versions_which_all_exist",
			args: args{
				pkg:      "django",
				versions: []string{"1.1.1", "3.1.5", "5.1rc1"},
			},
			wantErr: false,
		},
		{
			name: "multiple_versions_with_one_that_does_not_exist",
			args: args{
				pkg:      "django",
				versions: []string{"1.1.1", "2.3rc9", "3.1.5", "5.1rc1"},
			},
			wantErr: true,
		},
		{
			name: "an_invalid_version",
			args: args{
				pkg:      "django",
				versions: []string{"!"},
			},
			wantErr: true,
		},
		{
			name: "a_package_that_does_not_exit",
			args: args{
				pkg:      "not-a-real-package",
				versions: []string{},
			},
			wantErr: true,
		},
		{
			name: "an_unnormalized_name",
			args: args{
				pkg:      "Django",
				versions: []string{"1.1.1"},
			},
			wantErr: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if err := versionsExistInPyPI(tt.args.pkg, tt.args.versions); (err != nil) != tt.wantErr {
				t.Errorf("versionsExistInPyPI() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func Test_versionsExistInRubyGems(t *testing.T) {
	t.Parallel()

	type args struct {
		pkg      string
		versions []string
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
	}{
		{
			name: "multiple_versions_which_all_exist",
			args: args{
				pkg:      "capistrano",
				versions: []string{"2.5.7", "3.0.0.pre4", "3.11.1"},
			},
			wantErr: false,
		},
		{
			name: "multiple_versions_with_one_that_does_not_exist",
			args: args{
				pkg:      "capistrano",
				versions: []string{"1.1.1", "2.3rc9", "3.1.5", "5.1rc1"},
			},
			wantErr: true,
		},
		{
			name: "an_invalid_version",
			args: args{
				pkg:      "capistrano",
				versions: []string{"!"},
			},
			wantErr: true,
		},
		{
			name: "a_package_that_does_not_exit",
			args: args{
				pkg:      "not-a-real-package",
				versions: []string{"1.0.0"},
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if err := versionsExistInRubyGems(tt.args.pkg, tt.args.versions); (err != nil) != tt.wantErr {
				t.Errorf("versionsExistInRubyGems() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestExistsInEcosystem(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		pkg       string
		ecosystem string
		suffix    string
		want      bool
	}{
		{
			name:      "GIT ecosystem always returns true",
			pkg:       "foo",
			ecosystem: "GIT",
			want:      true,
		},
		{
			name:      "WordPress ecosystem without registry check returns true",
			pkg:       "my-plugin",
			ecosystem: "WordPress",
			suffix:    "Plugin",
			want:      true,
		},
		{
			name:      "Homebrew ecosystem without registry check returns true",
			pkg:       "openssl@3",
			ecosystem: "Homebrew",
			want:      true,
		},
		{
			name:      "Debian ecosystem without registry check returns true",
			pkg:       "glibc",
			ecosystem: "Debian",
			want:      true,
		},
		{
			name:      "AlmaLinux ecosystem without registry check returns true",
			pkg:       "kernel",
			ecosystem: "AlmaLinux",
			want:      true,
		},
		{
			name:      "unknown ecosystem returns false",
			pkg:       "anything",
			ecosystem: "UnknownEco",
			want:      false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := ExistsInEcosystem(tt.pkg, tt.ecosystem, tt.suffix); got != tt.want {
				t.Errorf("ExistsInEcosystem(%q, %q, %q) = %v, want %v", tt.pkg, tt.ecosystem, tt.suffix, got, tt.want)
			}
		})
	}
}

func TestVersionsExistInEcosystem(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		pkg       string
		versions  []string
		ecosystem string
		suffix    string
		wantErr   bool
	}{
		{
			name:      "GIT ecosystem returns nil",
			pkg:       "foo",
			versions:  []string{"abc1234"},
			ecosystem: "GIT",
			wantErr:   false,
		},
		{
			name:      "WordPress ecosystem returns nil",
			pkg:       "my-plugin",
			versions:  []string{"1.0.0"},
			ecosystem: "WordPress",
			suffix:    "Plugin",
			wantErr:   false,
		},
		{
			name:      "Homebrew ecosystem returns nil",
			pkg:       "openssl@3",
			versions:  []string{"3.0.0"},
			ecosystem: "Homebrew",
			wantErr:   false,
		},
		{
			name:      "Maven ecosystem with a repository suffix returns nil",
			pkg:       "androidx.core:core",
			versions:  []string{"1.0.0"},
			ecosystem: "Maven",
			suffix:    "https://maven.google.com",
			wantErr:   false,
		},
		{
			name:      "Debian ecosystem returns nil",
			pkg:       "glibc",
			versions:  []string{"2.31"},
			ecosystem: "Debian",
			wantErr:   false,
		},
		{
			name:      "unknown ecosystem returns error",
			pkg:       "anything",
			versions:  []string{"1.0.0"},
			ecosystem: "UnknownEco",
			wantErr:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := VersionsExistInEcosystem(tt.pkg, tt.versions, tt.ecosystem, tt.suffix)
			if (err != nil) != tt.wantErr {
				t.Errorf("VersionsExistInEcosystem() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}
