package pathsec

import "testing"

var benchSensitiveSink bool

func BenchmarkIsSensitiveProjectFile(b *testing.B) {
	cases := []struct {
		name  string
		input string
	}{
		{"GoSource", "vcsfuse.go"},
		{"KotlinMixedCase", "MainActivity.kt"},
		{"JavaMixedCase", "BuildConfig.java"},
		{"GradleClass", "AppCompatActivity$Companion.class"},
		{"ReadmeUpper", "README.md"},
		{"DotHiddenNonSecret", ".gitignore"},
		{"SafeEnvTemplate", ".env.example"},
		{"SensitiveDotEnv", ".env.local"},
		{"SensitiveKey", "TLSServer.KEY"},
		{"SensitiveExact", "credentials.json"},
		{"SensitiveServiceAccount", "service-account-prod.json"},
		{"NestedPath", "android/app/src/main/java/com/example/MainActivity.kt"},
	}

	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			var res bool
			for i := 0; i < b.N; i++ {
				res = IsSensitiveProjectFile(tc.input)
			}
			benchSensitiveSink = res
		})
	}
}
