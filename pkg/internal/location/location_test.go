package location

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseNormalizesScheme(t *testing.T) {
	parsed, scheme, err := Parse("HTTPS://example.com/a")
	require.NoError(t, err)
	require.Equal(t, "https", scheme)
	require.Equal(t, "example.com", parsed.Host)
}

func TestParseRejectsInvalidURL(t *testing.T) {
	_, _, err := Parse("http://[::1")
	require.Error(t, err)
}

func TestSchemeReturnsEmptyOnParseError(t *testing.T) {
	require.Empty(t, Scheme("http://[::1"))
	require.Equal(t, "file", Scheme("file:///tmp/a.pem"))
}

func TestRejectUserinfo(t *testing.T) {
	parsed, _, err := Parse("https://user:pass@example.com/a")
	require.NoError(t, err)
	require.ErrorContains(t, RejectUserinfo(parsed), "userinfo is not supported")

	parsed, _, err = Parse("https://example.com/a")
	require.NoError(t, err)
	require.NoError(t, RejectUserinfo(parsed))
}

func TestCleanRelativePath(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		want    string
		wantErr string
	}{
		{name: "simple", value: "/a/b.pem", want: "a/b.pem"},
		{name: "escapes", value: "/a%20b/c.pem", want: "a b/c.pem"},
		{name: "empty", value: "/", wantErr: "is required"},
		{name: "dot", value: "/a/./b", wantErr: "not safe"},
		{name: "dotdot", value: "/a/../b", wantErr: "not safe"},
		{name: "double slash", value: "/a//b", wantErr: "not safe"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := CleanRelativePath(test.value, "test path")
			if test.wantErr != "" {
				require.ErrorContains(t, err, test.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, test.want, got)
		})
	}
}

func FuzzCleanRelativePath(f *testing.F) {
	f.Add("/a/b.pem", "test path")
	f.Add("/a/../b", "test path")
	f.Add("", "test path")
	f.Add("%2e%2e/secret", "test path")
	f.Fuzz(func(t *testing.T, value, label string) {
		got, err := CleanRelativePath(value, label)
		if err != nil {
			return
		}
		if got == "" {
			t.Fatalf("clean path is empty for %q", value)
		}
		if strings.HasPrefix(got, "/") || got == ".." || strings.HasPrefix(got, "../") {
			t.Fatalf("unsafe clean path %q for %q", got, value)
		}
		for segment := range strings.SplitSeq(got, "/") {
			if segment == "" || segment == "." || segment == ".." {
				t.Fatalf("unsafe segment %q in %q for %q", segment, got, value)
			}
		}
	})
}
