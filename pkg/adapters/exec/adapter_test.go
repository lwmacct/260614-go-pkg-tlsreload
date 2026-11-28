package exec

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestAdapterReadsCommandOutput(t *testing.T) {
	script := writeScript(t, "#!/bin/sh\nprintf '%s' \"$1\"\n")

	body, err := New(Options{}).Read(t.Context(), "exec://"+script+"?arg=hello")
	require.NoError(t, err)
	require.Equal(t, "hello", string(body))
}

func TestAdapterPreservesArgumentOrder(t *testing.T) {
	script := writeScript(t, "#!/bin/sh\nprintf '%s\\n' \"$@\"\n")

	body, err := New(Options{}).Read(t.Context(), "exec://"+script+"?arg=a&arg=b&arg=c")
	require.NoError(t, err)
	require.Equal(t, "a\nb\nc\n", string(body))
}

func TestAdapterRejectsRelativeCommand(t *testing.T) {
	_, err := New(Options{}).Read(t.Context(), "exec://relative?arg=x")
	require.ErrorContains(t, err, "must be absolute")
}

func TestAdapterRejectsUnsupportedQuery(t *testing.T) {
	script := writeScript(t, "#!/bin/sh\nprintf 'cert'\n")

	_, err := New(Options{}).Read(t.Context(), "exec://"+script+"?foo=x")
	require.ErrorContains(t, err, `query parameter "foo" is not supported`)
}

func TestAdapterPropagatesCommandFailure(t *testing.T) {
	script := writeScript(t, "#!/bin/sh\necho boom >&2\nexit 1\n")

	_, err := New(Options{}).Read(t.Context(), "exec://"+script)
	require.ErrorContains(t, err, "boom")
}

func TestAdapterAppliesTimeout(t *testing.T) {
	script := writeScript(t, "#!/bin/sh\nsleep 1\n")

	_, err := New(Options{Timeout: 20 * time.Millisecond}).Read(t.Context(), "exec://"+script)
	require.ErrorContains(t, err, "context deadline exceeded")
}

func TestAdapterRejectsOversizedOutput(t *testing.T) {
	script := writeScript(t, "#!/bin/sh\nhead -c 4194305 /dev/zero\n")

	_, err := New(Options{}).Read(t.Context(), "exec://"+script)
	require.ErrorContains(t, err, "exec tls material source exceeds")
}

func TestAdapterScheme(t *testing.T) {
	require.Equal(t, []string{"exec"}, New(Options{}).Schemes())
}

func writeScript(t *testing.T, content string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "command.sh")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o700))
	return path
}
