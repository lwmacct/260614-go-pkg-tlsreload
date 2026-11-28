package file

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/lwmacct/260614-go-pkg-tlsreload/pkg/internal/material"
	"github.com/stretchr/testify/require"
)

func TestAdapterReadsLocalPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fullchain.pem")
	require.NoError(t, os.WriteFile(path, []byte("cert"), 0o600))

	body, err := New().Read(t.Context(), path)
	require.NoError(t, err)
	require.Equal(t, "cert", string(body))
}

func TestAdapterReadsFileURI(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fullchain.pem")
	require.NoError(t, os.WriteFile(path, []byte("cert"), 0o600))

	body, err := New().Read(t.Context(), "file://"+path)
	require.NoError(t, err)
	require.Equal(t, "cert", string(body))
}

func TestAdapterWatchPaths(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fullchain.pem")

	paths, err := New().WatchPaths("file://" + path)
	require.NoError(t, err)
	require.Equal(t, []string{path}, paths)
}

func TestAdapterRejectsRemoteFileURI(t *testing.T) {
	_, err := New().Read(t.Context(), "file://example.com/fullchain.pem")
	require.ErrorContains(t, err, "invalid file uri")
}

func TestAdapterRejectsOversizedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fullchain.pem")
	require.NoError(t, os.WriteFile(path, make([]byte, material.MaxBytes+1), 0o600))

	_, err := New().Read(t.Context(), path)
	require.ErrorContains(t, err, "file tls material source exceeds")
}
