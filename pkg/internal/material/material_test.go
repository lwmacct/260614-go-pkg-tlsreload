package material

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReadAllAcceptsLimit(t *testing.T) {
	body, err := ReadAll(strings.NewReader(strings.Repeat("a", MaxBytes)), "test")
	require.NoError(t, err)
	require.Len(t, body, MaxBytes)
}

func TestReadAllRejectsOversizedSource(t *testing.T) {
	_, err := ReadAll(strings.NewReader(strings.Repeat("a", MaxBytes+1)), "test")
	require.ErrorContains(t, err, "test tls material source exceeds")
}

func TestReadAllPropagatesReadError(t *testing.T) {
	_, err := ReadAll(errReader{}, "test")
	require.ErrorIs(t, err, errRead)
}

func TestValidateRejectsOversizedValue(t *testing.T) {
	require.ErrorContains(t, Validate(make([]byte, MaxBytes+1), "test"), "test tls material source exceeds")
	require.NoError(t, Validate(make([]byte, MaxBytes), "test"))
}

type errReader struct{}

var errRead = errors.New("read failed")

func (errReader) Read([]byte) (int, error) { return 0, errRead }
