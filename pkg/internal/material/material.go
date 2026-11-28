// Package material bounds certificate and private key reads from any source.
package material

import (
	"fmt"
	"io"
)

// MaxBytes is the maximum accepted size of one certificate or private key.
const MaxBytes = 4 << 20

// ReadAll reads r up to MaxBytes and returns an error when the source is larger.
// The limit is applied while reading, so an oversized source never allocates an
// unbounded buffer.
func ReadAll(r io.Reader, source string) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, MaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > MaxBytes {
		return nil, fmt.Errorf("%s tls material source exceeds %d bytes", source, MaxBytes)
	}
	return body, nil
}

// Validate returns an error when an already loaded value exceeds MaxBytes.
func Validate(body []byte, source string) error {
	if len(body) > MaxBytes {
		return fmt.Errorf("%s tls material source exceeds %d bytes", source, MaxBytes)
	}
	return nil
}
