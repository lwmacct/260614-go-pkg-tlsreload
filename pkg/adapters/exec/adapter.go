// Package exec reads certificate material from the standard output of a command.
package exec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/lwmacct/260614-go-pkg-tlsreload/pkg/internal/location"
	"github.com/lwmacct/260614-go-pkg-tlsreload/pkg/internal/material"
)

const (
	DefaultTimeout = 30 * time.Second
	maxStderrBytes = 4096
	waitDelay      = 500 * time.Millisecond
)

// Adapter reads certificate material from the standard output of a command.
// The command path must be absolute and is never run through a shell.
type Adapter struct {
	// Timeout bounds each command. Zero selects DefaultTimeout; a negative value disables it.
	Timeout time.Duration
	// Env replaces the child environment. A nil value inherits the parent environment.
	Env []string
}

type Options struct {
	Timeout time.Duration
	Env     []string
}

func New(options Options) Adapter {
	return Adapter(options)
}

func (Adapter) Schemes() []string {
	return []string{"exec"}
}

func (a Adapter) Read(ctx context.Context, location string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	command, args, err := parseLocation(location)
	if err != nil {
		return nil, err
	}

	timeout := a.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	cmd := exec.CommandContext(ctx, command, args...)
	cmd.Env = a.Env
	cmd.WaitDelay = waitDelay
	stderr := &limitedBuffer{max: maxStderrBytes}
	cmd.Stderr = stderr

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("create stdout pipe for exec command %q: %w", command, err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start exec command %q: %w", command, err)
	}

	body, readErr := material.ReadAll(stdout, "exec")
	waitErr := cmd.Wait()
	if ctx.Err() != nil {
		return nil, fmt.Errorf("exec command %q: %w", command, ctx.Err())
	}
	if readErr != nil {
		return nil, readErr
	}
	if waitErr != nil {
		return nil, fmt.Errorf("exec command %q: %w%s", command, waitErr, stderrSuffix(stderr))
	}
	return body, nil
}

func parseLocation(raw string) (string, []string, error) {
	parsed, scheme, err := location.Parse(raw)
	if err != nil {
		return "", nil, fmt.Errorf("parse exec location: %w", err)
	}
	if scheme != "exec" {
		return "", nil, fmt.Errorf("exec location scheme must be exec, got %q", scheme)
	}
	if err := location.RejectUserinfo(parsed); err != nil {
		return "", nil, fmt.Errorf("exec location %w", err)
	}
	if parsed.Host != "" {
		return "", nil, errors.New("exec command path must be absolute")
	}
	if parsed.Fragment != "" {
		return "", nil, errors.New("exec location fragment is not supported")
	}

	query := parsed.Query()
	for key := range query {
		if key != "arg" {
			return "", nil, fmt.Errorf("exec location query parameter %q is not supported", key)
		}
	}

	command := parsed.Path
	if !filepath.IsAbs(command) {
		return "", nil, fmt.Errorf("exec command path %q must be absolute", command)
	}
	return command, query["arg"], nil
}

func stderrSuffix(stderr *limitedBuffer) string {
	message := strings.TrimSpace(stderr.String())
	if message == "" {
		return ""
	}
	return ": " + message
}

// limitedBuffer keeps at most max bytes of stderr while always reporting the
// full write length, so a noisy command cannot block on a full pipe.
type limitedBuffer struct {
	bytes.Buffer
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	written := len(p)
	if b.Len() >= b.max {
		return written, nil
	}
	remaining := b.max - b.Len()
	if len(p) > remaining {
		p = p[:remaining]
	}
	_, err := b.Buffer.Write(p)
	return written, err
}
