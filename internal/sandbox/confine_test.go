// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package sandbox

import (
	"bytes"
	"errors"
	"testing"
)

func TestServeConfinesItselfBeforeItReadsAnything(t *testing.T) {
	before := confine
	defer func() { confine = before }()

	confine = func() error { return errors.New("no seccomp") }
	in := bytes.NewReader([]byte("untouched"))
	if err := Serve(in, &bytes.Buffer{}); err == nil {
		t.Fatal("the parser served without a sandbox")
	}
	if in.Len() != len("untouched") {
		t.Fatal("input was read before the sandbox was in place")
	}

	confined := false
	confine = func() error { confined = true; return nil }
	_ = Serve(bytes.NewReader(nil), &bytes.Buffer{})
	if !confined {
		t.Fatal("the sandbox was not applied")
	}
}
