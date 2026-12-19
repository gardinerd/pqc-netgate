// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build windows

package windows

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestTheLibrarySitsBesideTheProgram(t *testing.T) {
	path, err := libraryPath()
	if err != nil {
		if runtime.GOARCH != "amd64" && runtime.GOARCH != "386" {
			// The driver is not published for this architecture, and the
			// daemon says so rather than failing at the first packet.
			return
		}
		t.Fatalf("libraryPath returned %v", err)
	}
	if !strings.HasSuffix(path, libraryFileName) {
		t.Errorf("the library path is %q, want it to end with %q", path, libraryFileName)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("the path of the test binary cannot be found: %v", err)
	}
	if filepath.Dir(path) != filepath.Dir(exe) {
		t.Errorf("the library is in %q, want it beside the program in %q", filepath.Dir(path), filepath.Dir(exe))
	}
}

func TestTheLibraryIsNotFoundWhenItIsNotBesideTheProgram(t *testing.T) {
	// The library is not installed beside the test binary, so opening it
	// fails. The daemon reports that rather than running without an
	// interceptor.
	_, err := load()
	if err == nil {
		t.Skip("the WinDivert library is installed beside the test binary")
	}
	if !strings.Contains(err.Error(), "WinDivert") {
		t.Errorf("the error is %q, want it to name the WinDivert library", err)
	}
}

func TestTheHandleRefusesToWorkWhenItIsNotOpen(t *testing.T) {
	h := handle{}
	if err := h.setParam(paramQueueLength, 4096); err == nil {
		t.Error("the queue was set on a handle that is not open")
	}
	if _, err := h.recv(); err == nil {
		t.Error("a packet was read from a handle that is not open")
	}
	// Stopping and releasing a handle that is not open is harmless, because
	// there is nothing to stop and nothing to release.
	h.shutdown()
	h.close()
}

// TestTheAttachReportsAMissingLibrary checks that the daemon is told the
// driver is not there rather than running without an interceptor.
func TestTheAttachReportsAMissingLibrary(t *testing.T) {
	i := New(Options{})
	err := i.Attach(context.Background())
	if err == nil {
		t.Skip("the WinDivert library is installed beside the test binary")
	}
	if !strings.Contains(err.Error(), "WinDivert") {
		t.Errorf("the error is %q, want it to name the WinDivert library", err)
	}
}
