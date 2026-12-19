// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/ratchet"
)

// A daemon that is killed gets no chance to save, so a pin has to be on disk
// shortly after it is made.
func TestANewPinIsSavedWithoutWaitingForShutdown(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ratchet.json")
	store, err := ratchet.NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	d := &Daemon{ratchet: store}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		d.savePinsPeriodically(ctx, make(chan struct{}))
	}()
	defer wg.Wait()
	defer cancel()

	// The second pin lands in the pause after the first save.
	for _, name := range []string{"first.example", "second.example"} {
		store.Pin(name, "192.0.2.1", 0x11ec, "X25519MLKEM768")
		deadline := time.Now().Add(5 * time.Second)
		for {
			saved, err := ratchet.NewStore(path)
			if err == nil {
				if _, ok := saved.Lookup(name, "192.0.2.1"); ok {
					break
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s was pinned five seconds ago and is not on disk", name)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
}
