// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package sandbox

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
)

// statusField returns the value of a line of /proc/<pid>/status.
func statusField(t *testing.T, pid int, name string) string {
	t.Helper()
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		t.Fatalf("the child's status could not be read: %v", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if rest, ok := strings.CutPrefix(line, name+":"); ok {
			return strings.TrimSpace(rest)
		}
	}
	t.Fatalf("the child's status has no %s line", name)
	return ""
}

// TestTheChildHoldsNoPrivileges checks what the daemon relies on when it
// hands the child bytes chosen by a remote server: the child holds no
// capabilities, cannot gain any, and runs under the system call filter.
func TestTheChildHoldsNoPrivileges(t *testing.T) {
	p := startParser(t)
	pid := p.PID()
	if pid == 0 {
		t.Fatal("the parser has no child")
	}
	if got := statusField(t, pid, "CapEff"); strings.Trim(got, "0") != "" {
		t.Errorf("the child holds the capabilities %s", got)
	}
	if got := statusField(t, pid, "CapPrm"); strings.Trim(got, "0") != "" {
		t.Errorf("the child could raise the capabilities %s", got)
	}
	if got := statusField(t, pid, "NoNewPrivs"); got != "1" {
		t.Errorf("NoNewPrivs is %s, so the child could gain privileges by running a program", got)
	}
	if got := statusField(t, pid, "Seccomp"); got != "2" {
		t.Errorf("Seccomp is %s, so the child is not under a filter", got)
	}
}

// percentiles measures n parses and returns the median and the 99th
// percentile.
func percentiles(t testing.TB, p *Parser, record []byte, n int) (p50, p99 time.Duration) {
	t.Helper()
	times := make([]time.Duration, n)
	var ch tlsinspect.ClientHello
	for i := range times {
		start := time.Now()
		if err := p.ClientHello(record, &ch); err != nil {
			t.Fatalf("a parse failed: %v", err)
		}
		times[i] = time.Since(start)
	}
	sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
	return times[n/2], times[n*99/100]
}

// TestTheRoundTripHasHeadroom guards against a change that makes the child
// slow enough to matter. The ceilings are far above the design budget of 250
// microseconds at the median and one millisecond at the 99th percentile, so a
// busy machine does not fail it, and far below the 200 millisecond deadline
// after which a parse is abandoned and the connection let through. Set
// SANDBOX_LATENCY_STRICT=1 to hold the run to the design budget.
func TestTheRoundTripHasHeadroom(t *testing.T) {
	p := startParser(t)
	p50, p99 := percentiles(t, p, realClientHello(t), 2000)
	t.Logf("sandboxed round trip: p50 %v, p99 %v", p50, p99)
	limit50, limit99 := 5*time.Millisecond, 20*time.Millisecond
	if os.Getenv("SANDBOX_LATENCY_STRICT") != "" {
		limit50, limit99 = 250*time.Microsecond, time.Millisecond
	}
	if p50 > limit50 {
		t.Errorf("the median round trip is %v, over %v", p50, limit50)
	}
	if p99 > limit99 {
		t.Errorf("the 99th percentile round trip is %v, over %v", p99, limit99)
	}
}

// BenchmarkParserRoundTrip measures one parse through the child.
func BenchmarkParserRoundTrip(b *testing.B) {
	p := startParser(b)
	record := realClientHello(b)
	var ch tlsinspect.ClientHello
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := p.ClientHello(record, &ch); err != nil {
			b.Fatal(err)
		}
	}
}

// TestAFloodOfRequestsIsAnswered sends many requests from many goroutines at
// once. Each must get the right answer, because a mixed-up answer would
// attribute one connection's server name to another.
func TestAFloodOfRequestsIsAnswered(t *testing.T) {
	p := startParser(t)
	record := realClientHello(t)
	const workers, each = 16, 100
	var wg sync.WaitGroup
	failures := make(chan string, workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var ch tlsinspect.ClientHello
			for i := 0; i < each; i++ {
				ch = tlsinspect.ClientHello{}
				if err := p.ClientHello(record, &ch); err != nil {
					failures <- fmt.Sprintf("a parse failed: %v", err)
					return
				}
				if ch.Name() != "sandbox.example" {
					failures <- fmt.Sprintf("the server name was %q", ch.Name())
					return
				}
			}
		}()
	}
	wg.Wait()
	close(failures)
	for f := range failures {
		t.Error(f)
	}
}
