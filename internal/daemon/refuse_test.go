// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/gardinerd/pqc-netgate/internal/control"
	"github.com/gardinerd/pqc-netgate/internal/policy"
)

// readingInterceptor is an interceptor that reads copies of the traffic.
type readingInterceptor struct {
	*stubInterceptor
}

func (readingInterceptor) CanRefuse() bool { return false }

func statusOf(t *testing.T, d *Daemon) map[string]any {
	t.Helper()
	resp := d.Handle(control.Request{Command: "status"})
	if !resp.OK {
		t.Fatal(resp.Error)
	}
	raw, _ := json.Marshal(resp.Data)
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestAnInterceptorThatReadsCopiesSaysNothingIsRefused(t *testing.T) {
	d := newDaemon(t, `mode = "enforce"`+"\n"+`[protocols.ssh]`+"\n"+`ports = [22]`+"\n"+`block = true`)
	d.opts.Interceptor = readingInterceptor{newStubInterceptor()}
	status := statusOf(t, d)
	why, _ := status["enforcement"].(string)
	if !strings.Contains(why, "no connection is refused") {
		t.Errorf("status does not say that nothing is refused: %v", status)
	}
	for _, line := range status["inspecting"].([]any) {
		if strings.Contains(line.(string), "can be refused") {
			t.Errorf("status says a connection can be refused: %q", line)
		}
	}
}

func TestAnInterceptorThatCanRefuseSaysNothingAboutIt(t *testing.T) {
	d := newDaemon(t, `mode = "enforce"`)
	if _, present := statusOf(t, d)["enforcement"]; present {
		t.Error("an interceptor that can refuse a connection raised a warning")
	}
	d.opts.Interceptor = nil
	if !d.canRefuse() {
		t.Error("a daemon with no interceptor claims it cannot refuse")
	}
}

func TestInspectionLinesFollowWhatCanBeRefused(t *testing.T) {
	p := &policy.Compiled{Mode: policy.ActionEnforce, Ports: []uint16{443}, Protocols: map[string]policy.Protocol{
		"ssh": {Ports: []uint16{22}, Block: true},
	}}
	want := []string{"TLS and QUIC on ports 443", "ssh on ports 22 (recorded, never refused)"}
	if got := describeInspectionFor(p, false); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q", got)
	}
}
