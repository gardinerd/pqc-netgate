// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package windows

import (
	"strings"
	"testing"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
)

func TestSetPortsChangesTheFilters(t *testing.T) {
	i := New(Options{})
	if err := i.SetPorts(interceptor.Ports{TLS: []uint16{853}, Protocols: map[string][]uint16{"ssh": {22}}}); err != nil {
		t.Fatal(err)
	}
	got := i.filters()
	for _, want := range []string{"tcp.DstPort == 22", "tcp.DstPort == 853"} {
		if !strings.Contains(got[0], want) {
			t.Errorf("the outbound filter %q does not contain %q", got[0], want)
		}
	}
	if strings.Contains(got[0], "443") {
		t.Errorf("the outbound filter %q still inspects 443", got[0])
	}
}
