// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package policy

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func TestAnEnforceZoneByAddressCanFailClosed(t *testing.T) {
	compiled := compileConfig(t, `
mode = "audit"

[[zones]]
name = "vault"
action = "enforce"
cidrs = ["10.1.0.0/16", "192.0.2.7/32"]
on_failure = "block"

[[zones]]
name = "everything-else"
action = "ratchet"
sni = ["*.example"]
`)
	got := compiled.FailClosedPrefixes()
	if len(got) != 2 || got[0] != netip.MustParsePrefix("10.1.0.0/16") || got[1] != netip.MustParsePrefix("192.0.2.7/32") {
		t.Fatalf("the fail-closed ranges are %v", got)
	}
	if !compiled.FailsClosedFor(netip.MustParseAddr("10.1.4.4")) {
		t.Error("an address in the zone does not fail closed")
	}
	if !compiled.FailsClosedFor(netip.MustParseAddr("::ffff:192.0.2.7")) {
		t.Error("an IPv4 address written in the mapped form does not fail closed")
	}
	if compiled.FailsClosedFor(netip.MustParseAddr("10.2.0.1")) {
		t.Error("an address outside the zone fails closed")
	}
	if !compiled.Zones[0].FailClosed || compiled.Zones[1].FailClosed {
		t.Error("only the first zone asked to fail closed")
	}
	if !strings.Contains(compiled.Describe(), "on_failure=block") {
		t.Errorf("the description does not say the zone fails closed: %s", compiled.Describe())
	}
}

func TestEveryZoneFailsOpenUnlessItSaysOtherwise(t *testing.T) {
	for _, line := range []string{"", `on_failure = "allow"`, `on_failure = "ALLOW"`} {
		compiled := compileConfig(t, fmt.Sprintf(`
[[zones]]
name = "vault"
action = "enforce"
cidrs = ["10.1.0.0/16"]
%s
`, line))
		if len(compiled.FailClosedPrefixes()) != 0 {
			t.Errorf("%q: the zone fails closed", line)
		}
	}
}

func TestAZoneThatCannotFailClosedIsRefused(t *testing.T) {
	cases := map[string]struct{ body, want string }{
		"a zone that only audits": {
			`action = "audit"
cidrs = ["10.1.0.0/16"]`, "needs the action enforce or ratchet"},
		"a zone that ratchets and matches a name": {
			`action = "ratchet"
sni = ["vault.internal"]`, "cidrs alone"},
		"a zone that ratchets and waits for a score": {
			`action = "ratchet"
cidrs = ["10.1.0.0/16"]
[zones.scorethreshold]
ratchet = 50`, "score thresholds"},
		"a zone that matches a name": {
			`action = "enforce"
sni = ["vault.internal"]`, "cidrs alone"},
		"a zone that matches an address and a name": {
			`action = "enforce"
cidrs = ["10.1.0.0/16"]
sni = ["vault.internal"]`, "cidrs alone"},
		"a zone that matches a program": {
			`action = "enforce"
cidrs = ["10.1.0.0/16"]
process = ["/usr/bin/curl"]`, "cidrs alone"},
		"a zone that waits for a score": {
			`action = "enforce"
cidrs = ["10.1.0.0/16"]
[zones.scorethreshold]
enforce = 50`, "score thresholds"},
	}
	for name, c := range cases {
		_, err := CompileBytes([]byte(fmt.Sprintf("[[zones]]\nname = \"z\"\non_failure = \"block\"\n%s\n", c.body)), "test")
		if err == nil {
			t.Errorf("%s: the policy was accepted", name)
			continue
		}
		if !strings.Contains(err.Error(), `zone "z"`) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: the message is %q, want it to name the zone and say %q", name, err, c.want)
		}
	}
}

func TestAnUnknownFailureActionIsRefused(t *testing.T) {
	_, err := CompileBytes([]byte("[[zones]]\nname = \"z\"\naction = \"enforce\"\ncidrs = [\"10.0.0.0/8\"]\non_failure = \"deny\"\n"), "test")
	if err == nil || !strings.Contains(err.Error(), "expected allow or block") {
		t.Fatalf("the error is %v", err)
	}
}

func TestTheNumberOfFailClosedRangesIsLimited(t *testing.T) {
	var cidrs []string
	for i := 0; i <= MaxFailClosedPrefixes; i++ {
		cidrs = append(cidrs, fmt.Sprintf("%q", fmt.Sprintf("10.%d.0.0/16", i)))
	}
	body := fmt.Sprintf("[[zones]]\nname = \"z\"\naction = \"enforce\"\non_failure = \"block\"\ncidrs = [%s]\n", strings.Join(cidrs, ", "))
	if _, err := CompileBytes([]byte(body), "test"); err == nil || !strings.Contains(err.Error(), "the limit is 32") {
		t.Fatalf("the error is %v", err)
	}
	body = fmt.Sprintf("[[zones]]\nname = \"z\"\naction = \"enforce\"\non_failure = \"block\"\ncidrs = [%s]\n", strings.Join(cidrs[:MaxFailClosedPrefixes], ", "))
	if _, err := CompileBytes([]byte(body), "test"); err != nil {
		t.Fatalf("the limit itself was refused: %v", err)
	}
}

func TestARatchetZoneByAddressFailsClosedForTheAddressesThatHaveAPin(t *testing.T) {
	compiled := compileConfig(t, `
mode = "audit"

[[zones]]
name = "vault"
action = "enforce"
cidrs = ["10.1.0.0/16"]
on_failure = "block"

[[zones]]
name = "partners"
action = "ratchet"
cidrs = ["203.0.113.0/24"]
on_failure = "block"
`)
	if got := compiled.FailClosedPrefixes(); len(got) != 1 || got[0] != netip.MustParsePrefix("10.1.0.0/16") {
		t.Errorf("the ranges that fail closed are %v, want the enforce zone's only", got)
	}
	if got := compiled.FailClosedPinnedPrefixes(); len(got) != 1 || got[0] != netip.MustParsePrefix("203.0.113.0/24") {
		t.Errorf("the ranges that fail closed when pinned are %v, want the ratchet zone's", got)
	}
	inside := netip.MustParseAddr("203.0.113.9")
	if compiled.FailsClosedFor(inside) {
		t.Error("an address of the ratchet zone fails closed whether or not it has a pin")
	}
	if name, ok := compiled.FailClosedPinnedZone(inside); !ok || name != "partners" {
		t.Errorf("the pinned zone of %v is %q, %v", inside, name, ok)
	}
	if _, ok := compiled.FailClosedPinnedZone(netip.MustParseAddr("10.1.0.1")); ok {
		t.Error("an address of the enforce zone is treated as one that fails closed when pinned")
	}
	var warned bool
	for _, w := range compiled.Warnings() {
		warned = warned || strings.Contains(w, `"partners"`) && strings.Contains(w, "has a pin")
	}
	if !warned {
		t.Errorf("no warning says that the ratchet zone holds the pinned addresses: %v", compiled.Warnings())
	}
}

func TestBothKindsOfStrictZoneShareTheRangeLimit(t *testing.T) {
	var enforce, ratchet []string
	for i := 0; i < MaxFailClosedPrefixes; i++ {
		enforce = append(enforce, fmt.Sprintf("%q", fmt.Sprintf("10.%d.0.0/16", i)))
	}
	ratchet = append(ratchet, `"192.0.2.0/24"`)
	body := fmt.Sprintf("[[zones]]\nname = \"a\"\naction = \"enforce\"\non_failure = \"block\"\ncidrs = [%s]\n[[zones]]\nname = \"b\"\naction = \"ratchet\"\non_failure = \"block\"\ncidrs = [%s]\n", strings.Join(enforce, ", "), strings.Join(ratchet, ", "))
	if _, err := CompileBytes([]byte(body), "test"); err == nil || !strings.Contains(err.Error(), "the limit is 32") {
		t.Fatalf("the error is %v", err)
	}
}
