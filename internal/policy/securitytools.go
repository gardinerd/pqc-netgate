// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package policy

import (
	"fmt"
	"strings"
)

// securityTool is a security product whose agent has to reach the network to
// do its job. A policy that refuses its connections turns it off without
// touching it.
//
// The list is used to warn the operator and to label events. It is never
// used to allow a connection: a server name is chosen by the client, so an
// exemption by name would be a way past enforcement.
type securityTool struct {
	name    string
	domains []string
	paths   []string
}

var securityTools = []securityTool{
	{"CrowdStrike Falcon", []string{"cloudsink.net", "crowdstrike.com"},
		[]string{"/opt/crowdstrike/", `c:\program files\crowdstrike\`}},
	{"Microsoft Defender", []string{"endpoint.security.microsoft.com", "wdcp.microsoft.com", "wd.microsoft.com"},
		[]string{"/opt/microsoft/mdatp/", `c:\program files\windows defender\`, `c:\program files\windows defender advanced threat protection\`, `c:\programdata\microsoft\windows defender\`}},
	{"SentinelOne", []string{"sentinelone.net"},
		[]string{"/opt/sentinelone/", `c:\program files\sentinelone\`}},
	{"Palo Alto Cortex XDR", []string{"xdr.paloaltonetworks.com", "traps.paloaltonetworks.com"},
		[]string{"/opt/traps/", `c:\program files\palo alto networks\traps\`}},
	{"Elastic Defend", nil,
		[]string{"/opt/elastic/endpoint/", `c:\program files\elastic\endpoint\`}},
	{"Wazuh", nil,
		[]string{"/var/ossec/", `c:\program files (x86)\ossec-agent\`}},
	{"Sophos", []string{"sophos.com", "sophosupd.com"},
		[]string{"/opt/sophos-spl/", `c:\program files\sophos\`, `c:\program files (x86)\sophos\`}},
	{"VMware Carbon Black", []string{"conferdeploy.net"},
		[]string{"/opt/carbonblack/", `c:\program files\confer\`}},
	{"Cybereason", []string{"cybereason.net"},
		[]string{"/opt/cybereason/", `c:\program files\cybereason activeprobe\`}},
	{"ESET", []string{"eset.com"},
		[]string{"/opt/eset/", `c:\program files\eset\`}},
}

func inDomain(name, domain string) bool {
	return name == domain || strings.HasSuffix(name, "."+domain)
}

// SecurityTool names the known security product a connection belongs to, going
// by the server name it asked for and the program that opened it. It returns
// an empty string when neither is recognised.
func SecurityTool(sni, process string) string {
	sni = strings.TrimSuffix(strings.ToLower(sni), ".")
	process = strings.ToLower(process)
	for _, tool := range securityTools {
		for _, domain := range tool.domains {
			if sni != "" && inDomain(sni, domain) {
				return tool.name
			}
		}
		for _, path := range tool.paths {
			if process != "" && strings.HasPrefix(process, path) {
				return tool.name
			}
		}
	}
	return ""
}

// affects says whether a zone could match traffic of the given product. It
// leans towards yes, because the answer only decides whether to warn.
func (z *Zone) affects(tool securityTool) bool {
	for _, pattern := range z.SNI {
		core := strings.TrimLeft(strings.ToLower(pattern), "*.")
		for _, domain := range tool.domains {
			if inDomain(core, domain) || matchGlob(pattern, domain) || matchGlob(pattern, "agent."+domain) {
				return true
			}
		}
	}
	for _, prefix := range z.Process {
		prefix = strings.ToLower(prefix)
		for _, path := range tool.paths {
			if strings.HasPrefix(path, prefix) || strings.HasPrefix(prefix, path) {
				return true
			}
		}
	}
	return false
}

// Addresses lists the zone's address ranges, for a message.
func (z *Zone) Addresses() string {
	parts := make([]string, 0, len(z.Prefixes))
	for _, p := range z.Prefixes {
		parts = append(parts, p.String())
	}
	return strings.Join(parts, ", ")
}

// Warnings describes the ways this policy could stop security software on the
// host from reaching the network. A policy with warnings is still valid.
func (c *Compiled) Warnings() []string {
	var out []string
	if c.Mode == ActionEnforce {
		out = append(out, "the global mode is enforce: every program that does not use post-quantum key exchange is refused, which today includes most EDR and antivirus agents")
	}
	for i := range c.Zones {
		z := &c.Zones[i]
		if z.FailsClosedWhenPinned() {
			out = append(out, fmt.Sprintf("zone %q refuses a connection the daemon cannot judge, to an address that has a pin: if the daemon stops, crashes or is killed, connections to the pinned addresses in %s do not complete until a daemon runs again", z.Name, z.Addresses()))
		}
		if z.Action != ActionEnforce {
			continue
		}
		if z.FailClosed {
			out = append(out, fmt.Sprintf("zone %q refuses a connection the daemon cannot judge: if the daemon stops, crashes or is killed, connections to %s do not complete until a daemon runs again", z.Name, z.Addresses()))
		}
		for _, prefix := range z.Prefixes {
			if prefix.Bits() == 0 {
				out = append(out, fmt.Sprintf("zone %q enforces on %s, which is every address: security agents that do not use post-quantum key exchange will be cut off", z.Name, prefix))
			}
		}
		var names []string
		for _, tool := range securityTools {
			if z.affects(tool) {
				names = append(names, tool.name)
			}
		}
		if len(names) > 0 {
			out = append(out, fmt.Sprintf("zone %q enforces on traffic used by %s: if the agent does not use post-quantum key exchange, this policy will cut it off", z.Name, strings.Join(names, ", ")))
		}
	}
	return out
}
