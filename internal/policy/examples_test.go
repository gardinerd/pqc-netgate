// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTheExamplePoliciesCompile(t *testing.T) {
	files, err := filepath.Glob("../../examples/*.toml")
	if err != nil || len(files) == 0 {
		t.Fatalf("no example policies found: %v", err)
	}
	for _, file := range files {
		if _, err := Compile(file); err != nil {
			t.Errorf("%s: %v", file, err)
		}
	}
}

func TestTheEDRExamplesNeverRefuseTheAgents(t *testing.T) {
	cases := map[string][]string{
		"edr-linux.toml": {
			"/opt/CrowdStrike/falcon-sensor",
			"/opt/sentinelone/bin/sentinelone-agent",
			"/opt/microsoft/mdatp/sbin/wdavdaemon",
			"/opt/traps/bin/pmd",
			"/opt/splunkforwarder/bin/splunkd",
			"/opt/elastic/endpoint/elastic-endpoint",
			"/var/ossec/bin/wazuh-agentd",
		},
		"edr-windows.toml": {
			`C:\Program Files\CrowdStrike\CSFalconService.exe`,
			`C:\Program Files\SentinelOne\Agent\SentinelAgent.exe`,
			`C:\Program Files\Windows Defender\MpCmdRun.exe`,
			`C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe`,
			`C:\Program Files\Windows Defender Advanced Threat Protection\MsSense.exe`,
			`C:\Program Files\Palo Alto Networks\Traps\cyserver.exe`,
			`C:\Program Files\SplunkUniversalForwarder\bin\splunkd.exe`,
			`C:\Program Files\Elastic\Endpoint\elastic-endpoint.exe`,
			`C:\Program Files (x86)\ossec-agent\wazuh-agent.exe`,
		},
	}
	for file, programs := range cases {
		compiled, err := Compile(filepath.Join("../../examples", file))
		if err != nil {
			t.Fatal(err)
		}
		for _, program := range programs {
			action, zone := compiled.DecideWithScore(Flow{Process: program}, 0)
			if action != ActionAudit || zone != "security-agents" {
				t.Errorf("%s: %s got %s in zone %q, want audit in security-agents", file, program, action, zone)
			}
		}
		if action, _ := compiled.DecideWithScore(Flow{Process: "/usr/bin/curl"}, 0); action != ActionRatchet {
			t.Errorf("%s: a program that is not an agent got %s, want ratchet", file, action)
		}
	}
}

// TestThePackagesCarryTheExamples checks that every example policy is listed
// in the Linux package definition and the Windows installer, and that the
// release archives include the folder.
func TestThePackagesCarryTheExamples(t *testing.T) {
	files, err := filepath.Glob("../../examples/*.toml")
	if err != nil || len(files) == 0 {
		t.Fatalf("no example policies found: %v", err)
	}
	read := func(path string) string {
		data, err := os.ReadFile(filepath.Join("../..", path))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	nfpm := read("packaging/linux/nfpm.yaml")
	wix := read("packaging/windows/wix/Package.wxs")
	for _, file := range files {
		name := filepath.Base(file)
		if !strings.Contains(nfpm, "src: ./examples/"+name) || !strings.Contains(nfpm, "dst: /usr/share/pqc-netgate/examples/"+name) {
			t.Errorf("the Linux packages do not install %s", name)
		}
		if !strings.Contains(wix, `\examples\`+name) {
			t.Errorf("the Windows installer does not install %s", name)
		}
	}
	releases := read(".github/workflows/releases.yml")
	if strings.Count(releases, "cp -r examples ") < 2 {
		t.Error("the Linux tarball and the Windows archive do not include the examples folder")
	}
	if !strings.Contains(releases, "LICENSE README.md examples") {
		t.Error("the Linux tarball does not list the examples folder")
	}
}
