// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build e2e

package e2e

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/control"
	"github.com/gardinerd/pqc-netgate/internal/interceptor"
)

// The example policies for running next to an EDR agent are run through the
// daemon with a classical handshake, which an enforcing zone refuses. Each
// agent the example names has to get through, and a program that is not an
// agent has to be refused.
func TestEndToEndTheEDRExamplesProtectTheAgents(t *testing.T) {
	address, stop := server(t, false)
	defer stop()
	recorder, err := handshake(t, address, false)
	if err != nil {
		t.Fatalf("the handshake failed: %v", err)
	}
	hello := recorder.ClientHelloBytes()

	cases := map[string][]string{
		"edr-linux.toml": {
			"/opt/CrowdStrike/falcon-sensor",
			"/opt/microsoft/mdatp/sbin/wdavdaemon",
			"/opt/splunkforwarder/bin/splunkd",
		},
		"edr-windows.toml": {
			`C:\Program Files\CrowdStrike\CSFalconService.exe`,
			`C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe`,
			`C:\Program Files\SplunkUniversalForwarder\bin\splunkd.exe`,
		},
	}
	for file, agents := range cases {
		t.Run(file, func(t *testing.T) {
			example, err := os.ReadFile(filepath.Join("..", "examples", file))
			if err != nil {
				t.Fatal(err)
			}
			// Everything the example does not name is held to post-quantum
			// key exchange, which is the setting that could cut an agent off.
			_, syn, controlPath := startDaemon(t, string(example)+`
[[zones]]
name = "everything-else"
action = "enforce"
cidrs = ["0.0.0.0/0"]
`)
			programs := append(append([]string{}, agents...), "/usr/bin/curl")
			ports := map[uint16]string{}
			for i, program := range programs {
				port := uint16(45000 + i)
				ports[port] = program
				syn.Push(interceptor.Packet{
					Direction: interceptor.Outbound,
					SrcIP:     netipMust("127.0.0.1"),
					SrcPort:   port,
					DstIP:     netipMust("127.0.0.1"),
					DstPort:   443,
					Payload:   hello,
					Process:   program,
				})
			}
			waitFor(t, 3*time.Second, func() bool {
				return len(syn.Verdicts()) >= len(programs)
			}, "every handshake should have been judged")

			for _, record := range syn.Verdicts() {
				program := ports[record.Packet.SrcPort]
				refused := record.Verdict == interceptor.VerdictDrop
				if program == "/usr/bin/curl" && !refused {
					t.Errorf("%s: a program that is not an agent was not refused", program)
				}
				if program != "/usr/bin/curl" && refused {
					t.Errorf("%s: an agent was refused", program)
				}
			}
			resp, err := control.Call(controlPath, control.Request{Command: "stats"})
			if err != nil {
				t.Fatal(err)
			}
			stats := resp.Data.(map[string]any)
			if blocked := stats["flows_blocked"].(float64); blocked != 1 {
				t.Errorf("flows_blocked = %v, want 1 (only the program that is not an agent)", blocked)
			}
		})
	}
}
