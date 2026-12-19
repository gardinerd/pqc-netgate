// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
// The parts of the tray app that do not need Windows, so they can be tested
// anywhere.
package main

import (
	"encoding/json"
	"regexp"
)

// safeHost is what a server name or address may consist of to be put into a
// link. Anything else is left out of the link altogether.
var safeHost = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,253}$`)

func whyURL(base, host string) string {
	if !safeHost.MatchString(host) {
		return base
	}
	return base + "&why=" + host
}

func refusals(data any) (hosts []string, cursor uint64, err error) {
	encoded, err := json.Marshal(data)
	if err != nil {
		return nil, 0, err
	}
	var page struct {
		Cursor uint64 `json:"cursor"`
		Events []struct {
			SNI       string `json:"sni"`
			Direction string `json:"direction"`
			SrcIP     string `json:"src_ip"`
			DstIP     string `json:"dst_ip"`
			Verdict   string `json:"verdict"`
		} `json:"events"`
	}
	if err := json.Unmarshal(encoded, &page); err != nil {
		return nil, 0, err
	}
	for _, e := range page.Events {
		if e.Verdict != "drop" {
			continue
		}
		host := e.SNI
		if host == "" {
			host = e.DstIP
			if e.Direction == "inbound" {
				host = e.SrcIP
			}
		}
		hosts = append(hosts, host)
	}
	return hosts, page.Cursor, nil
}
