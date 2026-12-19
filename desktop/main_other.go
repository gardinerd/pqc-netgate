// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build !windows

package main

import "fmt"

func main() {
	fmt.Println("pqc-netgate-tray runs on Windows. On other systems, use: pqc-netgate dashboard")
}
