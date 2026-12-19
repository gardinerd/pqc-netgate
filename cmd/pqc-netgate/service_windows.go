// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build windows

package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/windows/svc"
)

// service is the handler the Windows service control manager talks to.
//
// The service control manager starts the daemon and expects it to report
// what it is doing. A daemon that does not answer is taken to have failed, so
// the daemon answers, and turns a stop request into the same clean shutdown
// it performs on a signal elsewhere.
type service struct {
	// run is the work the service does. It returns when the daemon should
	// stop.
	run func(context.Context) error
}

// Execute runs the service until it is asked to stop.
func (s *service) Execute(args []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	status <- svc.Status{State: svc.StartPending, Accepts: accepted}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- s.run(ctx)
	}()

	status <- svc.Status{State: svc.Running, Accepts: accepted}
	for {
		select {
		case request := <-requests:
			switch request.Cmd {
			case svc.Interrogate:
				status <- request.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, Accepts: accepted}
				cancel()
				// The daemon is given a moment to write its state and close
				// its files before the service is reported as stopped.
				select {
				case err := <-done:
					return false, uint32(exitCodeOf(err))
				case <-time.After(30 * time.Second):
					return false, 1
				}
			}
		case err := <-done:
			if err != nil {
				fmt.Fprintln(os.Stderr, "pqc-netgate:", err)
				return false, 1
			}
			return false, 0
		}
	}
}

// runAsService runs the daemon under the service control manager when the
// process was started as a service, and in the foreground otherwise.
//
// The daemon is the same program either way. What changes is who tells it to
// stop: the service control manager when it runs as a service, and a signal
// when it runs in a terminal.
func runAsService(run func(context.Context) error) error {
	isService, err := svc.IsWindowsService()
	if err != nil || !isService {
		return runWithSignal(run)
	}
	return svc.Run(serviceName, &service{run: run})
}
