// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build windows

package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc"
)

func TestTheServiceReportsThatItIsRunning(t *testing.T) {
	s := &service{run: func(ctx context.Context) error {
		<-ctx.Done()
		return nil
	}}

	requests := make(chan svc.ChangeRequest)
	status := make(chan svc.Status, 4)
	done := make(chan uint32, 1)

	go func() {
		_, code := s.Execute(nil, requests, status)
		done <- code
	}()

	// The service says it is starting, and then that it is running.
	first := <-status
	if first.State != svc.StartPending {
		t.Errorf("the first state is %v, want %v", first.State, svc.StartPending)
	}
	second := <-status
	if second.State != svc.Running {
		t.Errorf("the second state is %v, want %v", second.State, svc.Running)
	}
	if second.Accepts&svc.AcceptStop == 0 {
		t.Error("the service does not accept a stop request")
	}

	// A stop request ends the service.
	requests <- svc.ChangeRequest{Cmd: svc.Stop}
	select {
	case code := <-done:
		if code != 0 {
			t.Errorf("the service exited with %d, want 0", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the service did not stop")
	}
}

func TestTheServiceReportsAFailure(t *testing.T) {
	s := &service{run: func(ctx context.Context) error {
		return errors.New("the daemon could not start")
	}}

	requests := make(chan svc.ChangeRequest)
	status := make(chan svc.Status, 4)
	done := make(chan uint32, 1)

	go func() {
		_, code := s.Execute(nil, requests, status)
		done <- code
	}()

	<-status
	<-status
	select {
	case code := <-done:
		if code == 0 {
			t.Error("the service exited without an error, want a failure")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the service did not stop")
	}
}
