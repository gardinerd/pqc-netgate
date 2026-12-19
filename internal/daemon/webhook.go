// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"sync"
	"time"
)

// WebhookCommand is the hidden subcommand that delivers webhook alerts. The
// daemon runs it as a separate process without privileges, so that nothing
// which talks to the network runs as root.
const WebhookCommand = "webhook-sender"

// webhook is the daemon's end of the sender process.
type webhook struct {
	mu     sync.Mutex
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	exited chan struct{}
}

// senderCommand builds the command for the sender process. Tests replace it.
var senderCommand = func() (*exec.Cmd, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(self, WebhookCommand) // #nosec G204 -- the program is this daemon, re-run with a fixed argument
	cmd.Env = []string{}
	if err := dropPrivileges(cmd); err != nil {
		return nil, err
	}
	return cmd, nil
}

func startWebhook(url string) (*webhook, error) {
	cmd, err := senderCommand()
	if err != nil {
		return nil, err
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("the sender process could not be started: %w", err)
	}
	w := &webhook{cmd: cmd, stdin: stdin, exited: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		close(w.exited)
	}()
	// The address may contain a token, so it is given on standard input and
	// not as an argument, which other users could read from the process list.
	if _, err := fmt.Fprintln(stdin, url); err != nil {
		w.close()
		return nil, err
	}
	return w, nil
}

// webhookBody is the JSON document that is posted.
type webhookBody struct {
	Alert string `json:"alert"`
	Text  string `json:"text"`
	Event any    `json:"event"`
}

func (w *webhook) send(a alert) error {
	line, err := json.Marshal(webhookBody{Alert: a.kind, Text: "pqc-netgate " + summaryLine(a.event, a.kind), Event: a.event})
	if err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stdin == nil {
		return errors.New("the sender process has stopped")
	}
	if f, ok := w.stdin.(*os.File); ok {
		f.SetWriteDeadline(time.Now().Add(time.Second))
	}
	_, err = w.stdin.Write(append(line, '\n'))
	return err
}

func (w *webhook) close() {
	w.mu.Lock()
	if w.stdin != nil {
		w.stdin.Close()
		w.stdin = nil
	}
	w.mu.Unlock()
	select {
	case <-w.exited:
	case <-time.After(2 * time.Second):
		_ = w.cmd.Process.Kill()
		<-w.exited
	}
}

// RunWebhookSender is the body of the sender process. The first line of input
// is the address to post to, and every line after it is one alert.
func RunWebhookSender(in io.Reader, errs io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	if !scanner.Scan() {
		return errors.New("no address was given")
	}
	url := scanner.Text()
	client := &http.Client{
		Timeout: 10 * time.Second,
		// A redirect could send the alert somewhere the administrator did
		// not name.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	for scanner.Scan() {
		resp, err := client.Post(url, "application/json", bytes.NewReader(scanner.Bytes()))
		if err != nil {
			// The error text of the client contains the address.
			_, _ = fmt.Fprintln(errs, "an alert could not be delivered to the webhook")
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
		resp.Body.Close()
	}
	return scanner.Err()
}
