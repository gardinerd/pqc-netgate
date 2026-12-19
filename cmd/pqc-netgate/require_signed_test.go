// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urfave/cli/v2"
)

func TestRequireSignedRules(t *testing.T) {
	const overlayText = `[[rules]]
id = 200100
phase = "client_hello"
description = "A rule of the operator's own"
severity = "low"
score = 5

[rules.action]
action = "audit"
message = "Seen"

[[rules.match]]
cipher_suite = { is_weak = true }
`
	const exclusionsText = `[[exclusions]]
id = 200100
reason = "too noisy"
owner = "platform"
review_by = "2099-01-01"
`
	type host struct {
		dir, overlay, exclusions, lock, keys string
		sign                                 func(path string)
	}
	setup := func(t *testing.T) *host {
		dir := t.TempDir()
		h := &host{dir: dir, overlay: filepath.Join(dir, "local.toml"), exclusions: filepath.Join(dir, "exclusions.toml"),
			lock: filepath.Join("..", "..", ".rules.lock"), keys: filepath.Join(dir, "trusted-keys.toml")}
		write := func(path, body string) {
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		write(h.overlay, overlayText)
		write(h.exclusions, exclusionsText)
		seed := make([]byte, ed25519.SeedSize)
		private := ed25519.NewKeyFromSeed(seed)
		keyFile := filepath.Join(dir, "rules.key")
		write(keyFile, base64.StdEncoding.EncodeToString(seed))
		write(h.keys, fmt.Sprintf("[[keys]]\nname = \"platform\"\npublic_key = %q\nowner = \"platform\"\n",
			base64.StdEncoding.EncodeToString(private.Public().(ed25519.PublicKey))))
		h.sign = func(path string) {
			t.Helper()
			var err error
			captureOutput(t, func() {
				_, err = runCLI(t, "rules", "sign", "--file", path, "--key", keyFile, "--name", "platform")
			})
			if err != nil {
				t.Fatalf("signing %s: %v", path, err)
			}
		}
		return h
	}
	load := func(t *testing.T, h *host, required bool, rulesDir, overlay, exclusions string) (string, error) {
		t.Helper()
		set := flag.NewFlagSet("daemon", flag.ContinueOnError)
		set.Bool("require-signed-rules", required, "")
		set.String("rules", rulesDir, "")
		set.String("rules-lock", h.lock, "")
		set.String("rules-overlay", overlay, "")
		set.String("rules-exclusions", exclusions, "")
		set.String("rules-trusted-keys", h.keys, "")
		_, status, err := loadDaemonRules(cli.NewContext(cli.NewApp(), set, nil))
		return status, err
	}
	shipped := filepath.Join("..", "..", "rules")
	refused := func(t *testing.T, err error, because string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), because) {
			t.Fatalf("err = %v, want a refusal mentioning %q", err, because)
		}
	}

	t.Run("an unsigned overlay loads when signatures are not required", func(t *testing.T) {
		h := setup(t)
		status, err := load(t, h, false, shipped, h.overlay, "")
		if err != nil || !strings.Contains(status, "is not signed") {
			t.Fatalf("status %q, err %v", status, err)
		}
	})
	t.Run("an unsigned overlay is refused when they are", func(t *testing.T) {
		h := setup(t)
		_, err := load(t, h, true, shipped, h.overlay, "")
		refused(t, err, "there is no signature")
	})
	t.Run("deleting the signature does not get the file loaded", func(t *testing.T) {
		h := setup(t)
		h.sign(h.overlay)
		if _, err := load(t, h, true, shipped, h.overlay, ""); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(h.overlay + ".sig"); err != nil {
			t.Fatal(err)
		}
		_, err := load(t, h, true, shipped, h.overlay, "")
		refused(t, err, "there is no signature")
	})
	t.Run("unsigned exclusions are refused", func(t *testing.T) {
		h := setup(t)
		h.sign(h.overlay)
		_, err := load(t, h, true, shipped, h.overlay, h.exclusions)
		refused(t, err, "there is no signature")
	})
	t.Run("signed exclusions load", func(t *testing.T) {
		h := setup(t)
		h.sign(h.overlay)
		h.sign(h.exclusions)
		status, err := load(t, h, true, shipped, h.overlay, h.exclusions)
		if err != nil || strings.Count(status, "is signed by platform") != 2 {
			t.Fatalf("status %q, err %v", status, err)
		}
	})
	for name, change := range map[string][2]string{
		"reason":      {"too noisy", "because"},
		"owner":       {`owner = "platform"`, `owner = "somebody"`},
		"review date": {"2099-01-01", "2098-01-01"},
	} {
		t.Run("exclusions edited after signing: "+name, func(t *testing.T) {
			h := setup(t)
			h.sign(h.overlay)
			h.sign(h.exclusions)
			edited := strings.Replace(exclusionsText, change[0], change[1], 1)
			if err := os.WriteFile(h.exclusions, []byte(edited), 0o600); err != nil {
				t.Fatal(err)
			}
			for _, required := range []bool{false, true} {
				_, err := load(t, h, required, shipped, h.overlay, h.exclusions)
				refused(t, err, "was not loaded")
			}
		})
	}
	t.Run("an exclusion added after signing", func(t *testing.T) {
		h := setup(t)
		h.sign(h.overlay)
		h.sign(h.exclusions)
		more := exclusionsText + "\n[[exclusions]]\nid = 100130\nreason = \"x\"\nowner = \"x\"\nreview_by = \"2099-01-01\"\n"
		if err := os.WriteFile(h.exclusions, []byte(more), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := load(t, h, true, shipped, h.overlay, h.exclusions)
		refused(t, err, "was not loaded")
	})
	t.Run("a rule file's signature is no good for exclusions", func(t *testing.T) {
		h := setup(t)
		h.sign(h.overlay)
		sig, err := os.ReadFile(h.overlay + ".sig")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(h.exclusions+".sig", sig, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err = load(t, h, true, shipped, h.overlay, h.exclusions)
		refused(t, err, "was not loaded")
	})
	t.Run("a missing rule set", func(t *testing.T) {
		h := setup(t)
		_, err := load(t, h, true, filepath.Join(h.dir, "nowhere"), "", "")
		refused(t, err, "there is no rule set")
	})
	t.Run("a missing lock", func(t *testing.T) {
		h := setup(t)
		h.lock = filepath.Join(h.dir, "no.lock")
		_, err := load(t, h, true, shipped, "", "")
		refused(t, err, "there is no lock file")
	})
	t.Run("the shipped rules alone", func(t *testing.T) {
		h := setup(t)
		if _, err := load(t, h, true, shipped, "", ""); err != nil {
			t.Fatal(err)
		}
	})
}
