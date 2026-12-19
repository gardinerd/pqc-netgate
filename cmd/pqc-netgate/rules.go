// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/rules"
	"github.com/urfave/cli/v2"
)

// rulesCommand is the rule set's own command line.
//
// The rules are data, and an operator who has to change what the daemon
// looks for should not need a new release to do it.
func rulesCommand() *cli.Command {
	return &cli.Command{
		Name:  "rules",
		Usage: "the rule set the daemon judges the flows against",
		Subcommands: []*cli.Command{
			{
				Name:  "list",
				Usage: "list the rules",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "rules", Value: "rules", Usage: "the directory the rules live in"},
				},
				Action: rulesListAction,
			},
			{
				Name:  "check",
				Usage: "check a rule file and report what is wrong with it",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "file", Value: "", Usage: "the rule file to check"},
					&cli.StringFlag{Name: "rules", Value: "rules", Usage: "the directory the shipped rules live in"},
				},
				Action: rulesCheckAction,
			},
			{
				Name:  "hash",
				Usage: "print the fingerprint of the rule set",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "file", Value: "", Usage: "the rule file to hash"},
					&cli.StringFlag{Name: "rules", Value: "rules", Usage: "the directory the rules live in"},
				},
				Action: rulesHashAction,
			},
			{
				Name:  "sign",
				Usage: "sign a rule file",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "file", Value: "", Usage: "the rule file to sign"},
					&cli.StringFlag{Name: "key", Value: "", Usage: "the private key to sign it with"},
					&cli.StringFlag{Name: "name", Value: "", Usage: "the name the signature is filed under"},
				},
				Action: rulesSignAction,
			},
		},
	}
}

// rulesListAction lists the rules in a directory.
func rulesListAction(c *cli.Context) error {
	set, err := loadRuleDirectory(c.String("rules"))
	if err != nil {
		return err
	}
	fmt.Printf("%-8s %-14s %-10s %-6s %s\n", "ID", "PHASE", "SEVERITY", "SCORE", "DESCRIPTION")
	for _, rule := range set.Rules {
		fmt.Printf("%-8d %-14s %-10s %-6d %s\n", rule.Id, rule.Phase, rule.Severity, rule.Score, rule.Description)
	}
	return nil
}

// rulesCheckAction compiles a rule file and reports every problem in it.
func rulesCheckAction(c *cli.Context) error {
	path := c.String("file")
	if path == "" {
		return cli.Exit("give the rule file to check with --file", ExitUsage)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if _, err := rules.Compile(data, path, rules.ScopeAuto); err != nil {
		return cli.Exit(err.Error(), ExitNegative)
	}
	fmt.Printf("%s compiles\n", path)
	return nil
}

// rulesHashAction prints the fingerprint of a rule file or of a directory.
func rulesHashAction(c *cli.Context) error {
	var set *rules.Set
	var err error
	if path := c.String("file"); path != "" {
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		set, err = rules.Compile(data, path, rules.ScopeAuto)
	} else {
		set, err = loadRuleDirectory(c.String("rules"))
	}
	if err != nil {
		return err
	}
	digest, err := rules.HashHex(set)
	if err != nil {
		return err
	}
	fmt.Println(digest)
	return nil
}

// rulesSignAction signs a rule file with a private key.
func rulesSignAction(c *cli.Context) error {
	path := c.String("file")
	if path == "" {
		return cli.Exit("give the rule file to sign with --file", ExitUsage)
	}
	keyPath := c.String("key")
	if keyPath == "" {
		return cli.Exit("give the private key to sign it with with --key", ExitUsage)
	}
	name := c.String("name")
	if name == "" {
		name = filepath.Base(path)
	}
	private, err := rules.LoadPrivateKey(keyPath)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	canonical, err := canonicalSource(data, path)
	if err != nil {
		return err
	}
	signature, err := rules.Sign(canonical, private)
	if err != nil {
		return err
	}
	if err := rules.WriteSignature(rules.SignaturePath(path), name, signature); err != nil {
		return err
	}
	fmt.Printf("signed %s as %s\n", path, name)
	fmt.Printf("public key for the trusted keys file: %s\n", base64.StdEncoding.EncodeToString(private.Public().(ed25519.PublicKey)))
	return nil
}

// loadRuleDirectory compiles every rule file in a directory and merges them
// into one set.
func loadRuleDirectory(dir string) (*rules.Set, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	names := []string{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".toml") {
			continue
		}
		names = append(names, entry.Name())
	}
	sort.Strings(names)

	var merged *rules.Set
	for _, name := range names {
		path := filepath.Join(dir, name)
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		set, err := rules.Compile(data, path, rules.ScopeProduct)
		if err != nil {
			return nil, err
		}
		if merged == nil {
			merged = set
			continue
		}
		merged, err = rules.Merge(merged, set)
		if err != nil {
			return nil, err
		}
	}
	if merged == nil {
		return nil, fmt.Errorf("there are no rule files in %s", dir)
	}
	return merged, nil
}

// defaultRulesDir is where the rule set lives on this platform.
func defaultRulesDir() string {
	switch runtime.GOOS {
	case "windows":
		return filepath.Join(os.Getenv("PROGRAMDATA"), "pqc-netgate", "rules")
	case "darwin":
		return "/usr/local/share/pqc-netgate/rules"
	default:
		return "/usr/share/pqc-netgate/rules"
	}
}

// defaultRulesLock is the committed fingerprint of the rule set.
func defaultRulesLock() string {
	return filepath.Join(defaultRulesDir(), "..", ".rules.lock")
}

// canonicalSource is what is signed for a rule file or an exclusions file.
func canonicalSource(data []byte, path string) ([]byte, error) {
	if rules.IsExclusions(data) {
		exclusions, err := rules.CompileExclusions(data, path)
		if err != nil {
			return nil, err
		}
		return exclusions.Canonical(), nil
	}
	set, err := rules.Compile(data, path, rules.ScopeAuto)
	if err != nil {
		return nil, err
	}
	return rules.Canonical(set)
}

// loadDaemonRules loads the rule set the daemon judges the flows against.
//
// The shipped rules are loaded first and their fingerprint is checked
// against the committed lock, so that a rule set that was changed by
// something else is noticed rather than run. The operator's own file is
// overlaid on top of them, and the exclusions are applied last.
//
// An overlay or an exclusions file with a signature file is only loaded if
// the signature was made by a trusted key over the file as it is now. With
// --require-signed-rules, one with no signature is not loaded either, and
// neither is a shipped rule set that is missing or has no lock.
//
// The second result says which files were signed, for the daemon to record.
func loadDaemonRules(c *cli.Context) (*rules.Set, string, error) {
	required := c.Bool("require-signed-rules")
	dir := c.String("rules")
	set, err := loadRuleDirectory(dir)
	if err != nil {
		if os.IsNotExist(err) {
			if required {
				return nil, "", fmt.Errorf("signed rules are required, and there is no rule set at %s", dir)
			}
			// A host with no rule set still runs: the daemon judges the flow
			// the way it did before the rules existed.
			return nil, "", nil
		}
		return nil, "", err
	}

	lock := c.String("rules-lock")
	locked := false
	if lock != "" {
		if _, err := os.Stat(lock); err == nil {
			if err := rules.VerifyHash(lock, set); err != nil {
				return nil, "", err
			}
			locked = true
		}
	}
	if required && !locked {
		return nil, "", fmt.Errorf("signed rules are required, and the shipped rules cannot be checked: there is no lock file at %q", lock)
	}

	var status []string
	verify := func(path string, canonical []byte) error {
		signer, signed, err := verifySignature(path, canonical, c.String("rules-trusted-keys"))
		if err != nil {
			return err
		}
		switch {
		case signed:
			status = append(status, fmt.Sprintf("%s is signed by %s", path, signer))
		case required:
			return fmt.Errorf("%s was not loaded: signed rules are required, and there is no signature at %s", path, rules.SignaturePath(path))
		default:
			status = append(status, path+" is not signed")
		}
		return nil
	}

	if overlay := c.String("rules-overlay"); overlay != "" {
		data, err := os.ReadFile(overlay)
		if err != nil {
			return nil, "", err
		}
		operator, err := rules.Compile(data, overlay, rules.ScopeOperator)
		if err != nil {
			return nil, "", err
		}
		canonical, err := rules.Canonical(operator)
		if err != nil {
			return nil, "", err
		}
		if err := verify(overlay, canonical); err != nil {
			return nil, "", err
		}
		set, err = rules.Merge(set, operator)
		if err != nil {
			return nil, "", err
		}
	}

	if exclusions := c.String("rules-exclusions"); exclusions != "" {
		data, err := os.ReadFile(exclusions)
		if err != nil {
			return nil, "", err
		}
		compiled, err := rules.CompileExclusions(data, exclusions, set)
		if err != nil {
			return nil, "", err
		}
		if err := verify(exclusions, compiled.Canonical()); err != nil {
			return nil, "", err
		}
		compiled.Apply(set, time.Now().UTC(), true)
	}
	return set, strings.Join(status, "; "), nil
}

// verifySignature checks the signature of a rule file or an exclusions file,
// if it has one, against the product's key and the keys in the trusted keys
// file.
func verifySignature(path string, canonical []byte, keysPath string) (string, bool, error) {
	product, err := rules.ProductKey()
	if err != nil {
		return "", false, err
	}
	ring := rules.NewKeyRing(product)
	if keysPath != "" {
		trusted, err := rules.LoadTrustedKeysFile(keysPath)
		switch {
		case err == nil:
			for _, key := range trusted.Keys() {
				if key.Name == product.Name {
					return "", false, fmt.Errorf("%s: the key name %q is reserved for the product's own key", keysPath, key.Name)
				}
				ring.Add(key)
			}
		case !os.IsNotExist(err):
			return "", false, err
		}
	}
	signer, signed, err := rules.VerifySource(path, canonical, ring, time.Now().UTC())
	if err != nil {
		return "", false, fmt.Errorf("%s was not loaded: %w", path, err)
	}
	return signer, signed, nil
}

// defaultTrustedKeysPath is where the operator lists the keys whose
// signatures are accepted: beside the policy file.
func defaultTrustedKeysPath() string {
	return filepath.Join(filepath.Dir(defaultConfigPath()), "trusted-keys.toml")
}
