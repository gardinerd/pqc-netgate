// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package rules

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/gardinerd/pqc-netgate/internal/filepriv"
)

// The name of the signing key the product ships with, and the public half
// of that key. The private half is not in this repository and never has
// been: a rule set that the daemon verifies against a key it holds is a
// contract with the traffic, and the private half would break it.
const (
	// ProductSigningKeyName is the name of the product's signing key.
	ProductSigningKeyName = "pqc-netgate-release"
	// ProductSigningPublicKey is the base64 of the product's public
	// signing key.
	ProductSigningPublicKey = "2D2pjXNgW2vOEfxr0tjodjswuEhzlG4F+6FjsnIMIaA="
)

// ProductKey returns the product's own signing key.
func ProductKey() (TrustedKey, error) {
	raw, err := base64.StdEncoding.DecodeString(ProductSigningPublicKey)
	if err != nil {
		return TrustedKey{}, fmt.Errorf("the product signing key is not valid base64: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return TrustedKey{}, fmt.Errorf("the product signing key is %d bytes, not %d", len(raw), ed25519.PublicKeySize)
	}
	return TrustedKey{
		Name:      ProductSigningKeyName,
		PublicKey: ed25519.PublicKey(raw),
		Owner:     "the pqc-netgate maintainers",
	}, nil
}

// TrustedKey is a key whose signatures are accepted.
type TrustedKey struct {
	// Name identifies the key.
	Name string
	// PublicKey is the key itself.
	PublicKey ed25519.PublicKey
	// Owner says who is answerable for it.
	Owner string
	// Expires is when the key stops being trusted. The zero value means it
	// does not expire.
	Expires time.Time
}

// Expired reports whether the key is past its expiry.
func (k TrustedKey) Expired(now time.Time) bool {
	return !k.Expires.IsZero() && k.Expires.Before(now)
}

// KeyRing is the set of keys whose signatures are accepted.
type KeyRing struct {
	keys []TrustedKey
}

// NewKeyRing returns a ring holding the given keys.
func NewKeyRing(keys ...TrustedKey) *KeyRing {
	return &KeyRing{keys: append([]TrustedKey{}, keys...)}
}

// Add puts a key into the ring.
func (r *KeyRing) Add(key TrustedKey) {
	r.keys = append(r.keys, key)
}

// Keys returns the keys in the ring.
func (r *KeyRing) Keys() []TrustedKey {
	return append([]TrustedKey{}, r.keys...)
}

// Lookup returns the key with the given name.
func (r *KeyRing) Lookup(name string) (TrustedKey, bool) {
	for _, key := range r.keys {
		if key.Name == name {
			return key, true
		}
	}
	return TrustedKey{}, false
}

// keyFile is the on-disk form of the trusted keys file.
type keyFile struct {
	Keys []keyEntry `toml:"keys"`
}

// keyEntry is one trusted key as it appears in a file.
type keyEntry struct {
	Name      string `toml:"name"`
	PublicKey string `toml:"public_key"`
	Owner     string `toml:"owner"`
	Expires   string `toml:"expires"`
}

// LoadTrustedKeys compiles a trusted keys file.
func LoadTrustedKeys(data []byte, source string) (*KeyRing, error) {
	var file keyFile
	dec := toml.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&file); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}

	problems := &Errors{}
	ring := &KeyRing{}
	seen := map[string]bool{}
	for _, entry := range file.Keys {
		name := strings.TrimSpace(entry.Name)
		if name == "" {
			problems.problem("%s: a trusted key has no name", source)
			continue
		}
		if seen[name] {
			problems.problem("%s: the trusted key %q is listed twice", source, name)
			continue
		}
		seen[name] = true

		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(entry.PublicKey))
		if err != nil {
			problems.problem("%s: the trusted key %q does not have a valid public key: %s", source, name, err.Error())
			continue
		}
		if len(raw) != ed25519.PublicKeySize {
			problems.problem("%s: the trusted key %q has a public key of %d bytes, not %d",
				source, name, len(raw), ed25519.PublicKeySize)
			continue
		}
		key := TrustedKey{
			Name:      name,
			PublicKey: ed25519.PublicKey(raw),
			Owner:     entry.Owner,
		}
		if strings.TrimSpace(entry.Expires) != "" {
			expires, err := parseDate(entry.Expires)
			if err != nil {
				problems.problem("%s: the trusted key %q has an expiry that cannot be read: %s",
					source, name, err.Error())
				continue
			}
			key.Expires = expires.UTC()
		}
		ring.Add(key)
	}
	if err := problems.Err(); err != nil {
		return nil, err
	}
	return ring, nil
}

// LoadTrustedKeysFile compiles a trusted keys file from disk.
func LoadTrustedKeysFile(path string) (*KeyRing, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return LoadTrustedKeys(data, path)
}

// Sign signs the canonical form of a rule set.
//
// The signature covers the canonical bytes, so a change to any rule changes
// the signature.
func Sign(canonical []byte, privateKey ed25519.PrivateKey) ([]byte, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("the signing key is %d bytes, not %d", len(privateKey), ed25519.PrivateKeySize)
	}
	return ed25519.Sign(privateKey, canonical), nil
}

// Verify checks a signature against the canonical form of a rule set.
func Verify(canonical []byte, signature []byte, publicKey ed25519.PublicKey) error {
	if len(publicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("the verification key is %d bytes, not %d", len(publicKey), ed25519.PublicKeySize)
	}
	if len(signature) != ed25519.SignatureSize {
		return fmt.Errorf("the signature is %d bytes, not %d", len(signature), ed25519.SignatureSize)
	}
	if !ed25519.Verify(publicKey, canonical, signature) {
		return fmt.Errorf("the signature does not match the rules")
	}
	return nil
}

// LoadPrivateKey reads a signing key from a file.
//
// The file holds the raw seed of the key, base64 encoded. The file's
// permissions are checked: a private key that others can read is not a
// private key, and a product that accepts one is not enforcing anything.
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	private, err := filepriv.IsPrivate(path)
	if err != nil {
		return nil, err
	}
	if !private {
		return nil, fmt.Errorf("%s: the signing key file is readable by others: it must be private to its owner", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		return nil, fmt.Errorf("%s: the signing key is not valid base64: %w", path, err)
	}
	if len(raw) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s: the signing key seed is %d bytes, not %d", path, len(raw), ed25519.SeedSize)
	}
	return ed25519.NewKeyFromSeed(raw), nil
}

// signatureFile is the on-disk form of a signature file.
type signatureFile struct {
	Name      string `toml:"name"`
	Signature string `toml:"signature"`
}

// SignaturePath returns the path of the signature file that belongs to a
// rule source.
func SignaturePath(path string) string {
	return path + ".sig"
}

// LoadSignature reads the signature file that belongs to a rule source.
func LoadSignature(path string) (name string, signature []byte, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", nil, err
	}
	var file signatureFile
	dec := toml.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&file); err != nil {
		return "", nil, fmt.Errorf("%s: %w", path, err)
	}
	if strings.TrimSpace(file.Name) == "" {
		return "", nil, fmt.Errorf("%s: the signature names no key", path)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(file.Signature))
	if err != nil {
		return "", nil, fmt.Errorf("%s: the signature is not valid base64: %w", path, err)
	}
	if len(raw) != ed25519.SignatureSize {
		return "", nil, fmt.Errorf("%s: the signature is %d bytes, not %d", path, len(raw), ed25519.SignatureSize)
	}
	return file.Name, raw, nil
}

// WriteSignature writes the signature file that belongs to a rule source.
func WriteSignature(path string, name string, signature []byte) error {
	var b strings.Builder
	b.WriteString("# The signature of the rule file beside this one.\n")
	b.WriteString("# It covers the canonical form of the compiled rules.\n")
	b.WriteString(fmt.Sprintf("name = %q\n", name))
	b.WriteString(fmt.Sprintf("signature = %q\n", base64.StdEncoding.EncodeToString(signature)))
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil { // #nosec G306 -- a signature is public
		return err
	}
	return nil
}

// SignFile signs a rule source and writes the signature file beside it.
func SignFile(path string, name string, privateKey ed25519.PrivateKey) error {
	set, err := CompileFile(path, ScopeAuto)
	if err != nil {
		return err
	}
	canonical, err := Canonical(set)
	if err != nil {
		return err
	}
	signature, err := Sign(canonical, privateKey)
	if err != nil {
		return err
	}
	return WriteSignature(SignaturePath(path), name, signature)
}

// VerifySource checks the signature of a rule source against the trusted
// keys.
//
// A source with no signature file is not refused: it loads, and the caller
// is told that the rules it is running were not signed. A source with a
// signature that does not hold is refused.
func VerifySource(path string, canonical []byte, ring *KeyRing, now time.Time) (string, bool, error) {
	signaturePath := SignaturePath(path)
	if _, err := os.Stat(signaturePath); err != nil {
		if os.IsNotExist(err) {
			return "", false, nil
		}
		return "", false, err
	}
	name, signature, err := LoadSignature(signaturePath)
	if err != nil {
		return "", true, fmt.Errorf("%s: %w", signaturePath, err)
	}
	if ring == nil {
		return "", true, fmt.Errorf("%s: the signature names the key %q but no trusted keys are loaded", signaturePath, name)
	}
	key, ok := ring.Lookup(name)
	if !ok {
		return "", true, fmt.Errorf("%s: the signature names the key %q, which is not a trusted key", signaturePath, name)
	}
	if key.Expired(now) {
		return "", true, fmt.Errorf("%s: the key %q expired on %s", signaturePath, name, key.Expires.Format(time.RFC3339))
	}
	if err := Verify(canonical, signature, key.PublicKey); err != nil {
		return "", true, fmt.Errorf("%s: %s", signaturePath, err.Error())
	}
	return name, true, nil
}
