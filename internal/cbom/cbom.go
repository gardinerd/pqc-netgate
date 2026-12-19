// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
// Package cbom exports what the daemon has seen as a CycloneDX 1.6
// cryptographic bill of materials.
package cbom

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
)

// Asset is one cryptographic thing the daemon observed.
type Asset struct {
	// Protocol is "ssh", or the protocol that upgraded to TLS with STARTTLS.
	// It is empty for plain TLS and QUIC.
	Protocol string
	// Transport is what carried the handshake, "tcp" or "quic".
	Transport  string
	Algorithm  string
	Group      string
	TLSVersion string
	Local      string
	Remote     string
	Posture    string
	Flows      uint64
}

// Document is the CycloneDX document the exporter writes.
type Document struct {
	BOMFormat       string          `json:"bomFormat"`
	SpecVersion     string          `json:"specVersion"`
	Version         int             `json:"version"`
	SerialNumber    string          `json:"serialNumber"`
	Metadata        Metadata        `json:"metadata"`
	Components      []Component     `json:"components"`
	Vulnerabilities []Vulnerability `json:"vulnerabilities,omitempty"`
	Compositions    []Composition   `json:"compositions,omitempty"`
}

// Metadata describes the document itself.
type Metadata struct {
	Timestamp string    `json:"timestamp"`
	Tools     []Tool    `json:"tools"`
	Component Component `json:"component"`
}

// Tool names the producer of the document.
type Tool struct {
	Vendor  string `json:"vendor"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Component is a piece of software in the inventory.
type Component struct {
	Type             string            `json:"type"`
	BOMRef           string            `json:"bom-ref"`
	Name             string            `json:"name"`
	Version          string            `json:"version,omitempty"`
	Purl             string            `json:"purl,omitempty"`
	Hashes           []Hash            `json:"hashes,omitempty"`
	Properties       []Property        `json:"properties,omitempty"`
	CryptoProperties *CryptoProperties `json:"cryptoProperties,omitempty"`
}

// Property is a name and a value that says something about a component.
type Property struct {
	Name  string `json:"name"`
	Value string `json:"value,omitempty"`
}

// Hash is a content hash.
type Hash struct {
	Algorithm string `json:"alg"`
	Value     string `json:"content"`
}

// CryptoProperties describes the cryptography a component uses.
type CryptoProperties struct {
	AssetType           string               `json:"assetType"`
	AlgorithmProperties *AlgorithmProperties `json:"algorithmProperties,omitempty"`
	ProtocolProperties  *ProtocolProperties  `json:"protocolProperties,omitempty"`
}

// AlgorithmProperties describes one algorithm.
type AlgorithmProperties struct {
	Primitive                string   `json:"primitive"`
	ParameterSetIdentifier   string   `json:"parameterSetIdentifier,omitempty"`
	ExecutionEnvironment     string   `json:"executionEnvironment,omitempty"`
	ImplementationPlatform   string   `json:"implementationPlatform,omitempty"`
	CertificationLevel       []string `json:"certificationLevel,omitempty"`
	Mode                     string   `json:"mode,omitempty"`
	CryptoFunctions          []string `json:"cryptoFunctions,omitempty"`
	ClassicalSecurityLevel   int      `json:"classicalSecurityLevel,omitempty"`
	NISTQuantumSecurityLevel int      `json:"nistQuantumSecurityLevel,omitempty"`
}

// ProtocolProperties describes a protocol such as TLS.
type ProtocolProperties struct {
	Type                string              `json:"type"`
	Version             string              `json:"version"`
	CipherSuites        []CipherSuite       `json:"cipherSuites,omitempty"`
	Ikev2TransformTypes map[string][]string `json:"ikev2TransformTypes,omitempty"`
	CryptoRefArray      []string            `json:"cryptoRefArray,omitempty"`
}

// CipherSuite is one cipher suite in a protocol.
type CipherSuite struct {
	Name        string   `json:"name"`
	Algorithms  []string `json:"algorithms,omitempty"`
	Identifiers []string `json:"identifiers,omitempty"`
}

// Vulnerability is a known weakness in a component.
type Vulnerability struct {
	BOMRef      string              `json:"bom-ref"`
	ID          string              `json:"id"`
	Source      VulnerabilitySource `json:"source"`
	Ratings     []Rating            `json:"ratings,omitempty"`
	Description string              `json:"description,omitempty"`
	Analysis    *Analysis           `json:"analysis,omitempty"`
	Affects     []Affect            `json:"affects,omitempty"`
}

// VulnerabilitySource says where a vulnerability came from.
type VulnerabilitySource struct {
	Name string `json:"name"`
	URL  string `json:"url,omitempty"`
}

// Rating is a severity.
type Rating struct {
	Source   VulnerabilitySource `json:"source"`
	Score    float64             `json:"score,omitempty"`
	Severity string              `json:"severity,omitempty"`
	Method   string              `json:"method,omitempty"`
	Vector   string              `json:"vector,omitempty"`
}

// Analysis says how a vulnerability affects the component.
type Analysis struct {
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
}

// Affect names the component a vulnerability applies to.
type Affect struct {
	Ref string `json:"ref"`
}

// Composition records that some components make up a whole.
type Composition struct {
	Aggregate  string   `json:"aggregate"`
	Assemblies []string `json:"assemblies,omitempty"`
}

// Collector gathers the assets the daemon has seen.
type Collector struct {
	mu     sync.Mutex
	assets map[string]*Asset
}

// NewCollector returns an empty collector.
func NewCollector() *Collector {
	return &Collector{assets: map[string]*Asset{}}
}

// Observe records one handshake that was carried over TCP.
func (c *Collector) Observe(algorithm, group, tlsVersion, local, remote, posture string) {
	c.ObserveTransport("", algorithm, group, tlsVersion, local, remote, posture)
}

// ObserveTransport records one TLS handshake. An empty transport is TCP.
func (c *Collector) ObserveTransport(transport, algorithm, group, tlsVersion, local, remote, posture string) {
	c.ObserveProtocol("", transport, algorithm, group, tlsVersion, local, remote, posture)
}

// ObserveProtocol records one negotiation of the named protocol. An empty
// protocol is TLS. A message from an inspected protocol that negotiated
// nothing, such as a refused STARTTLS, is not a cryptographic asset and is
// left out.
func (c *Collector) ObserveProtocol(protocol, transport, algorithm, group, tlsVersion, local, remote, posture string) {
	if protocol != "" && algorithm == "" && group == "" {
		return
	}
	if transport == "" {
		transport = "tcp"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	key := strings.Join([]string{protocol, transport, algorithm, group, tlsVersion, local, posture}, "\x00")
	asset, ok := c.assets[key]
	if !ok {
		asset = &Asset{
			Protocol:   protocol,
			Transport:  transport,
			Algorithm:  algorithm,
			Group:      group,
			TLSVersion: tlsVersion,
			Local:      local,
			Remote:     remote,
			Posture:    posture,
		}
		c.assets[key] = asset
	}
	asset.Flows++
}

// Assets returns what the collector has seen.
func (c *Collector) Assets() []Asset {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Asset, 0, len(c.assets))
	for _, a := range c.assets {
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].sortKey() < out[j].sortKey()
	})
	return out
}

// sortKey orders assets by program and then by everything else that tells
// two of them apart, so that the same observations give the same document.
func (a Asset) sortKey() string {
	return strings.Join([]string{a.Local, a.Algorithm, a.Group, a.TLSVersion, a.Transport, a.Protocol, a.Posture}, "\x00")
}

// Build turns the collected assets into a CycloneDX document.
func (c *Collector) Build(toolVersion string, now time.Time) *Document {
	doc := &Document{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.6",
		Version:      1,
		SerialNumber: "urn:uuid:" + serialNumber(now, c.Assets()),
		Metadata: Metadata{
			Timestamp: now.UTC().Format(time.RFC3339),
			Tools: []Tool{{
				Vendor:  "pqc-netgate",
				Name:    "pqc-netgate",
				Version: toolVersion,
			}},
			Component: Component{
				Type:    "application",
				BOMRef:  "pqc-netgate",
				Name:    "pqc-netgate",
				Version: toolVersion,
			},
		},
	}
	// The schema wants an array here, also when nothing has been seen.
	doc.Components = []Component{}
	refs := map[string]bool{}
	for _, asset := range c.Assets() {
		component := Component{
			Type:   "cryptographic-asset",
			BOMRef: uniqueRef(refs, bomRef(asset)),
			Name:   groupLabel(asset.Group),
			CryptoProperties: &CryptoProperties{
				AssetType: "algorithm",
				AlgorithmProperties: &AlgorithmProperties{
					Primitive:              primitiveOf(asset.Group),
					ParameterSetIdentifier: asset.Group,
					CryptoFunctions:        functionsOf(primitiveOf(asset.Group)),
				},
				ProtocolProperties: protocolOf(asset),
			},
		}
		// The counts and the names that the operator needs to act on the
		// finding: how many flows the component stands for, which server it
		// was seen with and which local program was talking.
		component.Properties = append(component.Properties,
			Property{Name: "pqc-netgate:flows", Value: strconv.FormatUint(asset.Flows, 10)},
			Property{Name: "pqc-netgate:local", Value: asset.Local},
			Property{Name: "pqc-netgate:remote", Value: asset.Remote},
			Property{Name: "pqc-netgate:transport", Value: asset.Transport},
			Property{Name: "pqc-netgate:posture", Value: asset.Posture},
		)
		if asset.Protocol != "" && asset.Protocol != "ssh" {
			component.Properties = append(component.Properties,
				Property{Name: "pqc-netgate:starttls", Value: asset.Protocol})
		}
		doc.Components = append(doc.Components, component)
	}
	return doc
}

func groupLabel(group string) string {
	if group == "" {
		return "unknown key exchange"
	}
	return group
}

func protocolOf(asset Asset) *ProtocolProperties {
	p := &ProtocolProperties{Type: "tls", Version: asset.TLSVersion}
	if asset.Protocol == "ssh" {
		p.Type = "ssh"
	}
	if asset.Algorithm != "" {
		p.CipherSuites = []CipherSuite{{Name: asset.Algorithm}}
	}
	return p
}

// uniqueRef returns ref, or ref with a number on the end when an earlier
// component already has it. A bom-ref has to be unique in the document.
func uniqueRef(used map[string]bool, ref string) string {
	candidate := ref
	for n := 2; used[candidate]; n++ {
		candidate = ref + "-" + strconv.Itoa(n)
	}
	used[candidate] = true
	return candidate
}

// bomRef identifies the component for an asset. TCP is left out of it, so
// that only the other transports are named.
func bomRef(asset Asset) string {
	id := asset.Local + "/" + asset.Group + "/" + asset.Algorithm
	if asset.Transport != "tcp" {
		id = asset.Transport + "/" + id
	}
	return "crypto/" + strings.ReplaceAll(id, "/", "-")
}

// Write writes the document as JSON.
func Write(w io.Writer, doc *Document) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

// primitiveOf names the CycloneDX primitive of a key exchange, from the name
// of the TLS group or the SSH method that was negotiated. A hybrid of a
// classical and a post-quantum exchange is a combiner.
func primitiveOf(group string) string {
	name := strings.ToLower(group)
	postQuantum := strings.Contains(name, "mlkem") || strings.Contains(name, "ml-kem") ||
		strings.Contains(name, "kyber") || strings.Contains(name, "sntrup")
	classical := strings.Contains(name, "25519") || strings.Contains(name, "x448") ||
		strings.Contains(name, "curve448") || strings.Contains(name, "secp") ||
		strings.Contains(name, "nistp") || strings.HasPrefix(name, "ecdh-") ||
		strings.HasPrefix(name, "ffdhe") || strings.HasPrefix(name, "diffie-hellman")
	switch {
	case postQuantum && classical:
		return "combiner"
	case postQuantum:
		return "kem"
	case classical:
		return "key-agree"
	default:
		return "unknown"
	}
}

// functionsOf lists the operations a key exchange primitive performs.
func functionsOf(primitive string) []string {
	switch primitive {
	case "kem":
		return []string{"keygen", "encapsulate", "decapsulate"}
	case "key-agree":
		return []string{"keygen", "keyderive"}
	case "combiner":
		return []string{"keygen", "encapsulate", "decapsulate", "keyderive"}
	default:
		return nil
	}
}

// PostureOf maps a key exchange group onto the algorithm family it implies.
func PostureOf(group uint16) string {
	if tlsinspect.IsPQCGroup(group) {
		return "kem"
	}
	return "ecc"
}

func serialNumber(now time.Time, assets []Asset) string {
	// A deterministic identifier built from the timestamp and the inventory,
	// so that the same inventory produces the same document.
	var h uint64 = 1469598103934665603
	mix := func(s string) {
		for i := 0; i < len(s); i++ {
			h ^= uint64(s[i])
			h *= 1099511628211
		}
	}
	mix(now.UTC().Format(time.RFC3339))
	for _, a := range assets {
		mix(a.Local)
		mix(a.Group)
		mix(a.Algorithm)
	}
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		h>>32&0xffffffff, h>>16&0xffff, h&0xffff, (h>>48)&0xffff, h&0xffffffffffff)
}
