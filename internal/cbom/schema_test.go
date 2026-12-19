// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package cbom

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The documents the exporter writes are checked against the schema that
// CycloneDX publishes for version 1.6, which is kept unmodified in testdata.
// The checker below implements the keywords those documents reach.

type schemaChecker struct {
	root map[string]any
}

func loadSchema(t *testing.T) schemaChecker {
	t.Helper()
	data, err := os.ReadFile("testdata/bom-1.6.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	return schemaChecker{root}
}

func (c schemaChecker) check(at string, schema map[string]any, value any) []string {
	if ref, ok := schema["$ref"].(string); ok {
		if !strings.HasPrefix(ref, "#/") {
			return []string{at + ": reference outside the schema file: " + ref}
		}
		var node any = c.root
		for _, part := range strings.Split(ref[2:], "/") {
			m, _ := node.(map[string]any)
			node = m[part]
		}
		target, ok := node.(map[string]any)
		if !ok {
			return []string{at + ": unresolved reference " + ref}
		}
		return c.check(at, target, value)
	}
	var errs []string
	fail := func(format string, args ...any) {
		errs = append(errs, at+": "+fmt.Sprintf(format, args...))
	}
	if want, ok := schema["type"].(string); ok && !hasType(want, value) {
		fail("want %s, got %T", want, value)
		return errs
	}
	if allowed, ok := schema["enum"].([]any); ok {
		found := false
		for _, a := range allowed {
			found = found || reflect.DeepEqual(a, value)
		}
		if !found {
			fail("%v is not one of %v", value, allowed)
		}
	}
	if want, ok := schema["const"]; ok && !reflect.DeepEqual(want, value) {
		fail("%v is not %v", value, want)
	}
	if all, ok := schema["allOf"].([]any); ok {
		for _, s := range all {
			errs = append(errs, c.check(at, s.(map[string]any), value)...)
		}
	}
	for _, keyword := range []string{"oneOf", "anyOf"} {
		options, ok := schema[keyword].([]any)
		if !ok {
			continue
		}
		matched := 0
		for _, s := range options {
			if len(c.check(at, s.(map[string]any), value)) == 0 {
				matched++
			}
		}
		if matched == 0 || keyword == "oneOf" && matched != 1 {
			fail("matches %d of the %s alternatives", matched, keyword)
		}
	}
	switch v := value.(type) {
	case string:
		if pattern, ok := schema["pattern"].(string); ok && !regexp.MustCompile(pattern).MatchString(v) {
			fail("%q does not match %s", v, pattern)
		}
		if min, ok := schema["minLength"].(float64); ok && float64(len(v)) < min {
			fail("%q is shorter than %v", v, min)
		}
		if schema["format"] == "date-time" {
			if _, err := time.Parse(time.RFC3339, v); err != nil {
				fail("%q is not a date-time", v)
			}
		}
	case float64:
		if min, ok := schema["minimum"].(float64); ok && v < min {
			fail("%v is below %v", v, min)
		}
	case []any:
		if items, ok := schema["items"].(map[string]any); ok {
			for i, item := range v {
				errs = append(errs, c.check(fmt.Sprintf("%s/%d", at, i), items, item)...)
			}
		}
		if schema["uniqueItems"] == true {
			for i := range v {
				for j := i + 1; j < len(v); j++ {
					if reflect.DeepEqual(v[i], v[j]) {
						fail("items %d and %d are the same", i, j)
					}
				}
			}
		}
	case map[string]any:
		if required, ok := schema["required"].([]any); ok {
			for _, key := range required {
				if _, present := v[key.(string)]; !present {
					fail("%s is required", key)
				}
			}
		}
		properties, _ := schema["properties"].(map[string]any)
		for key, field := range v {
			if s, ok := properties[key].(map[string]any); ok {
				errs = append(errs, c.check(at+"/"+key, s, field)...)
			} else if schema["additionalProperties"] == false {
				fail("%s is not an allowed property", key)
			}
		}
	}
	return errs
}

func hasType(want string, value any) bool {
	switch v := value.(type) {
	case string:
		return want == "string"
	case bool:
		return want == "boolean"
	case float64:
		return want == "number" || want == "integer" && v == float64(int64(v))
	case []any:
		return want == "array"
	case map[string]any:
		return want == "object"
	}
	return false
}

func (c schemaChecker) document(t *testing.T, doc *Document) []string {
	t.Helper()
	var buf bytes.Buffer
	if err := Write(&buf, doc); err != nil {
		t.Fatal(err)
	}
	var value any
	if err := json.Unmarshal(buf.Bytes(), &value); err != nil {
		t.Fatal(err)
	}
	return c.check("$", c.root, value)
}

func TestExportsMatchTheCycloneDXSchema(t *testing.T) {
	schema := loadSchema(t)
	type seen struct{ protocol, transport, suite, group, version, posture string }
	cases := map[string][]seen{
		"nothing seen":    nil,
		"hybrid":          {{"", "tcp", "TLS_AES_128_GCM_SHA256", "X25519MLKEM768", "TLS1.3", "PQC_NEGOTIATED"}},
		"draft hybrid":    {{"", "tcp", "TLS_AES_128_GCM_SHA256", "X25519Kyber768Draft00", "TLS1.3", "PQC_NEGOTIATED"}},
		"pure ML-KEM":     {{"", "tcp", "TLS_AES_256_GCM_SHA384", "ML-KEM-1024", "TLS1.3", "PQC_NEGOTIATED"}},
		"classical":       {{"", "tcp", "TLS_AES_128_GCM_SHA256", "X25519", "TLS1.3", "CLIENT_CLASSICAL_ONLY"}},
		"QUIC":            {{"", "quic", "TLS_AES_128_GCM_SHA256", "X25519MLKEM768", "TLS1.3", "PQC_NEGOTIATED"}},
		"TLS 1.2":         {{"", "tcp", "0xC02F", "0x0000", "TLS1.2", "LEGACY_WEAK_TLS"}},
		"nothing parsed":  {{"", "tcp", "", "", "", "UNKNOWN"}},
		"SSH":             {{"ssh", "tcp", "", "mlkem768x25519-sha256", "", "PQC_NEGOTIATED"}},
		"after STARTTLS":  {{"smtp", "tcp", "TLS_AES_128_GCM_SHA256", "X25519", "TLS1.3", "CLIENT_CLASSICAL_ONLY"}},
		"several at once": {{"", "tcp", "a", "X25519", "TLS1.3", "x"}, {"", "quic", "a", "X25519", "TLS1.3", "x"}, {"ssh", "tcp", "", "curve25519-sha256", "", "x"}},
	}
	for name, observations := range cases {
		t.Run(name, func(t *testing.T) {
			c := NewCollector()
			for _, o := range observations {
				c.ObserveProtocol(o.protocol, o.transport, o.suite, o.group, o.version, "/usr/bin/curl", "example.com", o.posture)
			}
			doc := c.Build("1.2.3", time.Now())
			if len(doc.Components) != len(observations) {
				t.Fatalf("%d components, want %d", len(doc.Components), len(observations))
			}
			for _, problem := range schema.document(t, doc) {
				t.Error(problem)
			}
		})
	}
}

// TestTheSchemaCheckRejects guards the checker itself: a checker that
// accepted everything would make the test above pass for any output.
func TestTheSchemaCheckRejects(t *testing.T) {
	schema := loadSchema(t)
	cases := map[string]string{
		"a transport as a cipher mode": `"algorithmProperties":{"mode":"tcp"}`,
		"a Go architecture name":       `"algorithmProperties":{"implementationPlatform":"amd64"}`,
		"an unknown primitive":         `"algorithmProperties":{"primitive":"ecc"}`,
		"an unknown property":          `"notAProperty":{}`,
	}
	for name, fragment := range cases {
		t.Run(name, func(t *testing.T) {
			raw := `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"cryptographic-asset","name":"x","cryptoProperties":{"assetType":"algorithm",` + fragment + `}}]}`
			var value any
			if err := json.Unmarshal([]byte(raw), &value); err != nil {
				t.Fatal(err)
			}
			if len(schema.check("$", schema.root, value)) == 0 {
				t.Fatal("the document was accepted")
			}
		})
	}
	var value any
	if err := json.Unmarshal([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":null}`), &value); err != nil {
		t.Fatal(err)
	}
	if len(schema.check("$", schema.root, value)) == 0 {
		t.Fatal("null components were accepted")
	}
}

func TestReferencesAreUnique(t *testing.T) {
	c := NewCollector()
	c.Observe("s", "X25519", "TLS1.3", "/opt/a/b", "one.example", "x")
	c.Observe("s", "X25519", "TLS1.3", "/opt/a-b", "two.example", "x")
	c.Observe("s", "X25519", "TLS1.2", "/opt/a/b", "three.example", "x")
	refs := map[string]bool{}
	for _, component := range c.Build("test", time.Unix(0, 0)).Components {
		if refs[component.BOMRef] {
			t.Fatalf("%q is used twice", component.BOMRef)
		}
		refs[component.BOMRef] = true
	}
	if len(refs) != 3 {
		t.Fatalf("%d components, want 3", len(refs))
	}
}

func TestARefusedUpgradeIsNotAnAsset(t *testing.T) {
	c := NewCollector()
	c.ObserveProtocol("smtp", "tcp", "", "", "", "app", "", "PLAINTEXT")
	if len(c.Assets()) != 0 {
		t.Fatalf("assets = %+v, want none", c.Assets())
	}
}
