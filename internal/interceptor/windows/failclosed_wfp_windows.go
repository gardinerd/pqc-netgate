// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build windows

package windows

import (
	"errors"
	"fmt"
	"sync"
	"syscall"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

// The identifiers of what the daemon puts in the filtering platform. They are
// fixed, so that a daemon can find and remove what an earlier one left, and so
// that an administrator can recognise them: the provider is named pqc-netgate
// in `netsh wfp show filters`.
var (
	providerID = wf.ProviderID(windows.GUID{Data1: 0x7aab41aa, Data2: 0x656c, Data3: 0x474f, Data4: [8]byte{0x93, 0x40, 0xdb, 0x13, 0xdd, 0xd2, 0x21, 0x30}})
	sublayerID = wf.SublayerID(windows.GUID{Data1: 0x2368a2dd, Data2: 0x65c9, Data3: 0x4d69, Data4: [8]byte{0x9f, 0x05, 0xcc, 0x0b, 0xa5, 0x87, 0xd3, 0x52}})

	// blockIDs and permitIDs are indexed by strictSlot.
	blockIDs = [4]wf.RuleID{
		wf.RuleID(windows.GUID{Data1: 0xd7e41e1e, Data2: 0x0a86, Data3: 0x45ac, Data4: [8]byte{0xbb, 0xca, 0x55, 0x4b, 0xa8, 0x6f, 0x7f, 0xc0}}),
		wf.RuleID(windows.GUID{Data1: 0x2d8a61f6, Data2: 0xfe0a, Data3: 0x4e49, Data4: [8]byte{0x96, 0xca, 0xe9, 0x3a, 0x84, 0xf7, 0x44, 0xb8}}),
		wf.RuleID(windows.GUID{Data1: 0xc05c77ca, Data2: 0xfb8e, Data3: 0x4016, Data4: [8]byte{0xa5, 0xac, 0x00, 0x25, 0xc3, 0xfc, 0x2d, 0x16}}),
		wf.RuleID(windows.GUID{Data1: 0xde04d1ef, Data2: 0x5c79, Data3: 0x40c8, Data4: [8]byte{0xa6, 0x6c, 0xa5, 0xd2, 0x2c, 0x87, 0x67, 0x18}}),
	}
	permitIDs = [4]wf.RuleID{
		wf.RuleID(windows.GUID{Data1: 0x692b9b5f, Data2: 0x6b0f, Data3: 0x47ce, Data4: [8]byte{0xb7, 0x13, 0xbc, 0x6e, 0x08, 0xb9, 0xc9, 0xe1}}),
		wf.RuleID(windows.GUID{Data1: 0xcee12fdf, Data2: 0x9a13, Data3: 0x4558, Data4: [8]byte{0xb1, 0xca, 0x7f, 0xf1, 0xb8, 0x79, 0x32, 0xbe}}),
		wf.RuleID(windows.GUID{Data1: 0xf7aa73e7, Data2: 0xa820, Data3: 0x4a04, Data4: [8]byte{0x87, 0x7d, 0x80, 0x9f, 0x9d, 0x11, 0xed, 0xb2}}),
		wf.RuleID(windows.GUID{Data1: 0x472bbacf, Data2: 0xee99, Data3: 0x4f12, Data4: [8]byte{0xb5, 0x69, 0xeb, 0x8f, 0xd6, 0x9b, 0xbc, 0x7c}}),
	}
)

// The weights of the filters in the sublayer. The permit is evaluated before
// the block, and a permit that matches ends the evaluation in the sublayer.
const (
	blockWeight  = 1
	permitWeight = 2
	// sublayerWeight puts the sublayer ahead of the ones the system's own
	// firewall uses for its default rules, so that a connection to a zone that
	// fails closed is decided here. A block in any sublayer wins over a permit
	// in another, so a permit here cannot let through what the user's firewall
	// refuses.
	sublayerWeight = 0x8000
)

// What the platform answers when an object is not there or is already there.
// They are HRESULTs, which the library returns as they are.
const (
	fwpEFilterNotFound   = syscall.Errno(0x80320003)
	fwpEProviderNotFound = syscall.Errno(0x80320005)
	fwpESublayerNotFound = syscall.Errno(0x80320007)
	fwpEAlreadyExists    = syscall.Errno(0x80320009)
	fwpENotFound         = syscall.Errno(0x80320008)
)

func init() { newStrictGuard = func() strictGuard { return &wfpGuard{} } }

// wfpGuard keeps the daemon's filters in the Windows Filtering Platform.
type wfpGuard struct {
	mu sync.Mutex
	// dynamic is the session the permit filters belong to. The system removes
	// them when the process ends, however it ends.
	dynamic *wf.Session
}

func absent(err error) bool {
	return errors.Is(err, fwpEFilterNotFound) || errors.Is(err, fwpEProviderNotFound) ||
		errors.Is(err, fwpESublayerNotFound) || errors.Is(err, fwpENotFound)
}

// slot is the index of a rule among the four the guard can hold.
func slot(r strictRule) int {
	n := 0
	if r.V6 {
		n += 2
	}
	if r.UDP {
		n++
	}
	return n
}

func layerOf(r strictRule) wf.LayerID {
	if r.V6 {
		return wf.LayerALEAuthConnectV6
	}
	return wf.LayerALEAuthConnectV4
}

// conditions says which connections a rule is about. Conditions on the same
// field are alternatives, and those on different fields all have to hold.
func conditions(r strictRule) []*wf.Match {
	proto := wf.IPProtoTCP
	if r.UDP {
		proto = wf.IPProtoUDP
	}
	out := []*wf.Match{{Field: wf.FieldIPProtocol, Op: wf.MatchTypeEqual, Value: proto}}
	for _, p := range r.Prefixes {
		out = append(out, &wf.Match{Field: wf.FieldIPRemoteAddress, Op: wf.MatchTypeEqual, Value: p})
	}
	for _, port := range r.Ports {
		out = append(out, &wf.Match{Field: wf.FieldIPRemotePort, Op: wf.MatchTypeEqual, Value: port})
	}
	return out
}

func rule(r strictRule, block bool) *wf.Rule {
	name, id, action, weight := "pqc-netgate: the daemon is running", permitIDs[slot(r)], wf.ActionPermit, uint64(permitWeight)
	if block {
		name, id, action, weight = "pqc-netgate: a zone that fails closed", blockIDs[slot(r)], wf.ActionBlock, uint64(blockWeight)
	}
	return &wf.Rule{
		ID:          id,
		Name:        name,
		Description: "Keeps connections to the addresses of a pqc-netgate zone that fails closed from starting while the daemon is not running. Remove with: pqc-netgate release",
		Layer:       layerOf(r),
		Sublayer:    sublayerID,
		Weight:      weight,
		Conditions:  conditions(r),
		Action:      action,
		Persistent:  block,
		Provider:    providerID,
	}
}

func persistentSession() (*wf.Session, error) {
	return wf.New(&wf.Options{Name: "pqc-netgate", Description: "Zones that fail closed"})
}

// Apply makes the platform hold exactly the plan.
//
// The order keeps the zone from being refused by accident while it changes:
// the permits are in place before the blocks are replaced, so a daemon that is
// running never stops its own traffic, and a zone that is added gets its permit
// before its block.
func (g *wfpGuard) Apply(plan []strictRule) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(plan) == 0 {
		return g.removeLocked()
	}
	persistent, err := persistentSession()
	if err != nil {
		return fmt.Errorf("cannot open the Windows Filtering Platform: %w", err)
	}
	defer persistent.Close()
	if err := ensureObjects(persistent); err != nil {
		return err
	}
	if g.dynamic == nil {
		g.dynamic, err = wf.New(&wf.Options{Name: "pqc-netgate", Description: "The daemon is running", Dynamic: true})
		if err != nil {
			g.dynamic = nil
			return fmt.Errorf("cannot open a session for the permits: %w", err)
		}
	}
	wanted := map[int]strictRule{}
	for _, r := range plan {
		wanted[slot(r)] = r
	}
	for n := range permitIDs {
		if err := g.dynamic.DeleteRule(permitIDs[n]); err != nil && !absent(err) {
			return fmt.Errorf("cannot replace a permit: %w", err)
		}
		if r, ok := wanted[n]; ok {
			if err := g.dynamic.AddRule(rule(r, false)); err != nil {
				return fmt.Errorf("cannot add a permit: %w", err)
			}
		}
	}
	tx, err := persistent.BeginTransaction()
	if err != nil {
		return fmt.Errorf("cannot begin a change of the filters: %w", err)
	}
	for n := range blockIDs {
		if err := persistent.DeleteRule(blockIDs[n]); err != nil && !absent(err) {
			_ = tx.Abort()
			return fmt.Errorf("cannot replace a block: %w", err)
		}
		if r, ok := wanted[n]; ok {
			if err := persistent.AddRule(rule(r, true)); err != nil {
				_ = tx.Abort()
				return fmt.Errorf("cannot add a block: %w", err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("cannot commit the filters: %w", err)
	}
	return nil
}

// ensureObjects creates the provider and the sublayer the filters belong to,
// when they are not already there.
func ensureObjects(s *wf.Session) error {
	err := s.AddProvider(&wf.Provider{ID: providerID, Name: "pqc-netgate", Description: "The daemon's zones that fail closed", Persistent: true})
	if err != nil && !errors.Is(err, fwpEAlreadyExists) {
		return fmt.Errorf("cannot add the provider: %w", err)
	}
	err = s.AddSublayer(&wf.Sublayer{ID: sublayerID, Name: "pqc-netgate", Description: "The daemon's zones that fail closed", Persistent: true, Provider: providerID, Weight: sublayerWeight})
	if err != nil && !errors.Is(err, fwpEAlreadyExists) {
		return fmt.Errorf("cannot add the sublayer: %w", err)
	}
	return nil
}

// removeLocked takes away every object the daemon has put in the platform,
// the permits of this process and the blocks of any process.
func (g *wfpGuard) removeLocked() error {
	if g.dynamic != nil {
		for n := range permitIDs {
			_ = g.dynamic.DeleteRule(permitIDs[n])
		}
		_ = g.dynamic.Close()
		g.dynamic = nil
	}
	return Release()
}

// Leave ends the session, which removes the permit filters, and keeps the
// persistent blocks.
func (g *wfpGuard) Leave() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.dynamic == nil {
		return nil
	}
	for n := range permitIDs {
		_ = g.dynamic.DeleteRule(permitIDs[n])
	}
	err := g.dynamic.Close()
	g.dynamic = nil
	return err
}

// Close removes everything.
func (g *wfpGuard) Close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.removeLocked()
}

// Release removes the persistent filters of the zones that fail closed, the
// sublayer and the provider, whichever daemon put them there. It is what the
// command `pqc-netgate release` runs, and what the installer runs when the
// program is removed. Removing what is not there is not an error.
func Release() error {
	s, err := persistentSession()
	if err != nil {
		return fmt.Errorf("cannot open the Windows Filtering Platform: %w", err)
	}
	defer s.Close()
	var first error
	note := func(err error) {
		if err != nil && !absent(err) && first == nil {
			first = err
		}
	}
	for n := range blockIDs {
		note(s.DeleteRule(blockIDs[n]))
	}
	for n := range permitIDs {
		note(s.DeleteRule(permitIDs[n]))
	}
	note(s.DeleteSublayer(sublayerID))
	note(s.DeleteProvider(providerID))
	return first
}
