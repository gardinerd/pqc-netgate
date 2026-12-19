// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package windows

import (
	"testing"
	"time"
)

func TestIdleStreamsAreLookedForOnceASecond(t *testing.T) {
	idle := func() *stream { return &stream{seen: time.Now().Add(-2 * streamIdle)} }
	table := &streamTable{streams: map[string]*stream{"a": idle()}}
	table.expire()
	if len(table.streams) != 0 {
		t.Fatal("an idle connection was kept")
	}
	table.streams["b"] = idle()
	table.expire()
	if len(table.streams) != 1 {
		t.Fatal("the table was looked through again within the second")
	}
	table.swept = time.Now().Add(-2 * time.Second)
	table.expire()
	if len(table.streams) != 0 {
		t.Fatal("an idle connection was kept after the second had passed")
	}
}
