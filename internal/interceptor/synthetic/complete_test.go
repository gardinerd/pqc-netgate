// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package synthetic

import "testing"

func TestTheSyntheticInterceptorSaysItSeesNothingReal(t *testing.T) {
	i := New()
	if i.Complete() || i.Reason() == "" {
		t.Fatal("the synthetic interceptor claims to see the host's traffic")
	}
}
