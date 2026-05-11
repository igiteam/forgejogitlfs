// Copyright 2026 The Forgejo Authors. All rights reserved.
// SPDX-License-Identifier: GPL-3.0-or-later

package integration

import (
	"testing"

	"forgejo.org/routers/api/v1/permissions"
	"forgejo.org/tests"
)

func TestAPIPermissions(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	permissions.ShowPermissions(t)
}
