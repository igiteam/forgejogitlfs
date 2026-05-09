// Copyright 2026 The Forgejo Authors. All rights reserved.
// SPDX-License-Identifier: GPL-3.0-or-later

package forgejo_migrations

import (
	"xorm.io/xorm"
)

func init() {
	registerMigration(&Migration{
		Description: "add login_source_id column to forgejo_auth_token",
		Upgrade:     addLoginSourceIDToForgejoAuthToken,
	})
}

func addLoginSourceIDToForgejoAuthToken(x *xorm.Engine) error {
	type ForgejoAuthToken struct {
		LoginSourceID int64 `xorm:"INDEX NOT NULL DEFAULT 0"`
	}
	_, err := x.SyncWithOptions(xorm.SyncOptions{IgnoreDropIndices: true}, new(ForgejoAuthToken))
	return err
}
