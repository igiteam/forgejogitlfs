// Copyright 2026 The Forgejo Authors. All rights reserved.
// SPDX-License-Identifier: GPL-3.0-or-later

package user_test

import (
	"testing"

	"forgejo.org/models/db"
	"forgejo.org/models/unittest"
	user_model "forgejo.org/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsUserLinkedToLoginSource(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())

	user := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})

	const primarySource int64 = 7
	const linkedSource int64 = 8
	const unrelatedSource int64 = 9

	user.LoginSource = primarySource
	require.NoError(t, user_model.LinkExternalToUser(db.DefaultContext, user, &user_model.ExternalLoginUser{
		ExternalID:    "ext-user",
		UserID:        user.ID,
		LoginSourceID: linkedSource,
	}))

	t.Run("primary login source matches", func(t *testing.T) {
		linked, err := user_model.IsUserLinkedToLoginSource(db.DefaultContext, user, primarySource)
		require.NoError(t, err)
		assert.True(t, linked)
	})

	t.Run("external_login_user link matches", func(t *testing.T) {
		linked, err := user_model.IsUserLinkedToLoginSource(db.DefaultContext, user, linkedSource)
		require.NoError(t, err)
		assert.True(t, linked)
	})

	t.Run("no match", func(t *testing.T) {
		linked, err := user_model.IsUserLinkedToLoginSource(db.DefaultContext, user, unrelatedSource)
		require.NoError(t, err)
		assert.False(t, linked)
	})
}
