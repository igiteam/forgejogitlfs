// Copyright 2026 The Forgejo Authors. All rights reserved.
// SPDX-License-Identifier: GPL-3.0-or-later

package permissions

import (
	repo_model "forgejo.org/models/repo"
	apiv1_permissions "forgejo.org/routers/api/v1/permissions"
	f3_permissions_errors "forgejo.org/services/f3/permissions/errors"
)

func SetRepositoryFromID(permissionsCtx apiv1_permissions.Context, repoID int64) {
	if repo := permissionsCtx.GetRepository(); repo != nil && repo.ID == repoID {
		return
	}
	repository, err := repo_model.GetRepositoryByID(permissionsCtx.GetContext(), repoID)
	if err != nil {
		panic(f3_permissions_errors.NewNotFound("repository %d: %v", repoID, err))
	}
	permissionsCtx.SetRepository(repository)
}
