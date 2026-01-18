// Copyright 2026 The Forgejo Authors. All rights reserved.
// SPDX-License-Identifier: GPL-3.0-or-later

package project

import (
	auth_model "forgejo.org/models/auth"
	repo_model "forgejo.org/models/repo"
	"forgejo.org/models/unit"
	user_model "forgejo.org/models/user"
	apiv1_permissions "forgejo.org/routers/api/v1/permissions"
	f3_permissions "forgejo.org/services/f3/permissions"
	f3_permissions_api "forgejo.org/services/f3/permissions/api"
)

func Get(repo *repo_model.Repository) f3_permissions.CheckFunc {
	return func(permissionsCtx apiv1_permissions.Context) {
		f3_permissions.SetRepositoryFromID(permissionsCtx, repo.ID)
		f3_permissions_api.TokenRequiresScopes(permissionsCtx, auth_model.Read, auth_model.AccessTokenScopeCategoryRepository)
		f3_permissions_api.RepoAccess(permissionsCtx)
		f3_permissions_api.CheckTokenPublicOnly(permissionsCtx, nil)
		f3_permissions_api.ReqAnyRepoReader(permissionsCtx)
	}
}

func PutUser(repo *repo_model.Repository) f3_permissions.CheckFunc {
	return func(permissionsCtx apiv1_permissions.Context) {
		f3_permissions_api.TokenRequiresScopes(permissionsCtx, auth_model.Write, auth_model.AccessTokenScopeCategoryUser)
		f3_permissions_api.ReqToken(permissionsCtx)
		f3_permissions_api.TokenRequiresScopes(permissionsCtx, auth_model.Write, auth_model.AccessTokenScopeCategoryRepository)
	}
}

func PutOrganization(owner *user_model.User, repo *repo_model.Repository) f3_permissions.CheckFunc {
	return func(permissionsCtx apiv1_permissions.Context) {
		f3_permissions_api.TokenRequiresScopes(permissionsCtx, auth_model.Write, auth_model.AccessTokenScopeCategoryOrganization)
		f3_permissions_api.CheckTokenPublicOnly(permissionsCtx, owner)
		f3_permissions_api.ReqToken(permissionsCtx)
	}
}

func PutFork(repo *repo_model.Repository, organizationName *string) f3_permissions.CheckFunc {
	return func(permissionsCtx apiv1_permissions.Context) {
		f3_permissions.SetRepositoryFromID(permissionsCtx, repo.ID)
		f3_permissions_api.TokenRequiresScopes(permissionsCtx, auth_model.Read, auth_model.AccessTokenScopeCategoryRepository)
		f3_permissions_api.RepoAccess(permissionsCtx)
		f3_permissions_api.CheckTokenPublicOnly(permissionsCtx, nil)
		f3_permissions_api.ReqToken(permissionsCtx)
		f3_permissions_api.ReqRepoReader(permissionsCtx, unit.TypeCode)
		f3_permissions_api.CheckForkDestination(permissionsCtx, organizationName)
	}
}
