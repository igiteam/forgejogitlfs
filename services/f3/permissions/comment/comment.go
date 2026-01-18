// Copyright 2026 The Forgejo Authors. All rights reserved.
// SPDX-License-Identifier: GPL-3.0-or-later

package comment

import (
	auth_model "forgejo.org/models/auth"
	issues_model "forgejo.org/models/issues"
	apiv1_permissions "forgejo.org/routers/api/v1/permissions"
	f3_permissions "forgejo.org/services/f3/permissions"
	f3_permissions_api "forgejo.org/services/f3/permissions/api"
	f3_permissions_errors "forgejo.org/services/f3/permissions/errors"
)

func Get(repoID, issueID int64, comment *issues_model.Comment) f3_permissions.CheckFunc {
	return func(permissionsCtx apiv1_permissions.Context) {
		f3_permissions.SetRepositoryFromID(permissionsCtx, repoID)
		f3_permissions_api.TokenRequiresScopes(permissionsCtx, auth_model.Read, auth_model.AccessTokenScopeCategoryIssue)
		f3_permissions_api.RepoAccess(permissionsCtx)
		f3_permissions_api.CheckTokenPublicOnly(permissionsCtx, nil)
		f3_permissions_api.MustEnableIssuesOrPulls(permissionsCtx)
		if err := comment.LoadIssue(permissionsCtx.GetContext()); err != nil {
			panic(f3_permissions_errors.NewServer("comment.LoadIssue(%d): %w", comment.ID, err))
		}
		f3_permissions_api.ReqValidCommentID(permissionsCtx, issueID, comment)
		comment.Issue.Repo = permissionsCtx.GetRepository()
	}
}
