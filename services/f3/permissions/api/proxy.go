// Copyright 2026 The Forgejo Authors. All rights reserved.
// SPDX-License-Identifier: GPL-3.0-or-later

package api

import (
	"fmt"

	auth_model "forgejo.org/models/auth"
	issues_model "forgejo.org/models/issues"
	"forgejo.org/models/unit"
	user_model "forgejo.org/models/user"
	"forgejo.org/modules/setting"
	apiv1_permissions "forgejo.org/routers/api/v1/permissions"
	f3_permissions_errors "forgejo.org/services/f3/permissions/errors"
)

func Authorization(ctx apiv1_permissions.Context) {
	panicIfStatusSet(ctx, apiv1_permissions.APIAuthorization)
}

func RepoAccess(ctx apiv1_permissions.Context) {
	proxy(ctx, apiv1_permissions.RepoAccess, "v1.repoAccess")
}

func CheckTokenPublicOnly(ctx apiv1_permissions.Context, owner *user_model.User) {
	var user, org *user_model.User
	if owner != nil && owner.IsOrganization() {
		org = owner
	} else {
		user = owner
	}
	apiv1_permissions.CheckTokenPublicOnly(ctx, user, org, nil)
	if ctx.WrittenStatus() != 0 {
		panic(ctx.GetError())
	}
	if setting.IsInTesting {
		AddPermissionsCheckCall("v1.checkTokenPublicOnly")
	}
}

func ReqRepoReader(ctx apiv1_permissions.Context, unitType unit.Type) {
	apiv1_permissions.ReqRepoReader(ctx, unitType)
	if ctx.WrittenStatus() != 0 {
		panic(ctx.GetError())
	}
	if setting.IsInTesting {
		AddPermissionsCheckCall(fmt.Sprintf("v1.reqRepoReader%s", unitType))
	}
}

func CheckForkDestination(ctx apiv1_permissions.Context, organizationName *string) {
	apiv1_permissions.CheckForkDestination(ctx, organizationName)
	if ctx.WrittenStatus() != 0 {
		panic(ctx.GetError())
	}
	if setting.IsInTesting {
		AddPermissionsCheckCall("v1.checkForkDestination")
	}
}

func ReqAnyRepoReader(ctx apiv1_permissions.Context) {
	proxy(ctx, apiv1_permissions.ReqAnyRepoReader, "v1.reqAnyRepoReader")
}

func MustEnableIssuesOrPulls(ctx apiv1_permissions.Context) {
	proxy(ctx, apiv1_permissions.ReqAnyRepoReader, "v1.mustEnableIssuesOrPulls")
}

func ReqToken(ctx apiv1_permissions.Context) {
	proxy(ctx, apiv1_permissions.ReqToken, "v1.reqToken")
}

func TokenRequiresScopes(ctx apiv1_permissions.Context, level auth_model.AccessTokenScopeLevel, categories ...auth_model.AccessTokenScopeCategory) {
	apiv1_permissions.TokenRequiresScopes(ctx, level, categories...)
	if ctx.WrittenStatus() != 0 {
		panic(ctx.GetError())
	}
	if setting.IsInTesting {
		AddPermissionsCheckCall("v1.tokenRequiresScopes" + apiv1_permissions.RequiredScopesToString(categories...))
	}
}

func TokenRequiresRepoOwnerScope(ctx apiv1_permissions.Context, owner *user_model.User, level auth_model.AccessTokenScopeLevel) {
	apiv1_permissions.TokenRequiresRepoOwnerScope(ctx, owner, level)
	if ctx.WrittenStatus() != 0 {
		panic(ctx.GetError())
	}
	if setting.IsInTesting {
		AddPermissionsCheckCall("v1.tokenRequiresRepoOwnerScope")
	}
}

func ReqValidCommentID(ctx apiv1_permissions.Context, issueID int64, comment *issues_model.Comment) {
	if comment.IssueID != issueID {
		panic(f3_permissions_errors.NewNotFound("comment %d issueID %d=%d", comment.ID, comment.Issue.RepoID, comment.IssueID, issueID))
	}
	apiv1_permissions.ReqValidCommentID(ctx, comment)
	if ctx.WrittenStatus() != 0 {
		panic(ctx.GetError())
	}
	if setting.IsInTesting {
		AddPermissionsCheckCall("v1.reqValidCommentID")
	}
}

func MustEnableLocalIssuesIfIsIssue(ctx apiv1_permissions.Context, index int64) {
	apiv1_permissions.MustEnableLocalIssuesIfIsIssue(ctx, index)
	if ctx.WrittenStatus() != 0 {
		panic(ctx.GetError())
	}
	if setting.IsInTesting {
		AddPermissionsCheckCall("v1.mustEnableLocalIssuesIfIsIssue")
	}
}

func proxy(ctx apiv1_permissions.Context, f func(apiv1_permissions.Context), name string) {
	panicIfStatusSet(ctx, f)
	if setting.IsInTesting {
		AddPermissionsCheckCall(name)
	}
}

func panicIfStatusSet(ctx apiv1_permissions.Context, f func(apiv1_permissions.Context)) {
	f(ctx)
	if ctx.WrittenStatus() != 0 {
		panic(ctx.GetError())
	}
}
