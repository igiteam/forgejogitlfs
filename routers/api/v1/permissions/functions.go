// Copyright 2026 The Forgejo Authors. All rights reserved.
// SPDX-License-Identifier: GPL-3.0-or-later

package permissions

import (
	"fmt"
	"net/http"
	"slices"

	actions_model "forgejo.org/models/actions"
	auth_model "forgejo.org/models/auth"
	issues_model "forgejo.org/models/issues"
	"forgejo.org/models/organization"
	"forgejo.org/models/perm"
	access_model "forgejo.org/models/perm/access"
	"forgejo.org/models/unit"
	user_model "forgejo.org/models/user"
	"forgejo.org/modules/log"
	api "forgejo.org/modules/structs"
	"forgejo.org/services/authz"
)

func APIAuthorization(ctx Context) {
	if hasScope, scope := ctx.GetAuthentication().Scope().Get(); hasScope {
		publicOnly, err := scope.PublicOnly()
		if err != nil {
			ctx.Error(http.StatusForbidden, "tokenRequiresScope", "parsing public resource scope failed: "+err.Error())
			return
		}
		ctx.SetPublicOnly(publicOnly)
	}

	reducer := ctx.GetAuthentication().Reducer()
	if reducer != nil {
		ctx.SetReducer(reducer)
	} else {
		// No Reducer will be populated if the auth method wasn't an PAT.  In this case, we populate `ctx.Reducer` so no
		// nil checks are needed, and we respect the scope `PublicOnly()` so that it it's safe to just rely on
		// `ctx.Reducer` to account for public-only access:
		if ctx.GetPublicOnly() {
			ctx.SetReducer(&authz.PublicReposAuthorizationReducer{})
		} else {
			ctx.SetReducer(&authz.AllAccessAuthorizationReducer{})
		}
	}
}

func ReqValidCommentID(ctx Context, comment *issues_model.Comment) {
	if comment.Issue == nil || comment.Issue.RepoID != ctx.GetRepository().ID {
		ctx.NotFound()
		return
	}

	if !ctx.GetPermission().CanReadIssuesOrPulls(comment.Issue.IsPull) {
		ctx.NotFound()
		return
	}
}

func ReqToken(ctx Context) {
	// If actions token is present
	if ctx.GetAuthentication().ActionsTaskID().Has() {
		return
	}

	if ctx.GetIsSigned() {
		return
	}
	ctx.Error(http.StatusUnauthorized, "reqToken", "token is required")
}

func MustNotBeArchived(ctx Context) {
	if ctx.GetRepository().IsArchived {
		ctx.Error(http.StatusLocked, "RepoArchived", fmt.Errorf("%s is archived", ctx.GetRepository().LogString()))
	}
}

func MustEnableIssuesOrPulls(ctx Context) {
	if !ctx.GetPermission().CanRead(unit.TypeIssues) &&
		(!ctx.GetRepository().CanEnablePulls() || !ctx.GetPermission().CanRead(unit.TypePullRequests)) {
		if ctx.GetRepository().CanEnablePulls() && log.IsTrace() {
			if ctx.GetIsSigned() {
				log.Trace("Permission Denied: User %-v cannot read %-v and %-v in Repo %-v\n"+
					"User in Repo has Permissions: %-+v",
					ctx.GetDoer(),
					unit.TypeIssues,
					unit.TypePullRequests,
					ctx.GetRepository(),
					ctx.GetPermission())
			} else {
				log.Trace("Permission Denied: Anonymous user cannot read %-v and %-v in Repo %-v\n"+
					"Anonymous user in Repo has Permissions: %-+v",
					unit.TypeIssues,
					unit.TypePullRequests,
					ctx.GetRepository(),
					ctx.GetPermission())
			}
		}
		ctx.NotFound()
	}
}

func ReqAnyRepoReader(ctx Context) {
	if !ctx.GetPermission().HasAccess() && !IsUserSiteAdmin(ctx) {
		ctx.Error(http.StatusForbidden, "reqAnyRepoReader", "user should have any permission to read repository or permissions of site admin")
		return
	}
}

func TokenRequiresRepoOwnerScope(ctx Context, owner *user_model.User, requiredScopeLevel auth_model.AccessTokenScopeLevel) {
	var category auth_model.AccessTokenScopeCategory
	if owner.IsOrganization() {
		category = auth_model.AccessTokenScopeCategoryOrganization
	} else {
		category = auth_model.AccessTokenScopeCategoryUser
	}
	TokenRequiresScopes(ctx, requiredScopeLevel, category)
}

func CheckForkDestination(ctx Context, organizationName *string) {
	if organizationName == nil {
		return
	}
	org, err := organization.GetOrgByName(ctx.GetContext(), *organizationName)
	if err != nil {
		if organization.IsErrOrgNotExist(err) {
			ctx.Error(http.StatusUnprocessableEntity, "", err)
		} else {
			ctx.Error(http.StatusInternalServerError, "GetOrgByName", err)
		}
		return
	}
	isMember, err := org.IsOrgMember(ctx.GetContext(), ctx.GetDoer().ID)
	if err != nil {
		ctx.Error(http.StatusInternalServerError, "IsOrgMember", err)
		return
	} else if !isMember {
		ctx.Error(http.StatusForbidden, "isMemberNot", fmt.Sprintf("User is no Member of Organisation '%s'", org.Name))
		return
	}
}

func ReqRepoReader(ctx Context, unitType unit.Type) {
	if !ctx.GetRepository().UnitEnabled(ctx.GetContext(), unitType) {
		ctx.NotFound()
		return
	}
	if !ctx.GetPermission().CanRead(unitType) && !IsUserRepoAdmin(ctx) && !IsUserSiteAdmin(ctx) {
		ctx.Error(http.StatusForbidden, "reqRepoReader", "user should have specific read permission or be a repo admin or a site admin")
		return
	}
}

func TokenRequiresScopes(ctx Context, requiredScopeLevel auth_model.AccessTokenScopeLevel, requiredScopeCategories ...auth_model.AccessTokenScopeCategory) {
	// no scope required
	if len(requiredScopeCategories) == 0 {
		return
	}

	// Need OAuth2 token to be present.
	hasScope, scope := ctx.GetAuthentication().Scope().Get()
	if !hasScope {
		return
	}

	// get the required scope for the given access level and category
	requiredScopes := auth_model.GetRequiredScopes(requiredScopeLevel, requiredScopeCategories...)
	allow, err := scope.HasScope(requiredScopes...)
	if err != nil {
		ctx.Error(http.StatusForbidden, "tokenRequiresScope", "checking scope failed: "+err.Error())
		return
	}

	if !allow {
		ctx.Error(http.StatusForbidden, "tokenRequiresScope", fmt.Sprintf("token does not have at least one of required scope(s): %v", requiredScopes))
		return
	}

	ctx.SetRequiredScopeCategories(requiredScopeCategories)
}

func CheckTokenPublicOnly(ctx Context, user, org, packageOwner *user_model.User) {
	if !ctx.GetPublicOnly() {
		return
	}

	requiredScopeCategories := ctx.GetRequiredScopeCategories()
	if len(requiredScopeCategories) == 0 {
		return
	}

	// public Only permission check
	switch {
	case auth_model.ContainsCategory(requiredScopeCategories, auth_model.AccessTokenScopeCategoryRepository):
		if ctx.GetRepository() != nil && ctx.GetRepository().IsPrivate {
			ctx.Error(http.StatusForbidden, "reqToken", "token scope is limited to public repos")
			return
		}
	case auth_model.ContainsCategory(requiredScopeCategories, auth_model.AccessTokenScopeCategoryIssue):
		if ctx.GetRepository() != nil && ctx.GetRepository().IsPrivate {
			ctx.Error(http.StatusForbidden, "reqToken", "token scope is limited to public issues")
			return
		}
	case auth_model.ContainsCategory(requiredScopeCategories, auth_model.AccessTokenScopeCategoryOrganization):
		if org != nil && org.Visibility != api.VisibleTypePublic {
			ctx.Error(http.StatusForbidden, "reqToken", "token scope is limited to public orgs")
			return
		}
		if user != nil && user.IsOrganization() && user.Visibility != api.VisibleTypePublic {
			ctx.Error(http.StatusForbidden, "reqToken", "token scope is limited to public orgs")
			return
		}
	case auth_model.ContainsCategory(requiredScopeCategories, auth_model.AccessTokenScopeCategoryUser):
		if user != nil && user.IsUser() && user.Visibility != api.VisibleTypePublic {
			ctx.Error(http.StatusForbidden, "reqToken", "token scope is limited to public users")
			return
		}
	case auth_model.ContainsCategory(requiredScopeCategories, auth_model.AccessTokenScopeCategoryActivityPub):
		if user != nil && user.IsUser() && user.Visibility != api.VisibleTypePublic {
			ctx.Error(http.StatusForbidden, "reqToken", "token scope is limited to public activitypub")
			return
		}
	case auth_model.ContainsCategory(requiredScopeCategories, auth_model.AccessTokenScopeCategoryNotification):
		if ctx.GetRepository() != nil && ctx.GetRepository().IsPrivate {
			ctx.Error(http.StatusForbidden, "reqToken", "token scope is limited to public notifications")
			return
		}
	case auth_model.ContainsCategory(requiredScopeCategories, auth_model.AccessTokenScopeCategoryPackage):
		if packageOwner != nil && packageOwner.Visibility.IsPrivate() {
			ctx.Error(http.StatusForbidden, "reqToken", "token scope is limited to public packages")
			return
		}
	}
}

func RepoAccess(ctx Context) {
	if ctx.GetDoer() != nil && ctx.GetDoer().ID == user_model.ActionsUserID && ctx.GetAuthentication().ActionsTaskID().Has() {
		_, taskID := ctx.GetAuthentication().ActionsTaskID().Get()
		task, err := actions_model.GetTaskByID(ctx.GetContext(), taskID)
		if err != nil {
			ctx.Error(http.StatusInternalServerError, "actions_model.GetTaskByID", err)
			return
		}
		if task.RepoID != ctx.GetRepository().ID {
			ctx.NotFound()
			return
		}

		if task.IsForkPullRequest {
			ctx.GetPermission().AccessMode = perm.AccessModeRead
		} else {
			ctx.GetPermission().AccessMode = perm.AccessModeWrite
		}

		if err := ctx.GetRepository().LoadUnits(ctx.GetContext()); err != nil {
			ctx.Error(http.StatusInternalServerError, "LoadUnits", err)
			return
		}
		ctx.GetPermission().Units = ctx.GetRepository().Units
		ctx.GetPermission().UnitsMode = make(map[unit.Type]perm.AccessMode)
		for _, u := range ctx.GetRepository().Units {
			ctx.GetPermission().UnitsMode[u.Type] = ctx.GetPermission().AccessMode
		}
	} else {
		permission, err := access_model.GetUserRepoPermissionWithReducer(ctx.GetContext(), ctx.GetRepository(), ctx.GetDoer(), ctx.GetReducer())
		if err != nil {
			ctx.Error(http.StatusInternalServerError, "GetUserRepoPermissionWithReducer", err)
			return
		}
		ctx.SetPermission(&permission)
	}

	if !ctx.GetPermission().HasAccess() {
		ctx.NotFound()
		return
	}
}

func MustEnableLocalIssuesIfIsIssue(ctx Context, index int64) {
	if ctx.GetRepository().UnitEnabled(ctx.GetContext(), unit.TypeIssues) {
		return
	}

	issue, err := issues_model.GetIssueByIndex(ctx.GetContext(), ctx.GetRepository().ID, index)
	if err != nil {
		if issues_model.IsErrIssueNotExist(err) {
			ctx.NotFound()
		} else {
			ctx.Error(http.StatusInternalServerError, "GetIssueByIndex", err)
		}
		return
	}
	if !issue.IsPull {
		ctx.NotFound()
		return
	}
}

func IsUserSiteAdmin(ctx Context) bool {
	if !ctx.GetReducer().AllowAdminOverride() {
		return false
	}
	return ctx.GetIsSigned() && ctx.GetDoer().IsAdmin
}

func IsUserRepoAdmin(ctx Context) bool {
	if !ctx.GetReducer().AllowAdminOverride() {
		return false
	}
	return ctx.GetPermission().IsAdmin()
}

func IsUserRepoWriter(ctx Context, unitTypes []unit.Type) bool {
	return slices.ContainsFunc(unitTypes, ctx.GetPermission().CanWrite)
}
