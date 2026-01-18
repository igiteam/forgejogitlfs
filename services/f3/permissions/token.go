// Copyright 2026 The Forgejo Authors. All rights reserved.
// SPDX-License-Identifier: GPL-3.0-or-later

package permissions

import (
	"fmt"

	auth_model "forgejo.org/models/auth"
	user_model "forgejo.org/models/user"
	"forgejo.org/modules/optional"
	apiv1_permissions "forgejo.org/routers/api/v1/permissions"
	"forgejo.org/services/auth"
	"forgejo.org/services/authz"
	f3_permissions_api "forgejo.org/services/f3/permissions/api"
)

var _ auth.AuthenticationResult = &accessTokenAuthenticationResult{}

type accessTokenAuthenticationResult struct {
	*auth.BaseAuthenticationResult
	user    *user_model.User
	scope   auth_model.AccessTokenScope
	reducer authz.AuthorizationReducer
}

func (r *accessTokenAuthenticationResult) User() *user_model.User {
	return r.user
}

func (r *accessTokenAuthenticationResult) Scope() optional.Option[auth_model.AccessTokenScope] {
	return optional.Some(r.scope)
}

func (r *accessTokenAuthenticationResult) Reducer() authz.AuthorizationReducer {
	return r.reducer
}

func SetToken(permissionsCtx apiv1_permissions.Context, authToken string) {
	token, err := auth_model.GetAccessTokenBySHA(permissionsCtx.GetContext(), authToken)
	if err != nil {
		panic(fmt.Errorf("GetAccessTokenBySha: %v", err))
	}

	u, err := user_model.GetUserByID(permissionsCtx.GetContext(), token.UID)
	if err != nil {
		panic(err)
	}

	if err = token.UpdateLastUsed(permissionsCtx.GetContext()); err != nil {
		panic(fmt.Errorf("UpdateLastUsed: %v", err))
	}

	permissionsCtx.SetDoer(u)
	permissionsCtx.SetIsSigned(true)
	permissionsCtx.SetToken(token)

	tokenReducer, err := authz.GetAuthorizationReducerForAccessToken(permissionsCtx.GetContext(), token)
	if err != nil {
		panic(fmt.Errorf("authz.GetAuthorizationReducerForAccessToken: %v", err))
	}

	permissionsCtx.SetAuthentication(&accessTokenAuthenticationResult{user: u, scope: token.Scope, reducer: tokenReducer})

	f3_permissions_api.Authorization(permissionsCtx)
}
