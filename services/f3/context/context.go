// Copyright 2026 Forgejo Authors
// SPDX-License-Identifier: MIT

package context

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	auth_model "forgejo.org/models/auth"
	org_model "forgejo.org/models/organization"
	access_model "forgejo.org/models/perm/access"
	repo_model "forgejo.org/models/repo"
	user_model "forgejo.org/models/user"
	apiv1_permissions "forgejo.org/routers/api/v1/permissions"
	"forgejo.org/services/auth"
	"forgejo.org/services/authz"
	f3_permissions_errors "forgejo.org/services/f3/permissions/errors"
)

type key int

type F3 struct {
	Ctx               context.Context
	SendNotifications bool
	Permissions
}

func (o *F3) GetContext() context.Context {
	return o.Ctx
}

func (o *F3) SetSendNotifications(sendNotifications bool) {
	o.SendNotifications = sendNotifications
}

func (o *F3) GetSendNotifications() bool {
	return o.SendNotifications
}

var _ apiv1_permissions.Context = &F3{}

const (
	f3Key key = iota + 1
)

func WithF3(ctx context.Context) context.Context {
	return context.WithValue(ctx, f3Key, &F3{
		Ctx: ctx,
	})
}

type Permissions struct {
	Token                   *auth_model.AccessToken
	Doer                    *user_model.User
	IsSigned                bool
	Team                    *org_model.Team
	Authentication          auth.AuthenticationResult
	requiredScopeCategories []auth_model.AccessTokenScopeCategory
	Reducer                 authz.AuthorizationReducer
	PublicOnly              bool
	Repository              *repo_model.Repository
	Permission              *access_model.Permission

	status  int
	message string
}

func Get(ctx context.Context) *F3 {
	if value := ctx.Value(f3Key); value != nil {
		return value.(*F3)
	}
	return nil
}

func (o *Permissions) GetRepository() *repo_model.Repository {
	return o.Repository
}

func (o *Permissions) SetRepository(repository *repo_model.Repository) {
	o.Repository = repository
}

func (o *Permissions) GetPermission() *access_model.Permission {
	return o.Permission
}

func (o *Permissions) SetPermission(permission *access_model.Permission) {
	o.Permission = permission
}

func (o *Permissions) GetToken() *auth_model.AccessToken {
	return o.Token
}

func (o *Permissions) SetToken(token *auth_model.AccessToken) {
	o.Token = token
}

func (o *Permissions) GetDoer() *user_model.User {
	return o.Doer
}

func (o *Permissions) SetDoer(doer *user_model.User) {
	o.Doer = doer
}

func (o *Permissions) GetIsSigned() bool {
	return o.IsSigned
}

func (o *Permissions) SetIsSigned(isSigned bool) {
	o.IsSigned = isSigned
}

func (o *Permissions) GetTeam() *org_model.Team {
	return o.Team
}

func (o *Permissions) SetTeam(team *org_model.Team) {
	o.Team = team
}

func (o *Permissions) GetPublicOnly() bool {
	return o.PublicOnly
}

func (o *Permissions) SetPublicOnly(publicOnly bool) {
	o.PublicOnly = publicOnly
}

func (o *Permissions) GetReducer() authz.AuthorizationReducer {
	return o.Reducer
}

func (o *Permissions) SetReducer(reducer authz.AuthorizationReducer) {
	o.Reducer = reducer
}

func (o *Permissions) GetAuthentication() auth.AuthenticationResult {
	return o.Authentication
}

func (o *Permissions) SetAuthentication(authentication auth.AuthenticationResult) {
	o.Authentication = authentication
}

func (o *Permissions) GetRequiredScopeCategories() []auth_model.AccessTokenScopeCategory {
	return o.requiredScopeCategories
}

func (o *Permissions) SetRequiredScopeCategories(requiredScopeCategories []auth_model.AccessTokenScopeCategory) {
	o.requiredScopeCategories = requiredScopeCategories
}

func (o *Permissions) GetError() error {
	if o.status == 0 {
		return nil
	}
	switch o.status {
	case http.StatusNotFound:
		return f3_permissions_errors.NewNotFound(o.message)
	case http.StatusUnauthorized:
		return f3_permissions_errors.NewUnauthorized(o.message)
	case http.StatusForbidden:
		return f3_permissions_errors.NewForbidden(o.message)
	default:
		return f3_permissions_errors.NewServer(o.message)
	}
}

func (o *Permissions) Error(status int, title string, obj any) {
	var message string
	if err, ok := obj.(error); ok {
		message = err.Error()
	} else {
		message = fmt.Sprintf("%s", obj)
	}
	o.status = status
	o.message = fmt.Sprintf("%s: %s", title, message)
}

func (o *Permissions) NotFound(objs ...any) {
	errors := make([]string, 0)
	message := "Not Found"
	for _, obj := range objs {
		// Ignore nil
		if obj == nil {
			continue
		}

		if err, ok := obj.(error); ok {
			errors = append(errors, err.Error())
		} else {
			message = obj.(string)
		}
	}
	o.Error(http.StatusNotFound, message, strings.Join(errors, ","))
}

func (o *Permissions) InternalServerError(err error) {
	o.Error(http.StatusInternalServerError, "InternalServerError", err.Error())
}

func (o *Permissions) WrittenStatus() int {
	return o.status
}
