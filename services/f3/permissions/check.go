// Copyright 2026 The Forgejo Authors. All rights reserved.
// SPDX-License-Identifier: GPL-3.0-or-later

package permissions

import (
	"context"

	"forgejo.org/modules/setting"
	apiv1_permissions "forgejo.org/routers/api/v1/permissions"
	f3_context "forgejo.org/services/f3/context"
	f3_permissions_api "forgejo.org/services/f3/permissions/api"
)

type CheckFunc func(apiv1_permissions.Context)

func Check(ctx context.Context, f CheckFunc, methodsAndPattern string) {
	permissionsCtx := f3_context.Get(ctx)
	if permissionsCtx == nil {
		panic("no F3 context")
	}
	if setting.IsInTesting {
		f3_permissions_api.ResetPermissionsCheckCalled()
	}
	f(permissionsCtx)
}
