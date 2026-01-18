// Copyright 2026 The Forgejo Authors. All rights reserved.
// SPDX-License-Identifier: GPL-3.0-or-later

package api

var permissionsCheckCalled []string

func ResetPermissionsCheckCalled() {
	permissionsCheckCalled = make([]string, 0, 10)
}

func GetPermissionsCheckCalled() []string {
	return permissionsCheckCalled
}

func AddPermissionsCheckCall(f string) {
	permissionsCheckCalled = append(permissionsCheckCalled, f)
}
