// Copyright 2026 The Forgejo Authors. All rights reserved.
// SPDX-License-Identifier: GPL-3.0-or-later

package permissions

import (
	"slices"
	"strings"

	"forgejo.org/models/unit"
)

func UnitsToString(unitTypes ...unit.Type) string {
	var units []string
	for _, unit := range unitTypes {
		units = append(units, unit.String())
	}
	slices.Sort(units)
	return strings.Join(units, " ")
}
