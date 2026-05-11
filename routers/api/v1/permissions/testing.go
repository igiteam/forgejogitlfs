// Copyright 2026 The Forgejo Authors. All rights reserved.
// SPDX-License-Identifier: GPL-3.0-or-later

package permissions

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"forgejo.org/modules/container"
	"forgejo.org/modules/log"
	"forgejo.org/modules/web/routing"
)

func permissionsMiddleware(m any) string {
	name := routing.GetFuncShortName(m)
	fn := reflect.ValueOf(m)
	if fn.Type().Kind() == reflect.Struct {
		s := m.(routing.HandlerWithTag)
		m = s.Handler
		name += " " + s.Tag
		fn = reflect.ValueOf(m)
	}
	if fn.Type().Kind() != reflect.Func {
		panic(fmt.Sprintf("handler must be a function, but got %s", fn.Type()))
	}
	if fn.Type().NumIn() != 1 {
		return ""
	}
	permissionsContext := reflect.TypeFor[Context]()
	argTyp := fn.Type().In(0)
	if argTyp != permissionsContext {
		return ""
	}
	return name
}

var (
	methodsAndPatternToPermissions = make(map[string]string, 200)
	methodsAndPatternToMiddleware  = make(map[string]container.Set[string], 200)
)

func ShowPermissions(t *testing.T) {
	t.Helper()
	t.Logf("API endpoints: %d", len(methodsAndPatternToPermissions))
	middlewareSequence := container.SetOf[string]()
	middlewares := container.SetOf[string]()
	for _, permissions := range methodsAndPatternToPermissions {
		middlewareSequence.Add(permissions)
		for middleware := range strings.SplitSeq(permissions, ",") {
			middlewares.Add(middleware)
		}
	}
	t.Logf("unique permissions sequences: %d", len(middlewareSequence))
	for _, sequence := range middlewareSequence.Values() {
		t.Logf("%s", sequence)
	}
	t.Logf("middlewares: %d", len(middlewares))
	for _, middleware := range middlewares.Values() {
		t.Logf("%s", middleware)
	}
}

func CollectPermissionsMiddlewares(h1, h2 []any, methods, pattern string) {
	var middlewares []any
	middlewares = append(middlewares, h1...)
	middlewares = append(middlewares, h2...)
	knownPermissions := container.SetOf[string]()
	knownMiddlewares := container.SetOf[string]()
	var permissions []string
	for _, m := range middlewares[:len(middlewares)-1] {
		if m != nil {
			if name := permissionsMiddleware(m); name != "" {
				if knownPermissions.Contains(name) {
					continue
				}
				permissions = append(permissions, name)
				knownPermissions.Add(name)
			} else {
				knownMiddlewares.Add(routing.GetFuncShortName(m))
			}
		}
	}
	if len(permissions) == 0 {
		return
	}
	functionName := routing.GetFuncShortName(h2[len(h2)-1])
	permissionsString := strings.Join(permissions, ",")
	methodsAndPattern := methods + " " + pattern
	if existingPermissions, has := methodsAndPatternToPermissions[pattern]; has && existingPermissions != permissionsString {
		panic(fmt.Errorf("function %s is invoked for %s with different permissions %s != %s", functionName, methodsAndPattern, existingPermissions, permissionsString))
	}
	methodsAndPatternToPermissions[methodsAndPattern] = permissionsString
	log.Debug("%s: permissions %v for function %v", methodsAndPattern, permissionsString, functionName)
	methodsAndPatternToMiddleware[methodsAndPattern] = knownMiddlewares
	log.Debug("%s: middlewares %v for function %v", methodsAndPattern, knownMiddlewares.Values(), functionName)
}

func MustMatch(f any, permissions []string, methodsAndPattern string) {
	expectedPermissionsString, has := methodsAndPatternToPermissions[methodsAndPattern]
	if !has {
		panic(fmt.Errorf("%s not found", methodsAndPattern))
	}
	permissionsString := strings.Join(permissions, ",")
	if permissionsString != expectedPermissionsString {
		panic(fmt.Errorf("%s:%s: %s permissions functions were called instead of the expected %s", routing.GetFuncShortName(f), methodsAndPattern, permissionsString, expectedPermissionsString))
	}
}
