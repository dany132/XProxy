package main

import (
	"errors"
	"testing"
)

func TestPortableShellTokenIdentityPolicy(t *testing.T) {
	const sid = "S-1-5-21-1-2-3-1001"
	const session = 7
	base := portableShellTokenClaims{
		sid: sid, session: session, integrity: portableMediumIntegritySID,
		tokenType: portablePrimaryToken, elevationType: portableLimitedElevationType, ordinaryPrivileges: true,
	}
	if !portableShellTokenAllowed(base, sid, session, false) || portableShellTokenAllowed(base, sid, session, true) {
		t.Fatal("only a regular primary shell token may be duplicated")
	}
	token := base
	token.tokenType, token.level, token.adminChecked = portableImpersonationToken, portableSecurityImpersonation, true
	if !portableShellTokenAllowed(token, sid, session, true) || portableShellTokenAllowed(token, sid, session, false) {
		t.Fatal("only a checked impersonation duplicate may be used")
	}
	for name, edit := range map[string]func(*portableShellTokenClaims){
		"foreign-sid":              func(c *portableShellTokenClaims) { c.sid += "1" },
		"foreign-session":          func(c *portableShellTokenClaims) { c.session++ },
		"elevated":                 func(c *portableShellTokenClaims) { c.elevation = 1 },
		"full-elevation-type":      func(c *portableShellTokenClaims) { c.elevationType = 2 },
		"unfiltered-default-token": func(c *portableShellTokenClaims) { c.elevationType = 1 },
		"low-integrity":            func(c *portableShellTokenClaims) { c.integrity = "S-1-16-4096" },
		"high-integrity":           func(c *portableShellTokenClaims) { c.integrity = "S-1-16-12288" },
		"appcontainer":             func(c *portableShellTokenClaims) { c.appContainer = 1 },
		"uiaccess":                 func(c *portableShellTokenClaims) { c.uiAccess = 1 },
		"admin-enabled":            func(c *portableShellTokenClaims) { c.adminMember = true },
		"admin-check-missing":      func(c *portableShellTokenClaims) { c.adminChecked = false },
		"extra-privilege":          func(c *portableShellTokenClaims) { c.ordinaryPrivileges = false },
		"identification-only":      func(c *portableShellTokenClaims) { c.level = 1 },
		"delegation":               func(c *portableShellTokenClaims) { c.level = 3 },
		"wrong-token-type":         func(c *portableShellTokenClaims) { c.tokenType = portablePrimaryToken },
	} {
		t.Run(name, func(t *testing.T) {
			bad := token
			edit(&bad)
			if portableShellTokenAllowed(bad, sid, session, true) {
				t.Fatal("unconfirmed token accepted")
			}
		})
	}
	if portableShellTokenAllowed(token, "", session, true) || portableShellTokenAllowed(token, sid, 0, true) {
		t.Fatal("unknown expected SID or session accepted")
	}
}

func TestPortableShellObservationMustRemainExact(t *testing.T) {
	verified := portableShellObservation{window: 18, pid: 28}
	if !portableShellUnchanged(verified, verified) ||
		portableShellUnchanged(verified, portableShellObservation{window: 18, pid: 29}) ||
		portableShellUnchanged(verified, portableShellObservation{window: 19, pid: 28}) ||
		portableShellUnchanged(portableShellObservation{}, portableShellObservation{}) {
		t.Fatal("shell must remain exactly the same nonzero window/process")
	}
}

func TestPortableShellFallbackOnlyBeforeOperations(t *testing.T) {
	badToken := errors.New("linked token cannot impersonate")
	fileFailure := errors.New("operation failed after opening target")
	calls := 0
	fallback := func() error { calls++; return nil }
	if e := portableTryAlternateToken(func() (bool, error) { return false, badToken }, fallback); e != nil || calls != 1 {
		t.Fatal("eligible early rejection did not take exactly one fallback")
	}
	if e := portableTryAlternateToken(func() (bool, error) { return true, fileFailure }, fallback); e != fileFailure || calls != 1 {
		t.Fatal("failed file operation must not be retried under another token")
	}
	if e := portableTryAlternateToken(func() (bool, error) { return true, nil }, fallback); e != nil || calls != 1 {
		t.Fatal("successful linked action should not query another token")
	}
}
