package main

type portableShellObservation struct {
	window uintptr
	pid    uint32
}

func portableShellUnchanged(first, now portableShellObservation) bool {
	return first.window != 0 && first.pid != 0 && first == now
}

const (
	portablePrimaryToken          = 1
	portableImpersonationToken    = 2
	portableSecurityImpersonation = 2
	portableLimitedElevationType  = 3
	portableMediumIntegritySID    = "S-1-16-8192"
)

type portableShellTokenClaims struct {
	sid, integrity                                                              string
	session, tokenType, level, elevation, elevationType, appContainer, uiAccess uint32
	ordinaryPrivileges, adminChecked, adminMember                               bool
}

func portableShellTokenAllowed(c portableShellTokenClaims, expectedSID string, expectedSession uint32, duplicated bool) bool {
	if expectedSID == "" || expectedSession == 0 || c.sid != expectedSID || c.session != expectedSession ||
		c.integrity != portableMediumIntegritySID || c.elevation != 0 ||
		c.elevationType != portableLimitedElevationType || c.appContainer != 0 || c.uiAccess != 0 ||
		!c.ordinaryPrivileges || c.adminMember {
		return false
	}
	if duplicated {
		return c.tokenType == portableImpersonationToken && c.level == portableSecurityImpersonation && c.adminChecked
	}
	return c.tokenType == portablePrimaryToken
}

// Never retry a file operation after its callback began, even if it failed.
// Replacing or restoring a file is not an idempotent permission probe.
func portableTryAlternateToken(linked func() (entered bool, err error), shell func() error) error {
	entered, err := linked()
	if entered || err == nil {
		return err
	}
	return shell()
}
