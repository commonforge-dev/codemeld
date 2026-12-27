// Degradation of a failed permission grant to its in-memory form.
package permissions

// DegradeGrant returns the entry to keep active in memory when persisting a
// grant fails: the grant stays usable for the run but can never be re-persisted.
// A search grant has no in-memory form, so it degrades to the zero entry, which is no approval.
// requestPath is the resolved, cleaned absolute request directory (never "*").
func DegradeGrant(entry PermissionEntry, requestPath string) PermissionEntry {
	if IsSearchGrant(entry) {
		return PermissionEntry{}
	}
	degraded := entry
	degraded.GrantKind = grantKindSession
	if entry.GrantKind == grantKindGlobal {
		degraded.PathScope = requestPath
	}
	return degraded
}

// IsSearchGrant leaves out direct and literal grants with this subject: there web_search is a
// shell command, not the search tool.
func IsSearchGrant(entry PermissionEntry) bool {
	shell := entry.Kind == subjectKindDirect || entry.Kind == subjectKindLiteral
	return entry.Subject == "web_search" && (!shell || entry.HostScope != "")
}
