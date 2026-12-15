package config

import (
	"fmt"
	"net/url"
	"strings"
)

const mcpURLDetail = "url must start with https:// (http:// is accepted only for localhost, 127.0.0.1 and [::1])"

// Errors name keys and indexes only: a url or env value can carry a credential.
func validateMCPServers(path string, raw map[string]any) error {
	if err := uniqueMCPServerNames(mcpServerNames(path, raw)); err != nil {
		return err
	}
	list, _ := raw[mcpServersKey].([]any)
	for i, item := range list {
		m, _ := item.(map[string]any)
		if u, ok := m["url"].(string); ok && !allowedMCPURL(u) {
			return fmt.Errorf("%s: schema validation failed at %s.%d.url: %s", path, mcpServersKey, i, mcpURLDetail)
		}
	}
	return nil
}

func ValidateMCPServersAcross(sharedPath string, shared map[string]any, localPath string, local map[string]any) error {
	return uniqueMCPServerNames(append(mcpServerNames(sharedPath, shared), mcpServerNames(localPath, local)...))
}

type mcpServerName struct {
	path     string
	index    int
	name, id string
}

func mcpServerNames(path string, raw map[string]any) []mcpServerName {
	list, _ := raw[mcpServersKey].([]any)
	out := make([]mcpServerName, len(list))
	for i, item := range list {
		m, _ := item.(map[string]any)
		name, _ := m["name"].(string)
		id, _ := m["id"].(string)
		out[i] = mcpServerName{path: path, index: i, name: name, id: id}
	}
	return out
}

func uniqueMCPServerNames(entries []mcpServerName) error {
	names := map[string]mcpServerName{}
	ids := map[string]mcpServerName{}
	for _, e := range entries {
		if first, dup := names[e.name]; dup {
			return mcpServerConflict(e, "name", e.name, "is already declared%[2]s at %[1]s", first)
		}
		if first, dup := ids[e.name]; dup {
			return mcpServerConflict(e, "name", e.name, "is already the id of %[1]s%[2]s", first)
		}
		if e.id != "" {
			if first, dup := ids[e.id]; dup {
				return mcpServerConflict(e, "id", e.id, "is already declared%[2]s at %[1]s", first)
			}
			if first, dup := names[e.id]; dup {
				return mcpServerConflict(e, "id", e.id, "is already the name of %[1]s%[2]s", first)
			}
			ids[e.id] = e
		}
		names[e.name] = e
	}
	return nil
}

func mcpServerConflict(e mcpServerName, field, value, detail string, first mcpServerName) error {
	in := ""
	if first.path != e.path {
		in = " in " + first.path
	}
	where := fmt.Sprintf(detail, fmt.Sprintf("%s.%d", mcpServersKey, first.index), in)
	return fmt.Errorf("%s: schema validation failed at %s.%d.%s: server %s %q %s", e.path, mcpServersKey, e.index, field, field, value, where)
}

// YAMLToJSON in Validate cannot carry a NUL, so the schema's NUL rules never see one.
func rejectMCPEnvNUL(path string, root any) error {
	m, _ := root.(map[string]any)
	list, _ := m[mcpServersKey].([]any)
	for i, item := range list {
		s, _ := item.(map[string]any)
		env, _ := s["env"].(map[string]any)
		for name, value := range env {
			v, _ := value.(string)
			if strings.ContainsRune(name, 0) || strings.ContainsRune(v, 0) {
				return fmt.Errorf("%s: schema validation failed at %s.%d.env: environment names and values must not contain a NUL character", path, mcpServersKey, i)
			}
		}
	}
	return nil
}

func allowedMCPURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	switch u.Scheme {
	case "https":
		return u.Hostname() != ""
	case "http":
		host := u.Hostname()
		return strings.EqualFold(host, "localhost") || host == "127.0.0.1" || (host == "::1" && strings.HasPrefix(u.Host, "["))
	}
	return false
}
