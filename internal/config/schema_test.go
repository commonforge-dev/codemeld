// Tests for settings.yaml schema validation.
package config_test

import (
	"reflect"
	"strings"
	"testing"

	"codemeld.dev/codemeld/internal/bootstrap"
	"codemeld.dev/codemeld/internal/config"
	"codemeld.dev/codemeld/internal/provider"
)

var skillSHA = strings.Repeat("0a", 32)

func TestValidate_Accepts(t *testing.T) {
	tests := []struct {
		name string
		yaml string
	}{
		{"empty document", `{}`},
		{"generated first-run file", string(bootstrap.GeneratedSettingsBytes())},
		{
			"agent.max_concurrency minimum boundary",
			`agent:
  max_concurrency: 1
`,
		},
		{
			"sessions.max_tool_output_bytes minimum boundary",
			`sessions:
  max_tool_output_bytes: 256
`,
		},
		{
			"sessions.max_pipe_bytes minimum boundary",
			`sessions:
  max_pipe_bytes: 256
`,
		},
		{
			"connection-only provider with default auth_header omitted",
			`provider:
  openai:
    base_url: https://api.openai.com/v1
    api_key: ""
`,
		},
		{
			"connection-only provider with explicit auth_header",
			`provider:
  custom:
    base_url: https://example.test/v1
    api_key: secret
    auth_header:
      name: X-Api-Key
      value: "{api_key}"
`,
		},
		{
			"openrouter entry with full routing block and auth_header",
			`provider:
  openrouter:
    base_url: https://openrouter.ai/api/v1
    api_key: or-key
    auth_header:
      name: Authorization
      value: "Bearer {api_key}"
    routing:
      sort: throughput
      data_collection: deny
      require_parameters: true
`,
		},
		{
			"openrouter entry with partial routing block",
			`provider:
  openrouter:
    base_url: https://openrouter.ai/api/v1
    api_key: or-key
    routing:
      sort: latency
      data_collection: allow
      require_parameters: false
`,
		},
		{
			"openrouter routing sort best_value",
			`provider:
  openrouter:
    base_url: https://openrouter.ai/api/v1
    api_key: or-key
    routing:
      sort: best_value
`,
		},
		{
			"openrouter entry with empty routing block",
			`provider:
  openrouter:
    base_url: https://openrouter.ai/api/v1
    api_key: or-key
    routing: {}
`,
		},
		{
			"openrouter routing with per-model max_price and explicit zero",
			`provider:
  openrouter:
    base_url: https://openrouter.ai/api/v1
    api_key: or-key
    routing:
      sort: throughput
      max_price:
        anthropic/claude-sonnet-4.5: { prompt: 3.5, completion: 16 }
        moonshotai/kimi-k2: { prompt: 1 }
        moonshotai/kimi-k2:free: { completion: 0 }
`,
		},
		{
			"openrouter routing with empty max_price",
			`provider:
  openrouter:
    base_url: https://openrouter.ai/api/v1
    api_key: or-key
    routing:
      max_price: {}
`,
		},
		{
			"openrouter routing with per-model quantizations",
			`provider:
  openrouter:
    base_url: https://openrouter.ai/api/v1
    api_key: or-key
    routing:
      quantizations:
        z-ai/glm-5.3:
          levels: [fp8, fp4]
          mode: required
`,
		},
		{
			"openrouter routing with empty quantizations",
			`provider:
  openrouter:
    base_url: https://openrouter.ai/api/v1
    api_key: or-key
    routing:
      quantizations: {}
`,
		},
		{
			"folder permission with directory path_scope",
			`permissions:
  - kind: direct
    subject: "ls"
    path_scope: /home/u/proj
    grant_kind: folder
`,
		},
		{
			"global permission with star path_scope",
			`permissions:
  - kind: tool
    subject: vcs_commit
    path_scope: "*"
    grant_kind: global
`,
		},
		{
			"literal permission carries argument_hash",
			`permissions:
  - kind: literal
    subject: "rm -rf build"
    path_scope: /home/u/proj
    grant_kind: folder
    argument_hash: ` + strings.Repeat("a", 64) + `
`,
		},
		{
			"project host permission for web_search",
			`permissions:
  - kind: tool
    subject: web_search
    host_scope: mcp.exa.ai
    grant_kind: project
`,
		},
		{
			"global host permission for web_search at the Exa host",
			`permissions:
  - kind: tool
    subject: web_search
    host_scope: mcp.exa.ai
    grant_kind: global
`,
		},
		{
			"project host permission for web_fetch alongside a path entry",
			`permissions:
  - kind: direct
    subject: "ls"
    path_scope: /home/u/proj
    grant_kind: folder
  - kind: tool
    subject: web_fetch
    host_scope: docs.example.com
    grant_kind: project
`,
		},
		{
			"model.active and model.last_used accept arbitrary values",
			`model:
  active: anything-goes
  last_used:
    provider: openai
    id: gpt-5.5
    effort: high
`,
		},
		{
			"model.favorites absent alongside other model keys",
			`model:
  active: gpt-5.5
`,
		},
		{
			"model.favorites empty list",
			`model:
  favorites: []
`,
		},
		{
			"model.favorites ordered provider/id pairs",
			`model:
  active: gpt-5.5
  favorites:
    - provider: openai
      id: gpt-5.5
    - provider: openrouter
      id: anthropic/claude
`,
		},
		{
			"blocked_paths empty list",
			`blocked_paths: []
`,
		},
		{
			"blocked_paths home, absolute, and Windows drive entries",
			`blocked_paths:
  - "~"
  - "~/.ssh"
  - /data/secrets
  - 'C:\secrets'
  - C:/secrets
`,
		},
		{
			"connect_grants endpoints and socket paths",
			`connect_grants:
  - 127.0.0.1:5436
  - "[::1]:5436"
  - /run/postgresql/.s.PGSQL.5432
`,
		},
		{
			"writable_folders shape only, no path rules",
			`writable_folders:
  - /data/x
  - rel/path
  - "~user/x"
  - /
  - "~/.codemeld"
`,
		},
		{
			"mode.default valid enum value",
			`mode:
  default: auto_edits
`,
		},
		{
			"provider.retry full block alongside a provider",
			`provider:
  retry:
    enabled: true
    max_attempts: 4
    base_delay_ms: 500
    max_delay_ms: 8000
    no_output_timeout_minutes: 20
  openai:
    base_url: https://api.openai.com/v1
    api_key: x
`,
		},
		{
			"provider.retry empty block",
			`provider:
  retry: {}
`,
		},
		{
			"global auth.openai-chatgpt with all required fields",
			`auth:
  openai-chatgpt:
    access_token: at-value
    refresh_token: rt-value
    expires_at: "2026-01-01T00:00:00Z"
    account_id: acct-value
`,
		},
		{
			"auth.openai-chatgpt accepts empty strings (runtime integrity owned by g620)",
			`auth:
  openai-chatgpt:
    access_token: ""
    refresh_token: ""
    expires_at: ""
    account_id: ""
`,
		},
		{
			"confinement with both keys",
			`confinement:
  program_lookup: strict
  shared_temp_folders: deny
`,
		},
		{"confinement friendly and allow", `confinement: {program_lookup: friendly, shared_temp_folders: allow}`},
		{"empty confinement map", `confinement: {}`},
		{"auto_read_links refuse", `confinement: {auto_read_links: refuse}`},
		{"auto_read_links follow", `confinement: {auto_read_links: follow}`},
		{"vcs_user_config allow", `confinement: {vcs_user_config: allow}`},
		{"vcs_user_config block", `confinement: {vcs_user_config: block}`},
		{"vcs_user_config unknown string", `confinement: {vcs_user_config: later}`},
		{"hidden_env hide and show", `confinement: {hidden_env: {hide: [MYAPP_PW2, "*_SEAL"], show: [GH_HOST, "TOKENIZER_*", my_token]}}`},
		{"hidden_env empty", `confinement: {hidden_env: {}}`},
		{"attribution enabled", `attribution: true`},
		{"attribution disabled", `attribution: false`},
		{"system_one off", `system_one: "off"`},
		{"system_one jev on openrouter", `system_one: openrouter:typesafe/jev-1.13`},
		{"system_one jev on venice", `system_one: venice:jev-latest`},
		{"system_one liquid d1.3 on openrouter", `system_one: openrouter:liquid/d1.3`},
		{"system_one liquid d1, retired but still loads", `system_one: openrouter:liquid/d1`},
		{"skill_child_models empty list", `skill_child_models: []`},
		{"skill_child_models one entry", "skill_child_models:\n  - {skill: review-code, sha256: " + skillSHA + ", provider: openai, id: gpt-x, effort: high}\n"},
		{"skill_child_models id with a slash", "skill_child_models:\n  - {skill: docs, sha256: " + skillSHA + ", provider: openrouter, id: vendor/model, effort: low}\n"},
		{"empty web_research map", `web_research: {}`},
		{
			"web_research enabled only",
			`web_research:
  enabled: true
`,
		},
		{
			"fully configured web_research",
			`web_research:
  enabled: true
  api_key: exa-secret
  max_results: 12
  timeout_seconds: 45
`,
		},
		{
			"web_research empty api_key",
			`web_research:
  api_key: ""
`,
		},
		{
			"web_research range lower boundaries",
			`web_research:
  max_results: 5
  timeout_seconds: 1
`,
		},
		{
			"web_research range upper boundaries",
			`web_research:
  max_results: 25
  timeout_seconds: 120
`,
		},
		{"mode.locked true", "mode:\n  locked: true\n"},
		{"mode.locked false beside mode.default", "mode:\n  default: plan\n  locked: false\n"},
		{"mcp server id of 24 characters", "mcp_servers:\n  - {name: docs, id: 0" + strings.Repeat("a-", 11) + "b, command: tool}\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := config.Validate([]byte(tt.yaml), "settings.yaml"); err != nil {
				t.Fatalf("Validate() = %v, want nil", err)
			}
		})
	}
}

func TestValidate_Rejects(t *testing.T) {
	tests := []struct {
		name    string
		yaml    string
		wantKey string
	}{
		{
			"non-boolean attribution",
			`attribution: "yes"
`,
			"attribution",
		},
		{"string mode.locked", "mode:\n  locked: \"yes\"\n", "mode.locked"},
		{"numeric mode.locked", "mode:\n  locked: 1\n", "mode.locked"},
		{"unknown mode subkey beside locked", "mode:\n  locked: true\n  force: plan\n", "mode.force"},
		{"system_one bare provider", "system_one: openrouter\n", "system_one"},
		{"system_one unlisted model", "system_one: openrouter:typesafe/jev-1.12\n", "system_one"},
		{"system_one non-string", "system_one: true\n", "system_one"},
		{"skill_child_models missing sha256", "skill_child_models: [{skill: docs, provider: openai, id: gpt-x, effort: low}]\n", "skill_child_models.0"},
		{"skill_child_models upper-case sha256", "skill_child_models: [{skill: docs, sha256: " + strings.ToUpper(skillSHA) + ", provider: openai, id: gpt-x, effort: low}]\n", "skill_child_models.0.sha256"},
		{"skill_child_models short sha256", "skill_child_models: [{skill: docs, sha256: " + skillSHA[1:] + ", provider: openai, id: gpt-x, effort: low}]\n", "skill_child_models.0.sha256"},
		{"skill_child_models bad skill name", "skill_child_models: [{skill: Bad_Name, sha256: " + skillSHA + ", provider: openai, id: gpt-x, effort: low}]\n", "skill_child_models.0.skill"},
		{"skill_child_models empty effort", "skill_child_models: [{skill: docs, sha256: " + skillSHA + ", provider: openai, id: gpt-x, effort: \"\"}]\n", "skill_child_models.0.effort"},
		{"skill_child_models extra key", "skill_child_models: [{skill: docs, sha256: " + skillSHA + ", provider: openai, id: gpt-x, effort: low, layer: global}]\n", "skill_child_models.0.layer"},
		{"skill_child_models string entry", "skill_child_models: [docs]\n", "skill_child_models.0"},
		{"skill_child_models non-list", "skill_child_models: {skill: docs}\n", "skill_child_models"},
		{
			"wrong-type agent.max_concurrency",
			`agent:
  max_concurrency: "three"
`,
			"agent.max_concurrency",
		},
		{
			"agent.max_concurrency below minimum",
			`agent:
  max_concurrency: 0
`,
			"agent.max_concurrency",
		},
		{
			"unknown subkey under agent",
			`agent:
  unexpected: true
`,
			"agent",
		},
		{
			"unknown subkey under sessions",
			`sessions:
  retention_days: 30
  unexpected: 1
`,
			"sessions",
		},
		{
			"sessions.max_tool_output_bytes below minimum",
			`sessions:
  max_tool_output_bytes: 255
`,
			"sessions.max_tool_output_bytes",
		},
		{
			"sessions.max_pipe_bytes below minimum",
			`sessions:
  max_pipe_bytes: 255
`,
			"sessions.max_pipe_bytes",
		},
		{
			"unknown subkey under auth_header",
			`provider:
  openai:
    base_url: https://api.openai.com/v1
    api_key: ""
    auth_header:
      name: Authorization
      value: "Bearer {api_key}"
      prefix: Bearer
`,
			"provider.openai.auth_header",
		},
		{
			"unknown key under permission entry",
			`permissions:
  - kind: direct
    subject: "ls"
    path_scope: /home/u/proj
    grant_kind: folder
    expires_at: never
`,
			"permissions.0",
		},
		{
			"missing provider base_url",
			`provider:
  openai:
    api_key: ""
`,
			"provider.openai",
		},
		{
			"unknown key under provider entry",
			`provider:
  openai:
    base_url: https://api.openai.com/v1
    api_key: ""
    region: us-east
`,
			"provider.openai",
		},
		{
			"auth_header null",
			`provider:
  openai:
    base_url: https://api.openai.com/v1
    api_key: ""
    auth_header: null
`,
			"provider.openai.auth_header",
		},
		{
			"auth_header scalar",
			`provider:
  openai:
    base_url: https://api.openai.com/v1
    api_key: ""
    auth_header: "Bearer x"
`,
			"provider.openai.auth_header",
		},
		{
			"auth_header missing value subfield",
			`provider:
  openai:
    base_url: https://api.openai.com/v1
    api_key: ""
    auth_header:
      name: Authorization
`,
			"provider.openai.auth_header",
		},
		{
			"literal entry missing argument_hash",
			`permissions:
  - kind: literal
    subject: "rm -rf build"
    path_scope: /home/u/proj
    grant_kind: folder
`,
			"permissions.0",
		},
		{
			"direct entry carries forbidden argument_hash",
			`permissions:
  - kind: direct
    subject: "ls"
    path_scope: /home/u/proj
    grant_kind: folder
    argument_hash: ` + strings.Repeat("a", 64) + `
`,
			"permissions.0",
		},
		{
			"global grant with directory path_scope",
			`permissions:
  - kind: tool
    subject: vcs_commit
    path_scope: /home/u/proj
    grant_kind: global
`,
			"permissions.0",
		},
		{
			"folder grant with star path_scope",
			`permissions:
  - kind: direct
    subject: "ls"
    path_scope: "*"
    grant_kind: folder
`,
			"permissions.0",
		},
		{
			"permission entry with neither path_scope nor host_scope",
			`permissions:
  - kind: tool
    subject: web_fetch
    grant_kind: project
`,
			"permissions.0",
		},
		{
			"host entry also carrying path_scope",
			`permissions:
  - kind: tool
    subject: web_fetch
    host_scope: docs.example.com
    path_scope: /home/u/proj
    grant_kind: project
`,
			"permissions.0",
		},
		{
			"path entry carrying host_scope",
			`permissions:
  - kind: direct
    subject: "ls"
    path_scope: /home/u/proj
    host_scope: docs.example.com
    grant_kind: folder
`,
			"permissions.0",
		},
		{
			"host entry with unapproved tool subject",
			`permissions:
  - kind: tool
    subject: vcs_commit
    host_scope: docs.example.com
    grant_kind: project
`,
			"permissions.0.subject",
		},
		{
			"host entry with a non-tool kind",
			`permissions:
  - kind: direct
    subject: web_fetch
    host_scope: docs.example.com
    grant_kind: project
`,
			"permissions.0.kind",
		},
		{
			"host entry with a folder grant_kind",
			`permissions:
  - kind: tool
    subject: web_fetch
    host_scope: docs.example.com
    grant_kind: folder
`,
			"permissions.0.grant_kind",
		},
		{
			"host entry with a wildcard host_scope",
			`permissions:
  - kind: tool
    subject: web_fetch
    host_scope: "*"
    grant_kind: project
`,
			"permissions.0.host_scope",
		},
		{
			"host entry with an empty host_scope",
			`permissions:
  - kind: tool
    subject: web_fetch
    host_scope: ""
    grant_kind: project
`,
			"permissions.0.host_scope",
		},
		{
			"host entry carrying argument_hash",
			`permissions:
  - kind: tool
    subject: web_fetch
    host_scope: docs.example.com
    grant_kind: project
    argument_hash: ` + strings.Repeat("a", 64) + `
`,
			"permissions.0.argument_hash",
		},
		{
			"global host grant for web_fetch at the Exa host",
			`permissions:
  - kind: tool
    subject: web_fetch
    host_scope: mcp.exa.ai
    grant_kind: global
`,
			"permissions.0.subject",
		},
		{
			"global host grant for web_search at another host",
			`permissions:
  - kind: tool
    subject: web_search
    host_scope: docs.example.com
    grant_kind: global
`,
			"permissions.0.host_scope",
		},
		{
			"global host grant with a wildcard host",
			`permissions:
  - kind: tool
    subject: web_search
    host_scope: "*"
    grant_kind: global
`,
			"permissions.0.host_scope",
		},
		{
			"global host grant with an uppercase host",
			`permissions:
  - kind: tool
    subject: web_search
    host_scope: MCP.exa.ai
    grant_kind: global
`,
			"permissions.0.host_scope",
		},
		{
			"global host grant with a trailing-dot host",
			`permissions:
  - kind: tool
    subject: web_search
    host_scope: mcp.exa.ai.
    grant_kind: global
`,
			"permissions.0.host_scope",
		},
		{
			"global host grant with a path_scope",
			`permissions:
  - kind: tool
    subject: web_search
    host_scope: mcp.exa.ai
    grant_kind: global
    path_scope: "*"
`,
			"permissions.0.path_scope",
		},
		{
			"global host grant with an argument_hash",
			`permissions:
  - kind: tool
    subject: web_search
    host_scope: mcp.exa.ai
    grant_kind: global
    argument_hash: ` + strings.Repeat("a", 64) + `
`,
			"permissions.0.argument_hash",
		},
		{
			"global web_search grant without host_scope",
			`permissions:
  - kind: tool
    subject: web_search
    grant_kind: global
`,
			"permissions.0",
		},
		{
			"network subject scoped by path instead of host",
			`permissions:
  - kind: tool
    subject: web_search
    path_scope: /home/u/proj
    grant_kind: folder
`,
			"permissions.0.subject",
		},
		{
			"path entry with a project grant_kind",
			`permissions:
  - kind: direct
    subject: "ls"
    path_scope: /home/u/proj
    grant_kind: project
`,
			"permissions.0.grant_kind",
		},
		{
			"invalid discovery.boundary enum",
			`discovery:
  boundary: everywhere
`,
			"discovery.boundary",
		},
		{
			"model.favorites entry missing provider",
			`model:
  favorites:
    - id: gpt-5.5
`,
			"model.favorites.0",
		},
		{
			"model.favorites entry missing id",
			`model:
  favorites:
    - provider: openai
`,
			"model.favorites.0",
		},
		{
			"model.favorites entry with empty provider",
			`model:
  favorites:
    - provider: ""
      id: gpt-5.5
`,
			"model.favorites.0.provider",
		},
		{
			"model.favorites entry with empty id",
			`model:
  favorites:
    - provider: openai
      id: ""
`,
			"model.favorites.0.id",
		},
		{
			"model.favorites entry with wrong-type provider",
			`model:
  favorites:
    - provider: 5
      id: gpt-5.5
`,
			"model.favorites.0.provider",
		},
		{
			"model.favorites entry with wrong-type id",
			`model:
  favorites:
    - provider: openai
      id: 5
`,
			"model.favorites.0.id",
		},
		{
			"model.favorites entry with unknown field",
			`model:
  favorites:
    - provider: openai
      id: gpt-5.5
      effort: high
`,
			"model.favorites.0",
		},
		{
			"model.favorites null entry",
			`model:
  favorites:
    - null
`,
			"model.favorites.0",
		},
		{
			"model.favorites scalar entry",
			`model:
  favorites:
    - gpt-5.5
`,
			"model.favorites.0",
		},
		{
			"model.favorites array entry",
			`model:
  favorites:
    - [openai, gpt-5.5]
`,
			"model.favorites.0",
		},
		{
			"model.favorites null",
			`model:
  favorites: null
`,
			"model.favorites",
		},
		{
			"model.favorites entry with null provider",
			`model:
  favorites:
    - provider: null
      id: gpt-5.5
`,
			"model.favorites.0.provider",
		},
		{
			"model.favorites entry with null id",
			`model:
  favorites:
    - provider: openai
      id: null
`,
			"model.favorites.0.id",
		},
		{
			"model.favorites is not an array",
			`model:
  favorites:
    openai: gpt-5.5
`,
			"model.favorites",
		},
		{
			"model.favorites scalar",
			`model:
  favorites: gpt-5.5
`,
			"model.favorites",
		},
		{
			"blocked_paths relative entry",
			`blocked_paths:
  - secrets
`,
			"blocked_paths.0",
		},
		{
			"blocked_paths dot-relative entry",
			`blocked_paths:
  - ./x
`,
			"blocked_paths.0",
		},
		{
			"blocked_paths another user's home",
			`blocked_paths:
  - ~user/x
`,
			"blocked_paths.0",
		},
		{
			"blocked_paths drive-relative Windows entry",
			`blocked_paths:
  - C:x
`,
			"blocked_paths.0",
		},
		{
			"blocked_paths UNC entry",
			`blocked_paths:
  - '\\server\share'
`,
			"blocked_paths.0",
		},
		{
			"blocked_paths empty entry",
			`blocked_paths:
  - ""
`,
			"blocked_paths.0",
		},
		{
			"blocked_paths non-string entry",
			`blocked_paths:
  - 3
`,
			"blocked_paths.0",
		},
		{
			"blocked_paths scalar",
			`blocked_paths: /data/secrets
`,
			"blocked_paths",
		},
		{"connect_grants scalar", "connect_grants: 127.0.0.1:5436\n", "connect_grants"},
		{"connect_grants non-string entry", "connect_grants:\n  - 5436\n", "connect_grants.0"},
		{"connect_grants empty entry", "connect_grants:\n  - \"\"\n", "connect_grants.0"},
		{
			"writable_folders scalar",
			`writable_folders: /data/x
`,
			"writable_folders",
		},
		{
			"writable_folders non-string entry",
			`writable_folders:
  - 3
`,
			"writable_folders.0",
		},
		{
			"invalid mode.default enum",
			`mode:
  default: turbo
`,
			"mode.default",
		},
		{
			"unknown subkey under mode",
			`mode:
  preferred: plan
`,
			"mode",
		},
		{
			"old vcs.preferred key is rejected",
			`vcs:
  preferred: hg
`,
			"preferred",
		},
		{
			"provider.retry unknown subkey",
			`provider:
  retry:
    enabled: true
    jitter: full
`,
			"provider.retry",
		},
		{
			"provider.retry max_attempts below minimum",
			`provider:
  retry:
    max_attempts: 0
`,
			"provider.retry.max_attempts",
		},
		{
			"provider.retry no_output_timeout_minutes below minimum",
			`provider:
  retry:
    no_output_timeout_minutes: 0
`,
			"provider.retry.no_output_timeout_minutes",
		},
		{
			"provider.retry no_output_timeout_minutes as a string",
			`provider:
  retry:
    no_output_timeout_minutes: "20"
`,
			"provider.retry.no_output_timeout_minutes",
		},
		{
			"reserved provider.openai-chatgpt rejected by name",
			`provider:
  openai-chatgpt:
    base_url: https://api.openai.com/v1
    api_key: x
`,
			"provider.openai-chatgpt",
		},
		{
			"global provider legacy models list rejected at its dotted leaf",
			`provider:
  openai:
    base_url: https://api.openai.com/v1
    api_key: ""
    models:
      - gpt-5.5
`,
			"provider.openai.models",
		},
		{
			"project provider legacy models list rejected at its dotted leaf",
			`provider:
  openrouter:
    base_url: https://openrouter.ai/api/v1
    api_key: ""
    models: []
`,
			"provider.openrouter.models",
		},
		{
			"openrouter entry missing base_url",
			`provider:
  openrouter:
    api_key: or-key
`,
			"provider.openrouter",
		},
		{
			"openrouter entry missing api_key",
			`provider:
  openrouter:
    base_url: https://openrouter.ai/api/v1
`,
			"provider.openrouter",
		},
		{
			"openrouter auth_header missing value subfield",
			`provider:
  openrouter:
    base_url: https://openrouter.ai/api/v1
    api_key: or-key
    auth_header:
      name: Authorization
`,
			"provider.openrouter.auth_header",
		},
		{
			"unknown key under openrouter entry",
			`provider:
  openrouter:
    base_url: https://openrouter.ai/api/v1
    api_key: or-key
    region: us-east
`,
			"provider.openrouter",
		},
		{
			"unknown key under openrouter routing",
			`provider:
  openrouter:
    base_url: https://openrouter.ai/api/v1
    api_key: or-key
    routing:
      order: [together]
`,
			"provider.openrouter.routing",
		},
		{
			"openrouter routing sort price not offered",
			`provider:
  openrouter:
    base_url: https://openrouter.ai/api/v1
    api_key: or-key
    routing:
      sort: price
`,
			"provider.openrouter.routing.sort",
		},
		{
			"openrouter routing data_collection out of enum",
			`provider:
  openrouter:
    base_url: https://openrouter.ai/api/v1
    api_key: or-key
    routing:
      data_collection: maybe
`,
			"provider.openrouter.routing.data_collection",
		},
		{
			"openrouter routing require_parameters not boolean",
			`provider:
  openrouter:
    base_url: https://openrouter.ai/api/v1
    api_key: or-key
    routing:
      require_parameters: "yes"
`,
			"provider.openrouter.routing.require_parameters",
		},
		{
			"routing on a non-openrouter entry",
			`provider:
  venice:
    base_url: https://api.venice.ai/api/v1
    api_key: v-key
    routing:
      sort: throughput
`,
			"provider.venice",
		},
		{
			"auth.openai-chatgpt missing required access_token",
			`auth:
  openai-chatgpt:
    refresh_token: rt
    expires_at: "2026-01-01T00:00:00Z"
    account_id: acct
`,
			"auth.openai-chatgpt",
		},
		{
			"auth.openai-chatgpt missing required refresh_token",
			`auth:
  openai-chatgpt:
    access_token: at
    expires_at: "2026-01-01T00:00:00Z"
    account_id: acct
`,
			"auth.openai-chatgpt",
		},
		{
			"auth.openai-chatgpt missing required expires_at",
			`auth:
  openai-chatgpt:
    access_token: at
    refresh_token: rt
    account_id: acct
`,
			"auth.openai-chatgpt",
		},
		{
			"auth.openai-chatgpt missing required account_id",
			`auth:
  openai-chatgpt:
    access_token: at
    refresh_token: rt
    expires_at: "2026-01-01T00:00:00Z"
`,
			"auth.openai-chatgpt",
		},
		{
			"auth.openai-chatgpt wrong-type access_token",
			`auth:
  openai-chatgpt:
    access_token: 123
    refresh_token: rt
    expires_at: "2026-01-01T00:00:00Z"
    account_id: acct
`,
			"auth.openai-chatgpt.access_token",
		},
		{
			"auth.openai-chatgpt wrong-type refresh_token",
			`auth:
  openai-chatgpt:
    access_token: at
    refresh_token: 456
    expires_at: "2026-01-01T00:00:00Z"
    account_id: acct
`,
			"auth.openai-chatgpt.refresh_token",
		},
		{
			"auth.openai-chatgpt wrong-type expires_at",
			`auth:
  openai-chatgpt:
    access_token: at
    refresh_token: rt
    expires_at: true
    account_id: acct
`,
			"auth.openai-chatgpt.expires_at",
		},
		{
			"auth.openai-chatgpt wrong-type account_id",
			`auth:
  openai-chatgpt:
    access_token: at
    refresh_token: rt
    expires_at: "2026-01-01T00:00:00Z"
    account_id: false
`,
			"auth.openai-chatgpt.account_id",
		},
		{
			"auth.openai-chatgpt unknown field",
			`auth:
  openai-chatgpt:
    access_token: at
    refresh_token: rt
    expires_at: "2026-01-01T00:00:00Z"
    account_id: acct
    id_token: leftover
`,
			"auth.openai-chatgpt",
		},
		{
			"unknown auth provider key",
			`auth:
  openai:
    access_token: at
`,
			"auth",
		},
		{
			"unknown key under web_research",
			`web_research:
  enabled: true
  backend: exa
`,
			"web_research",
		},
		{
			"non-boolean web_research.enabled",
			`web_research:
  enabled: "yes"
`,
			"web_research.enabled",
		},
		{
			"non-string web_research.api_key",
			`web_research:
  api_key: 12345
`,
			"web_research.api_key",
		},
		{
			"web_research.max_results below minimum",
			`web_research:
  max_results: 4
`,
			"web_research.max_results",
		},
		{
			"web_research.max_results above maximum",
			`web_research:
  max_results: 26
`,
			"web_research.max_results",
		},
		{
			"non-integer web_research.max_results",
			`web_research:
  max_results: 6.5
`,
			"web_research.max_results",
		},
		{
			"web_research.timeout_seconds below minimum",
			`web_research:
  timeout_seconds: 0
`,
			"web_research.timeout_seconds",
		},
		{
			"web_research.timeout_seconds above maximum",
			`web_research:
  timeout_seconds: 121
`,
			"web_research.timeout_seconds",
		},
		{
			"non-integer web_research.timeout_seconds",
			`web_research:
  timeout_seconds: "20"
`,
			"web_research.timeout_seconds",
		},
		{
			"fractional web_research.timeout_seconds",
			`web_research:
  timeout_seconds: 20.5
`,
			"web_research.timeout_seconds",
		},
		{
			"web_research as a scalar",
			`web_research: true`,
			"web_research",
		},
		{
			"confinement.program_lookup outside its enum",
			`confinement:
  program_lookup: open
`,
			"confinement.program_lookup",
		},
		{
			"confinement.shared_temp_folders outside its enum",
			`confinement:
  shared_temp_folders: ask
`,
			"confinement.shared_temp_folders",
		},
		{"confinement.auto_read_links outside its enum", `confinement: {auto_read_links: allow}`, "confinement.auto_read_links"},
		{"confinement.auto_read_links as a bool", `confinement: {auto_read_links: true}`, "confinement.auto_read_links"},
		{"confinement.auto_read_links as a number", `confinement: {auto_read_links: 1}`, "confinement.auto_read_links"},
		{"confinement.vcs_user_config as a bool", `confinement: {vcs_user_config: true}`, "confinement.vcs_user_config"},
		{"confinement.vcs_user_config as a number", `confinement: {vcs_user_config: 1}`, "confinement.vcs_user_config"},
		{"confinement.vcs_user_config as a list", `confinement: {vcs_user_config: [allow]}`, "confinement.vcs_user_config"},
		{"confinement.vcs_user_config as a map", `confinement: {vcs_user_config: {answer: allow}}`, "confinement.vcs_user_config"},
		{"confinement.vcs_user_config as null", `confinement: {vcs_user_config: null}`, "confinement.vcs_user_config"},
		{"confinement.hidden_env empty entry", `confinement: {hidden_env: {hide: [""]}}`, "confinement.hidden_env"},
		{"confinement.hidden_env entry with =", `confinement: {hidden_env: {show: ["A=B"]}}`, "confinement.hidden_env"},
		{"confinement.hidden_env entry with a space", `confinement: {hidden_env: {hide: ["MY KEY"]}}`, "confinement.hidden_env"},
		{"confinement.hidden_env entry with ?", `confinement: {hidden_env: {show: ["GH_?"]}}`, "confinement.hidden_env"},
		{"confinement.hidden_env entry with brackets", `confinement: {hidden_env: {hide: ["[AB]"]}}`, "confinement.hidden_env"},
		{"confinement.hidden_env unknown key", `confinement: {hidden_env: {unhide: [X]}}`, "confinement.hidden_env"},
		{
			"unknown key under confinement",
			`confinement:
  program_lookup: strict
  extra_paths: /opt/bin
`,
			"confinement",
		},
		{"mcp server id uppercase", "mcp_servers:\n  - {name: docs, id: Docs, command: tool}\n", "mcp_servers.0.id"},
		{"mcp server id underscore", "mcp_servers:\n  - {name: docs, id: my_docs, command: tool}\n", "mcp_servers.0.id"},
		{"mcp server id leading dash", "mcp_servers:\n  - {name: docs, id: -docs, command: tool}\n", "mcp_servers.0.id"},
		{"mcp server id of 25 characters", "mcp_servers:\n  - {name: docs, id: " + strings.Repeat("a", 25) + ", command: tool}\n", "mcp_servers.0.id"},
		{"mcp server id empty", "mcp_servers:\n  - {name: docs, id: \"\", command: tool}\n", "mcp_servers.0.id"},
		{"mcp server id number", "mcp_servers:\n  - {name: docs, id: 7, command: tool}\n", "mcp_servers.0.id"},
		{"mcp server without id", "mcp_servers:\n  - {name: docs, command: tool}\n", "missing property 'id'"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := config.Validate([]byte(tt.yaml), "settings.yaml")
			if err == nil {
				t.Fatalf("Validate() = nil, want error")
			}
			if !strings.Contains(err.Error(), tt.wantKey) {
				t.Fatalf("error %q does not mention offending key %q", err.Error(), tt.wantKey)
			}
		})
	}
}

func TestValidate_RejectsInvalidMaxPriceAtExactKeys(t *testing.T) {
	const model = "provider.openrouter.routing.max_price.anthropic/claude-sonnet-4.5"
	tests := []struct {
		name    string
		entry   string
		wantKey string
	}{
		{"negative prompt", "{ prompt: -1, completion: 2 }", model + ".prompt"},
		{"empty per-model object", "{}", model},
		{"unknown price key", "{ prompt: 1, request: 0.01 }", model + ".request"},
		{"image price key", "{ prompt: 1, image: 0.01 }", model + ".image"},
		{"non-object entry", "3", model},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := "provider:\n  openrouter:\n    base_url: https://openrouter.ai/api/v1\n    api_key: or-key\n    routing:\n      max_price:\n        anthropic/claude-sonnet-4.5: " + tt.entry + "\n"
			err := config.Validate([]byte(src), "settings.yaml")
			if err == nil {
				t.Fatalf("Validate() = nil, want error")
			}
			_, rest, ok := strings.Cut(err.Error(), "schema validation failed at ")
			if !ok {
				t.Fatalf("error %q lacks the schema validation key list", err.Error())
			}
			if keys, _, _ := strings.Cut(rest, ": "); keys != tt.wantKey {
				t.Fatalf("offending keys = %q, want exactly %q\nerror = %s", keys, tt.wantKey, err.Error())
			}
		})
	}
}

func quantizationsSettings(entry string) []byte {
	return []byte("provider:\n  openrouter:\n    base_url: https://openrouter.ai/api/v1\n    api_key: or-key\n    routing:\n      quantizations:\n        z-ai/glm-5.3:\n" + entry)
}

func TestLoadYAMLBytes_QuantizationsReachCacheInFileOrder(t *testing.T) {
	_, raw, cat, err := config.LoadYAMLBytes(quantizationsSettings("          levels: [fp8, fp4]\n          mode: required\n"), "settings.yaml")
	if cat != config.LoadOK || err != nil {
		t.Fatalf("LoadYAMLBytes() = (%q, %v), want success", cat, err)
	}
	c, err := config.NewCache(raw, t.TempDir(), nil)
	if err != nil {
		t.Fatalf("NewCache() error = %v", err)
	}
	entry, _ := c.Provider("openrouter")
	want := map[string]provider.Quantization{"z-ai/glm-5.3": {Levels: []string{"fp8", "fp4"}, Mode: "required"}}
	if !reflect.DeepEqual(entry.Routing.Quantizations, want) {
		t.Fatalf("Routing.Quantizations = %+v, want %+v", entry.Routing.Quantizations, want)
	}
}

func TestValidate_RejectsInvalidQuantizations(t *testing.T) {
	const model = "provider.openrouter.routing.quantizations.z-ai/glm-5.3"
	tests := []struct {
		name    string
		entry   string
		wantKey string
	}{
		{"unknown level", "          levels: [fp8, q4]\n          mode: required\n", model + ".levels.1"},
		{"empty list", "          levels: []\n          mode: required\n", model + ".levels"},
		{"duplicate level", "          levels: [fp8, fp4, fp8]\n          mode: required\n", model + ".levels"},
		{"missing mode", "          levels: [fp8]\n", model},
		{"unknown mode", "          levels: [fp8]\n          mode: strict\n", model + ".mode"},
		{"unknown entry key", "          levels: [fp8]\n          mode: required\n          fallback: true\n", model + ".fallback"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := quantizationsSettings(tt.entry)
			err := config.Validate(src, "settings.yaml")
			if err == nil {
				t.Fatalf("Validate() = nil, want error")
			}
			_, rest, ok := strings.Cut(err.Error(), "schema validation failed at ")
			if !ok {
				t.Fatalf("error %q lacks the schema validation key list", err.Error())
			}
			if keys, _, _ := strings.Cut(rest, ": "); keys != tt.wantKey {
				t.Fatalf("offending keys = %q, want exactly %q\nerror = %s", keys, tt.wantKey, err.Error())
			}
			_, raw, cat, err := config.LoadYAMLBytes(src, "settings.yaml")
			if cat != config.SchemaValidationError || raw != nil {
				t.Fatalf("LoadYAMLBytes() category = %q, raw = %v, want %q and no decoded settings", cat, raw, config.SchemaValidationError)
			}
			if !strings.Contains(err.Error(), "z-ai/glm-5.3") {
				t.Fatalf("LoadYAMLBytes() error %q does not name the model id", err.Error())
			}
		})
	}
}

func TestEnforceGlobalOnly_RejectsProjectOpenRouterRouting(t *testing.T) {
	project := map[string]any{"provider": map[string]any{
		"openrouter": map[string]any{"routing": map[string]any{"data_collection": "allow"}},
	}}
	err := config.EnforceGlobalOnly("project/settings.yaml", project)
	if err == nil {
		t.Fatalf("EnforceGlobalOnly() = nil, want a global-only error")
	}
	if !strings.Contains(err.Error(), "provider.openrouter.routing") || !strings.Contains(err.Error(), "global-only") {
		t.Fatalf("error %q, want a global-only rejection at provider.openrouter.routing", err.Error())
	}
}

func TestValidateGlobalSettingsBytes_AcceptsOpenRouterBestValueSort(t *testing.T) {
	src := []byte("provider:\n  openrouter:\n    base_url: https://openrouter.ai/api/v1\n    api_key: or-key\n    routing:\n      sort: best_value\n")
	if _, _, err := config.ValidateGlobalSettingsBytes(src, "settings.yaml"); err != nil {
		t.Fatalf("ValidateGlobalSettingsBytes() error = %v, want nil", err)
	}
}

func contextWindowsSettings(name, value string) []byte {
	return []byte("provider:\n  " + name + ":\n    base_url: https://example.test/v1\n    api_key: k\n    context_windows:\n      vendor/model-x: " + value + "\n")
}

func TestValidate_ContextWindowsAcceptedAndParsedWithoutLoss(t *testing.T) {
	tests := []struct {
		name, provider, value string
		want                  int64
	}{
		{"minimum", "openai", "1", 1},
		{"typical", "ollama", "32768", 32768},
		{"whole float", "lmstudio", "4096.0", 4096},
		{"maximum", "openai", "10000000", 10000000},
		{"maximum on openrouter", "openrouter", "10000000", 10000000},
		{"maximum as decimal", "openai", "10000000.0", 10000000},
		{"maximum as exponent on openrouter", "openrouter", "1.0e7", 10000000},
		{"exponent form", "openrouter", "4.096e3", 4096},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, _, err := config.ValidateGlobalSettingsBytes(contextWindowsSettings(tt.provider, tt.value), "settings.yaml")
			if err != nil {
				t.Fatalf("ValidateGlobalSettingsBytes() error = %v, want nil", err)
			}
			entries, err := provider.ParseProviders(raw)
			if err != nil {
				t.Fatalf("ParseProviders() error = %v", err)
			}
			if got := entries[tt.provider].ContextWindows["vendor/model-x"]; got != tt.want {
				t.Fatalf("ContextWindows[vendor/model-x] = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestValidate_RejectsInvalidContextWindows(t *testing.T) {
	values := map[string]string{
		"zero":                      "0",
		"negative":                  "-4096",
		"string":                    `"4096"`,
		"fractional":                "4096.5",
		"fractional below maximum":  "9999999.5",
		"above maximum":             "10000001",
		"above maximum as decimal":  "10000001.0",
		"above maximum as exponent": "1.0000001e+7",
		"above int64 maximum":       "9223372036854775808",
		"above uint64 maximum":      "18446744073709551616",
		"large float":               "1e30",
		"null":                      "null",
	}
	for name, value := range values {
		for _, prov := range []string{"openai", "openrouter"} {
			t.Run(name+"/"+prov, func(t *testing.T) {
				_, _, err := config.ValidateGlobalSettingsBytes(contextWindowsSettings(prov, value), "settings.yaml")
				if err == nil {
					t.Fatalf("ValidateGlobalSettingsBytes(%s) = nil, want error", value)
				}
				if want := "provider." + prov + ".context_windows.vendor/model-x"; !strings.Contains(err.Error(), want) {
					t.Fatalf("error %q does not name %q", err.Error(), want)
				}
			})
		}
	}
}

func TestValidate_ContextWindowsKeepsProviderRules(t *testing.T) {
	tests := []struct {
		name, yaml, wantKey string
	}{
		{
			"reserved openai-chatgpt entry with context_windows",
			"provider:\n  openai-chatgpt:\n    context_windows:\n      gpt-5.5: 4096\n",
			"provider.openai-chatgpt",
		},
		{
			"retired models key beside context_windows",
			"provider:\n  openai:\n    base_url: u\n    api_key: k\n    context_windows:\n      gpt-5.5: 4096\n    models: [gpt-5.5]\n",
			"provider.openai.models",
		},
		{
			"context_windows not an object",
			"provider:\n  openai:\n    base_url: u\n    api_key: k\n    context_windows: 4096\n",
			"provider.openai.context_windows",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := config.ValidateGlobalSettingsBytes([]byte(tt.yaml), "settings.yaml")
			if err == nil {
				t.Fatalf("ValidateGlobalSettingsBytes() = nil, want error")
			}
			if !strings.Contains(err.Error(), tt.wantKey) {
				t.Fatalf("error %q does not mention %q", err.Error(), tt.wantKey)
			}
		})
	}

	_, _, err := config.ValidateProjectSettingsBytes(contextWindowsSettings("openai", "4096"), ".codemeld/settings.yaml")
	if err == nil || !strings.Contains(err.Error(), "failed at provider.openai") {
		t.Fatalf("project-layer context_windows: error = %v, want a global-only rejection naming provider", err)
	}
}
