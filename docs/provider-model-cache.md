# Provider model cache (`models.yaml`)

`models.yaml` is codemeld's local, system-owned cache of the selectable model ids for **configured
API-key providers** (`provider.<name>` entries such as `openai`, `openrouter`, `venice`) and for the
built-in `openai-chatgpt` provider. It lives beside the global `settings.yaml` and is derived from
`config.DiscoveredModelsPath`, so the reader and every writer target the same file and cannot drift.
It is **cache data, not user settings**: users edit `settings.yaml`; the ids in `models.yaml` are
populated by discovery.

The built-in `openai-chatgpt` provider is discovered with its login session instead of an API key,
and keeps a compiled fallback catalog of model *ids* that its discovered ids only extend. Its
reasoning-effort options are not compiled: like every other provider's, they come only from its
cached discovery capabilities (see [Reasoning-effort capabilities](#reasoning-effort-capabilities)).

## What it holds

Per provider (`config.DiscoveredProvider` in `internal/config/discovered_models.go`):

- `models` — sanitized model ids plus whitelisted selection/capability metadata (display name, context
  window, input modalities, reasoning-effort options). Never API keys, auth headers, prompts, or raw
  provider responses.
- `refreshed_at` — RFC3339 timestamp of the last successful `ProviderCatalogRefresher` discovery
  (advisory): the picker refresh or headless `--model` first-use discovery. `/connect` and
  login-time discovery leave it empty.
- `source` — a static, secret-free label of where the ids came from.
- `client_version` — `openai-chatgpt` only: the highest Codex client version a successful discovery saved; a later discovery that saves a lower one keeps the stored value, and a failed discovery saves nothing
  (`RefreshChatGPTModelCache` in `internal/provider/openai_chatgpt_client.go`). The next discovery
  sends the highest of this value, the npm registry's current Codex version, and the compiled
  `chatGPTCodexClientVersion`.

The store's write path (`sanitizeProvider`) removes known secret-shaped strings and keys; producers
must still supply only safe selection metadata.

## Reads are offline; writes are discovery-driven

Ordinary catalog construction, `/model` validation, and picker row rendering read `models.yaml`
**locally, with no network I/O**. Nothing repopulates it on a startup poll or a plain catalog read — a
write happens only through one of the four discovery writers below.

Four paths write `models.yaml`, each a credentialed, redirect-refusing `/models` request. API-key
discovery goes through `provider.DiscoverAPIKeyModels`; ChatGPT discovery goes through
`provider.RefreshChatGPTModelCache` with the stored login session:

- **`/connect`** (`internal/bootstrap/connectdeps.go`) validates a newly entered API key with
  `provider.DiscoverAPIKeyModels` and writes that provider's initial catalog when the user connects it.
- **`codemeld auth login openai-chatgpt`** (`liveRefreshChatGPTModels` in `internal/cli/auth.go`) runs
  `provider.RefreshChatGPTModelCache` after a successful login and writes the `openai-chatgpt` entry.
  It is best-effort: a discovery or write failure never fails the login.
- **`ProviderCatalogRefresher`** (`internal/bootstrap/provider_refresh.go`) is the model picker's
  refresh callback, installed by `newModelPickerDeps` (`internal/bootstrap/starttui.go`) through
  `newProviderRefreshCallback` (`internal/bootstrap/modeldeps.go`). It re-discovers an
  already-configured API-key provider through `provider.DiscoverAPIKeyModels`, or — only on a forced
  (CTRL-R) refresh — `openai-chatgpt` through `provider.RefreshChatGPTModelCache`. The service itself
  imports no TUI code.
- **Headless `codemeld run --model`** (`overrideDetermineModelStep` in
  `internal/bootstrap/headless.go`) runs `ProviderCatalogRefresher` once when the selected id is not in
  the catalog and the API-key provider has no `models.yaml` entry yet, then validates the selection
  again. It never discovers `openai-chatgpt`.

## Reasoning-effort capabilities

The cached capability metadata is the **only** source of a model's selectable reasoning-effort values.
Providers state the same three facts in different places, so `internal/provider/effort_shapes.go`
holds one table of structural shapes and one walker that reads all of them into the same neutral
cache keys — `supportsReasoningEffort`, `reasoningEffortOptions`, and `defaultReasoningEffort`:

| Shape | Levels | Default | Gate |
|-------|--------|---------|------|
| Venice | `model_spec.capabilities.reasoningEffortOptions` | `…defaultReasoningEffort` | `…supportsReasoningEffort` must be true |
| OpenRouter | `reasoning.supported_efforts` | `reasoning.default_effort` | none |
| ChatGPT (cached) | `supported_reasoning_levels[].effort`, or the legacy `[].level` | `default_reasoning_level` | none |

The table names no provider — the paths themselves identify the shape — and the shapes are tried in
that order until one yields options. A root that is absent is an optional non-match, so a provider
that sends only one of these shapes discovers normally. Every option is length- and charset-capped,
so a hostile `/models` body cannot smuggle a blob through as an option; a malformed container or a
list with no valid entry yields no options, while a mixed list keeps its valid entries and skips the
rest. Discovery (`internal/provider/apikey_model_discovery.go`) projects IDs, input modalities, tool
capabilities and the declared reasoning-effort shapes, dropping unrelated response data.

`configuredEffortFromCapabilities` (`internal/provider/catalog.go`) keeps a model's options only when
the cached entry set `supportsReasoningEffort`, de-duplicates them, and preserves the provider's own
order, including values that did not exist when codemeld was built. Effort values come from
discovery and nothing is inferred from a model id; ChatGPT's discovered values are also filtered by
the compiled `chatGPTAcceptedEfforts` list (`discoveredChatGPTModels` in `internal/provider/catalog.go`). The `openai-chatgpt` entry follows the same rule through the same
walker, run at read time over its cached `supported_reasoning_levels` — so caches written before the
table existed, including ones carrying the legacy `level` member, stay readable with no re-login or
migration. A configured provider's cached entry gains newly readable options only after its next
refresh.

`Catalog.SupportedEffort` reads that cache and is the single selectable-effort source for the picker,
`/effort`, `/model`, `codemeld run --effort`, and selection validation. A model with no surviving
cached options — metadata absent, `supportsReasoningEffort` false, or the options malformed — exposes
only codemeld's own `no-reasoning` choice, which sends no reasoning-effort parameter at all. No
static table supplies options (the ChatGPT list only filters discovered ones), and there is no static
`default` fallback behind it. A provider that advertises a literal
`default` option is a separate case: that is an ordinary token, selectable and sent on the wire
unchanged, not a request for omission.

Capability metadata follows the same retention rules as the model ids, because it lives in the same
per-provider entry: a successful refresh replaces that entry atomically, so withdrawn options stop
being selectable and newly advertised ones become selectable in the same write, while a failed or
malformed refresh leaves the prior options and the live catalog untouched. Until a provider has a
valid cached entry, its models offer only `no-reasoning` — codemeld invents no provider effort values
to fill the gap.

## ChatGPT verbosity

A cached `openai-chatgpt` model can carry `support_verbosity` and `default_verbosity`. When
`support_verbosity` is `true` and `default_verbosity` is `low`, `medium` or `high`, every model
request codemeld sends to ChatGPT for that model carries that value as `text.verbosity`
(`Catalog.ChatGPTVerbosity` in `internal/provider/catalog.go`, `buildResponsesRequest` in
`internal/provider/openai_chatgpt_client.go`). When either field is missing or unusable, the request
has no `text` field. The value is looked up for each request, so it follows a refresh during the
session.

## Three-day freshness

A provider entry is **stale** when its `refreshed_at` is missing, malformed, invalid, or older than
three days. A picker refresh discovers a stale (or force-requested) provider; a fresh entry is left
alone unless the request is forced. A future timestamp is treated as fresh. Because `/connect` and
login-time discovery leave `refreshed_at` empty, their entries are stale as soon as they are written.

The picker refreshes on its own: opening it and highlighting a row each request an unforced refresh
of that row's provider, at most once per provider per picker session. An unforced request discovers
only a configured API-key provider whose entry is stale. CTRL-R forces a refresh of the highlighted
row's provider; `openai-chatgpt` is refreshed only when forced.

## Ordering and coalescing

A successful refresh runs in a fixed order:

1. `DiscoverAPIKeyModels` — one background `/models` request bearing the provider's configured key.
2. For `openai` only, `FilterPlatformDiscoveredModels` projects the discovery result. It admits no model
   ids of its own and rejects none: every sanitized record is preserved in discovery order, because the
   provider cache is the sole source of selectable reasoning efforts.
3. `UpdateDiscoveredModelsProvider` — atomically replaces that provider's entry (preserving every other
   provider) with the discovered models and the fresh `refreshed_at` the refresher stamped.
4. `Cache.ReloadDiscoveredCatalog` — rebuilds the run's live selectable catalog from the just-written
   store.

A forced `openai-chatgpt` refresh first calls `EnsureFreshSession`, which renews a near-expiry stored
session, then runs `RefreshChatGPTModelCache` in place of step 1, skips step 2, and finishes with
steps 3 and 4. One timeout spans the session renewal and the discovery.

Only after the durable write and the live catalog reload is a success reported, so the picker never
shows ids that are not yet on disk. A failed reread during that reload is ignored and can leave the
live catalog without the discovered models until the next reload (`rebuildCatalogLocked` in
`internal/config/cache.go`). Concurrent picker requests for **one** provider share a single discovery attempt
and all receive the same result; requests for **different** providers proceed independently.

## Failure retention and secrets

API-key discovery rejects an empty usable list. ChatGPT discovery may replace its entry with an
empty list. After publication the live catalog reloads; a failed reread does not roll back
publication. The result handed back to the picker is a static
classification carrying no API key, auth header, provider body, or raw upstream error:

- `refused` — not a configured API-key provider, an `openai-chatgpt` request that is unforced or has
  no login session source bound, or no store path; no discovery ran.
- `fresh` — the entry is within the freshness window and the request was not forced.
- `updated` — discovery and the store write succeeded and the live catalog was reloaded; a failed
  reread during that reload is ignored.
- `failed` — any failure above.
- `credential_unavailable` — no stored ChatGPT session, or its renewal was rejected; no discovery ran.

## Egress boundary

This is provider egress, not telemetry: the only outbound traffic is the provider's own credentialed
`/models` request — to an API-key provider's configured base URL, or to the pinned ChatGPT discovery
base URL `https://chatgpt.com/backend-api/codex` — plus, for `openai-chatgpt`, session traffic to
`https://auth.openai.com` for login and session renewal. ChatGPT discovery also makes the one
uncredentialed request, `GET https://registry.npmjs.org/@openai/codex/latest`, to read the current
Codex client version (`lookupCodexVersion` in `internal/provider/openai_chatgpt_client.go`); a failed
lookup falls back to the saved or built-in version. The lookup has its own 5-second limit, and its
time counts against the overall 15-second discovery limit, so a slow lookup leaves discovery less
time. Discovery runs only when the user connects a provider, logs in to ChatGPT, the model picker
requests a refresh, or a headless `codemeld run --model` names an API-key provider with no entry in
`models.yaml` (first use). A forced picker refresh of
`openai-chatgpt` renews a near-expiry stored session before discovery but never starts a login: with
no stored session it ends as `credential_unavailable`. None of these clients follows a redirect. No
data is sent anywhere else, and nothing but sanitized model metadata is written to the cache.
MCP server origins are a separate destination, reached only after the user approves the server; see
[MCP servers](mcp.md). So are
the OAuth sign-in service origins of an MCP server, reached only once the user started a sign-in for that server (refreshing a saved sign-in reaches the same service again).
