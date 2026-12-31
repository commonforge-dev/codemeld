package config

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/goccy/go-yaml"
	"github.com/goccy/go-yaml/ast"
	"github.com/goccy/go-yaml/lexer"
	"github.com/goccy/go-yaml/parser"
	"github.com/goccy/go-yaml/token"

	"codemeld.dev/codemeld/internal/fserrors"
	"codemeld.dev/codemeld/internal/fsutil"
	"codemeld.dev/codemeld/internal/permissions"
	"codemeld.dev/codemeld/internal/provider"
)

// Codemeld-owned YAML keys per §Reserved Values "Codemeld-owned YAML keys".
const (
	KeyPermissions   = "permissions"
	KeyModelActive   = "model.active"
	KeyModelLastUsed = "model.last_used"
	// KeyAuthOpenAIChatGPT is the codemeld-owned, global-only ChatGPT session
	// state stored under auth.openai-chatgpt. Pass a yaml-marshalable mapping value
	// to set it, or the AuthDelete sentinel to remove it (logout).
	KeyAuthOpenAIChatGPT      = "auth.openai-chatgpt"
	KeyAttribution            = "attribution"
	KeySystemOne              = "system_one"
	KeyRetentionDays          = "sessions.retention_days"
	KeyAgentMaxConcurrency    = "agent.max_concurrency"
	KeyModeDefault            = "mode.default"
	KeyModeLocked             = "mode.locked"
	KeyVCSUserConfig          = "confinement.vcs_user_config"
	KeyHiddenEnvHide          = "confinement.hidden_env.hide"
	KeyHiddenEnvShow          = "confinement.hidden_env.show"
	KeyDomainGrants           = domainGrantsKey
	KeyWritableFolders        = writableFoldersKey
	KeyOutsideSandboxCommands = "outside_sandbox_commands"
	KeyMCPServers             = mcpServersKey
	KeyMCPCredentials         = "mcp_credentials"
	KeyAuthMCPOAuth           = "auth.mcp_oauth"
	keyModelFavorites         = "model.favorites"
)

type MCPCredentialSet struct{ Origin, Token, TokenEnv string }

type MCPOAuthSet struct {
	ServerURL, Issuer, ClientID, ClientSecret, AccessToken, RefreshToken, ExpiresAt, TokenEndpoint string
}

type MCPOAuthDelete struct{ ServerURL string }

type DomainGrant struct {
	Host string
	Port int
}

const favoritesSub = "favorites"

// auth container/sub-key names for the nested auth.openai-chatgpt mapping.
const (
	authKey         = "auth"
	authChatGPTSub  = "openai-chatgpt"
	authMCPOAuthSub = "mcp_oauth"
)

const KeyProviderPrefix = "provider."

const (
	KeyOpenRouterRoutingDataCollection = "provider.openrouter.routing.data_collection"
	KeyOpenRouterRoutingSort           = "provider.openrouter.routing.sort"
	KeyOpenRouterRoutingMaxPrice       = "provider.openrouter.routing.max_price"
	KeyOpenRouterRoutingQuantizations  = "provider.openrouter.routing.quantizations"
)

const (
	openRouterProviderID = "openrouter"
	routingKey           = "routing"
	routingSortDefault   = "default"
	maxPriceKey          = "max_price"
	quantizationsKey     = "quantizations"
)

type OpenRouterMaxPrice struct {
	Model string
	Price provider.MaxPrice
}

type OpenRouterQuantization struct {
	Model        string
	Quantization provider.Quantization
	Delete       bool
}

var errNoOpenRouterEntry = errors.New("config.RewriteKey: the settings file has no provider.openrouter entry")

// The parser's message quotes source lines, which can hold api keys or session tokens.
var errUnparseableRewrite = errors.New("config.RewriteKey: the rewritten settings file would not parse as YAML")

// providerKey is the top-level container key holding the provider.<name> map.
const providerKey = "provider"

// ErrReservedProviderID is returned by RewriteKey/Persist when a caller tries to
// write provider.openai-chatgpt. That provider id is built-in and reserved; a
// user-defined provider.openai-chatgpt entry is rejected at load, and its session
// credentials are stored only under auth.openai-chatgpt. The writer refuses it
// regardless of caller so the credential-write path is fail-closed.
var ErrReservedProviderID = errors.New("provider.openai-chatgpt is reserved; its credentials are stored under auth.openai-chatgpt, not as a provider entry")

// authDeleteValue is the sentinel newValue type that RewriteKey/Persist treat as
// "delete auth.openai-chatgpt" rather than "set it", so logout deletes reuse the
// same sidecar lock and atomic-write path as writes.
type authDeleteValue struct{}

// AuthDelete is the newValue sentinel passed to Persist/RewriteKey with
// KeyAuthOpenAIChatGPT to delete the stored ChatGPT session instead of writing
// one. Deleting an absent session is a no-op success that creates no file.
var AuthDelete any = authDeleteValue{}

// permissionDeleteValue is the sentinel newValue type that RewriteKey/Persist
// treat as "remove the permission entry matching this DedupKey" under
// KeyPermissions rather than "append one", so a revoke reuses the same sidecar
// lock and atomic-write path as an append. Deleting an absent entry is
// a no-op success that writes nothing.
type permissionDeleteValue struct {
	key permissions.DedupKey
}

// PermissionDelete is the newValue passed to Persist/RewriteKey with
// KeyPermissions to remove the permission entry whose identity matches dedupKey,
// instead of appending one. Removing an entry that is absent — no file, no
// permissions: key, or no matching entry — is a no-op success that creates no
// file.
func PermissionDelete(dedupKey permissions.DedupKey) any {
	return permissionDeleteValue{key: dedupKey}
}

type PermissionDeleteOp struct {
	Key     permissions.DedupKey
	Removed bool
}

// modelActiveCommentBlock is the comment block inserted immediately
// above model.active when this writer creates that key or first inserts it
// into an existing file. Replacements of an existing key leave whatever
// leading comment is on disk untouched via byte-splice.
const modelActiveCommentBlock = "# This file holds this machine's own settings for this project; it is not shared with the team.\n" +
	"# model.active is rewritten whenever you pick a model in this project.\n" +
	"# Manual edits to this key will be overwritten the next time you pick a model here.\n"

// modelMapCommentBlock is the comment block written above the model:
// map when this writer creates a settings file from absence on a
// model.last_used path. The first-run global file already carries this comment
// per canonicalModelBlock in internal/bootstrap; this constant exists only for
// the create-from-absence path that the shared persistence function's
// create-file-if-absent rule covers.
const modelMapCommentBlock = "# model.last_used is managed automatically by codemeld.\n" +
	"# It records the most recent model and effort you picked in any project,\n" +
	"# and is used as the default for folders you have not yet used with codemeld.\n" +
	"# Manual edits to this key will be overwritten the next time you pick a model.\n"

// settingsFileMode matches the 0600 mode used elsewhere for
// settings.yaml so a settings file this helper creates from absence does not
// expose plaintext API keys.
const settingsFileMode os.FileMode = 0o600

// RewriteKey persists one codemeld-owned YAML key (KeyPermissions,
// KeyModelActive, KeyModelLastUsed, KeyAuthOpenAIChatGPT, KeyAttribution, or a
// KeyProviderPrefix+name provider entry) into the file at path, preserving every
// other top-level or nested key, comment, and adjacent whitespace byte-for-byte
// per step (3). newValue is a permissions.PermissionEntry for
// KeyPermissions, or any yaml.Marshal-able payload (typically yaml.MapSlice
// with provider/id/effort in that order) for the two model keys. For a
// KeyProviderPrefix+name key newValue is a yaml.Marshal-able provider.ProviderEntry
// shape, schema-validated before any write; writing provider.openai-chatgpt is
// refused (ErrReservedProviderID). Returns
// (zero, zero, nil) on success; fsutil.WriteAtomic's (step, cat, err)
// unchanged on atomic-write failure; or (fsutil.LoadStep, best-effort cat, err)
// for any pre-write failure with the on-disk file untouched.
func RewriteKey(path, key string, newValue any) (fsutil.AtomicWriteStep, fserrors.Category, error) {
	return rewriteKey(&settingsRewrite{path: path}, key, newValue)
}

func rewriteKeyAt(dir *os.File, path string, source fsutil.FileSnapshot, key string, newValue any) (fsutil.AtomicWriteStep, fserrors.Category, error) {
	return rewriteKey(&settingsRewrite{path: path, dir: dir, source: source.Data, exists: source.Exists, supplied: true}, key, newValue)
}

type settingsRewrite struct {
	path      string
	dir       *os.File
	source    []byte
	exists    bool
	supplied  bool
	published []byte
}

func (r *settingsRewrite) read() ([]byte, bool, fsutil.AtomicWriteStep, fserrors.Category, error) {
	if r.supplied {
		return r.source, r.exists, "", "", nil
	}
	return readOrAbsent(r.path)
}

func (r *settingsRewrite) publish(body []byte) (fsutil.AtomicWriteStep, fserrors.Category, error) {
	if _, err := parser.ParseBytes(body, parser.ParseComments); err != nil {
		return fsutil.LoadStep, fserrors.IOError, errUnparseableRewrite
	}
	var root any
	if err := yaml.Unmarshal(body, &root); err != nil {
		return fsutil.LoadStep, fserrors.IOError, errUnparseableRewrite
	}
	r.published = append([]byte{}, body...)
	if r.dir != nil {
		step, cat, _, err := fsutil.WriteAtomicReplaceAt(r.dir, filepath.Base(r.path), r.published, settingsFileMode, nil, nil)
		return step, cat, err
	}
	return fsutil.WriteAtomic(r.path, r.published, settingsFileMode)
}

func rewriteKey(r *settingsRewrite, key string, newValue any) (fsutil.AtomicWriteStep, fserrors.Category, error) {
	switch key {
	case KeyPermissions:
		switch v := newValue.(type) {
		case permissions.PermissionEntry:
			return rewritePermissions(r, v)
		case permissionDeleteValue:
			return removePermissionEntry(r, &PermissionDeleteOp{Key: v.key})
		case *PermissionDeleteOp:
			if v == nil {
				return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: %q delete payload is nil", key)
			}
			return removePermissionEntry(r, v)
		default:
			return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: %q requires a permissions.PermissionEntry or PermissionDelete payload, got %T", key, newValue)
		}
	case KeyModelActive:
		return rewriteModelSubkey(r, "active", newValue)
	case KeyModelLastUsed:
		return rewriteModelSubkey(r, "last_used", newValue)
	case keyModelFavorites:
		op, ok := newValue.(*favoriteToggleValue)
		if !ok {
			return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: %q requires a prepared favorite toggle payload, got %T", key, newValue)
		}
		return rewriteModelFavorites(r, op)
	case KeyAuthOpenAIChatGPT:
		if _, isDelete := newValue.(authDeleteValue); isDelete {
			return deleteAuthChatGPT(r)
		}
		return setAuthChatGPT(r, newValue)
	case KeyAttribution:
		on, ok := newValue.(bool)
		if !ok {
			return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: %q requires a bool payload, got %T", key, newValue)
		}
		return setAttribution(r, on)
	case KeySystemOne:
		name, ok := newValue.(string)
		if !ok {
			return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: %q requires a string payload, got %T", key, newValue)
		}
		return setSystemOne(r, name)
	case KeyRetentionDays:
		days, ok := newValue.(int)
		if !ok || days < 1 {
			return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: %q requires an int >= 1, got %T %v", key, newValue, newValue)
		}
		return setNestedScalar(r, "sessions", "retention_days", strconv.Itoa(days))
	case KeyAgentMaxConcurrency:
		n, ok := newValue.(int)
		if !ok || n < 1 {
			return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: %q requires an int >= 1, got %T %v", key, newValue, newValue)
		}
		return setNestedScalar(r, "agent", "max_concurrency", strconv.Itoa(n))
	case KeyModeDefault:
		v, ok := newValue.(string)
		if !ok || (v != "plan" && v != "build" && v != "auto_edits") {
			return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: %q requires \"plan\", \"build\" or \"auto_edits\", got %T %v", key, newValue, newValue)
		}
		return setNestedScalar(r, "mode", "default", v)
	case KeyModeLocked:
		locked, ok := newValue.(bool)
		if !ok {
			return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: %q requires a bool payload, got %T", key, newValue)
		}
		return setNestedScalar(r, "mode", "locked", strconv.FormatBool(locked))
	case KeyVCSUserConfig:
		v, ok := newValue.(string)
		if !ok || (v != "allow" && v != "block") {
			return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: %q requires \"allow\" or \"block\", got %T %v", key, newValue, newValue)
		}
		return setNestedScalar(r, "confinement", "vcs_user_config", v)
	case KeyHiddenEnvHide, KeyHiddenEnvShow:
		return rewriteHiddenEnvList(r, key, newValue)
	case blockedPathsKey:
		return rewriteBlockedPaths(r, newValue)
	case KeyDomainGrants:
		g, ok := newValue.(DomainGrant)
		if !ok || g.Host == "" || g.Port < 1 || g.Port > 65535 {
			return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: %q requires a DomainGrant with a host and a port from 1 to 65535, got %T", key, newValue)
		}
		return addDomainGrant(r, g)
	case KeyWritableFolders, KeyOutsideSandboxCommands:
		return rewriteWritableFolders(r, key, newValue)
	case KeyMCPServers:
		switch v := newValue.(type) {
		case MCPServer:
			return addMCPServer(r, v)
		case mcpServerRemove:
			return removeMCPServer(r, string(v))
		case mcpServerRename:
			return renameMCPServer(r, v)
		}
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: %q requires an MCPServerAdd, MCPServerRename or MCPServerRemove payload, got %T", key, newValue)
	case KeyMCPCredentials:
		v, ok := newValue.(MCPCredentialSet)
		if !ok {
			return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: %q requires an MCPCredentialSet payload, got %T", key, newValue)
		}
		return setMCPCredential(r, MCPCredential(v))
	case KeySkillChildModels:
		switch v := newValue.(type) {
		case skillChildModelSet:
			return rewriteSkillChildModels(r, v.Skill, &v.SkillChildModel)
		case skillChildModelClear:
			return rewriteSkillChildModels(r, string(v), nil)
		}
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: %q requires a SetSkillChildModel or ClearSkillChildModel payload, got %T", key, newValue)
	case KeyAuthMCPOAuth:
		switch v := newValue.(type) {
		case MCPOAuthSet:
			return rewriteMCPOAuth(r, v.ServerURL, &v)
		case MCPOAuthDelete:
			return rewriteMCPOAuth(r, v.ServerURL, nil)
		}
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: %q requires an MCPOAuthSet or MCPOAuthDelete payload, got %T", key, newValue)
	case KeyOpenRouterRoutingDataCollection, KeyOpenRouterRoutingSort:
		v, ok := newValue.(string)
		if !ok {
			return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: %q requires a string payload, got %T", key, newValue)
		}
		return setOpenRouterRouting(r, key[strings.LastIndexByte(key, '.')+1:], v)
	case KeyOpenRouterRoutingMaxPrice:
		v, ok := newValue.(OpenRouterMaxPrice)
		if !ok || v.Model == "" {
			return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: %q requires an OpenRouterMaxPrice payload with a model id, got %T", key, newValue)
		}
		return setOpenRouterMaxPrice(r, v.Model, v.Price)
	case KeyOpenRouterRoutingQuantizations:
		v, ok := newValue.(OpenRouterQuantization)
		if !ok || v.Model == "" {
			return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: %q requires an OpenRouterQuantization payload with a model id, got %T", key, newValue)
		}
		return setOpenRouterQuantization(r, v)
	default:
		if name, ok := strings.CutPrefix(key, KeyProviderPrefix); ok && name != "" {
			return setProviderEntry(r, name, newValue)
		}
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: key %q is not in §Reserved Values \"Codemeld-owned YAML keys\"", key)
	}
}

// readOrAbsent returns the file's bytes plus exists=false on ErrNotExist; all
// other read errors are surfaced as LoadStep with the categorized errno.
func readOrAbsent(path string) (data []byte, exists bool, step fsutil.AtomicWriteStep, cat fserrors.Category, err error) {
	b, rerr := os.ReadFile(path)
	if rerr != nil {
		if errors.Is(rerr, fs.ErrNotExist) {
			return nil, false, "", "", nil
		}
		return nil, false, fsutil.LoadStep, fserrors.CategorizeErrno(rerr), rerr
	}
	return b, true, "", "", nil
}

// rootValues returns the slice of top-level MappingValueNodes for the first
// document of doc. A null or empty body yields a nil slice with no error.
func rootValues(doc *ast.File) ([]*ast.MappingValueNode, error) {
	if doc == nil || len(doc.Docs) == 0 {
		return nil, nil
	}
	body := doc.Docs[0].Body
	if body == nil {
		return nil, nil
	}
	switch v := body.(type) {
	case *ast.MappingNode:
		return v.Values, nil
	case *ast.MappingValueNode:
		return []*ast.MappingValueNode{v}, nil
	case *ast.NullNode:
		return nil, nil
	default:
		return nil, fmt.Errorf("config.RewriteKey: root is not a mapping (got %T)", body)
	}
}

// findMV returns the MappingValueNode whose key string matches key, or nil.
func findMV(vals []*ast.MappingValueNode, key string) *ast.MappingValueNode {
	for _, mv := range vals {
		if mappingKeyString(mv) == key {
			return mv
		}
	}
	return nil
}

func mappingKeyString(mv *ast.MappingValueNode) string {
	if sn, ok := mv.Key.(*ast.StringNode); ok {
		return sn.Value
	}
	return mv.Key.String()
}

// startOfLine returns the byte offset of the first byte of the line containing
// the 0-based byte index offset.
func startOfLine(data []byte, offset int) int {
	if offset > len(data) {
		offset = len(data)
	}
	if offset <= 0 {
		return 0
	}
	return bytes.LastIndexAny(data[:offset], "\r\n") + 1
}

// lineColumnOffset returns the 0-based byte index in data for a 1-based
// (line, column). goccy/go-yaml's Position.Offset is unreliable across comment
// lines (each scanned comment loses one offset unit because the scanner
// advances past '#' without updating its offset counter), so Line+Column is
// the trustworthy way to locate a token's start byte.
func lineColumnOffset(data []byte, line, column int) int {
	if line < 1 {
		return 0
	}
	if column < 1 {
		column = 1
	}
	curLine := 1
	curCol := 1
	for i := 0; i < len(data); {
		if curLine == line && curCol == column {
			return i
		}
		if data[i] == '\n' || (data[i] == '\r' && (i+1 == len(data) || data[i+1] != '\n')) {
			curLine++
			curCol = 1
			i++
			continue
		}
		_, size := utf8.DecodeRune(data[i:])
		i += size
		curCol++
	}
	return len(data)
}

// tokenOffset returns the 0-based byte offset where the token begins.
func tokenOffset(data []byte, t *token.Token) int {
	if t == nil || t.Position == nil {
		return 0
	}
	return lineColumnOffset(data, t.Position.Line, t.Position.Column)
}

func exactTokenOffset(data []byte, t *token.Token) int {
	offset := tokenOffset(data, t)
	if t == nil || t.Value == "" || bytes.HasPrefix(data[offset:], []byte(t.Value)) {
		return offset
	}
	lineEnd := lineEndAfter(data, offset)
	if i := bytes.Index(data[offset:lineEnd], []byte(t.Value)); i >= 0 {
		return offset + i
	}
	return offset
}

// dashColumnFromSource returns the 0-based column where the first '-' of the
// block sequence's first entry sits, by scanning the line of the first entry's
// first token. Returns -1 when no '-' is found before the token (unexpected
// for a block sequence).
func dashColumnFromSource(data []byte, seq *ast.SequenceNode) int {
	if len(seq.Values) == 0 {
		return -1
	}
	tok := seq.Values[0].GetToken()
	if tok == nil || tok.Position == nil {
		return -1
	}
	tokenIdx := tokenOffset(data, tok)
	lineStart := startOfLine(data, tokenIdx)
	for i := lineStart; i < tokenIdx && i < len(data); i++ {
		if data[i] == '-' {
			return i - lineStart
		}
	}
	for end := lineStart; end > 0; {
		prev := end - 1
		if prev > 0 && data[prev] == '\n' && data[prev-1] == '\r' {
			prev--
		}
		start := startOfLine(data, prev)
		line := data[start:prev]
		content := bytes.TrimLeft(line, " \t")
		if len(content) == 0 || content[0] == '#' {
			end = start
			continue
		}
		if rest := bytes.TrimLeft(content[1:], " \t"); content[0] == '-' && (len(rest) == 0 || rest[0] == '#') {
			return len(line) - len(content)
		}
		return -1
	}
	return -1
}

// leadingEdge returns the start-of-line offset of mv's leading comment block, or of mv's key line when no comment is attached.
func leadingEdge(data []byte, mv *ast.MappingValueNode) int {
	if mv.Comment != nil && len(mv.Comment.Comments) > 0 {
		first := mv.Comment.Comments[0].GetToken()
		if first != nil && first.Position != nil {
			return startOfLine(data, tokenOffset(data, first))
		}
	}
	keyTok := mv.Key.GetToken()
	if keyTok != nil && keyTok.Position != nil {
		return startOfLine(data, tokenOffset(data, keyTok))
	}
	return 0
}

// blockEnd returns the byte offset where the block whose first mapping value
// is at siblings[idx] ends. With a next sibling, that is the next sibling's
// leading edge; without one, the end-of-file.
func blockEnd(data []byte, siblings []*ast.MappingValueNode, idx int) int {
	if idx+1 < len(siblings) {
		return leadingEdge(data, siblings[idx+1])
	}
	return documentEnd(data)
}

func documentEnd(data []byte) int {
	for off := 0; off < len(data); {
		if rest, ok := bytes.CutPrefix(data[off:], []byte("...")); ok && (len(rest) == 0 || strings.ContainsRune(" \t\r\n", rune(rest[0]))) {
			return off
		}
		next := bytes.IndexAny(data[off:], "\r\n")
		if next < 0 {
			break
		}
		off += next + 1
		if data[off-1] == '\r' && off < len(data) && data[off] == '\n' {
			off++
		}
	}
	return len(data)
}

// indexInValues returns mv's index in siblings, or -1 if absent.
func indexInValues(siblings []*ast.MappingValueNode, mv *ast.MappingValueNode) int {
	for i, x := range siblings {
		if x == mv {
			return i
		}
	}
	return -1
}

// rewritePermissions appends entry to permissions: per step (3)
// dedup-on-existing-entry leaves the existing entry where it is.
func rewritePermissions(r *settingsRewrite, entry permissions.PermissionEntry) (fsutil.AtomicWriteStep, fserrors.Category, error) {
	entryBytes, mErr := permissions.MarshalEntry(entry)
	if mErr != nil {
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: marshal permission entry: %w", mErr)
	}
	entryLines := strings.Split(strings.TrimRight(string(entryBytes), "\n"), "\n")

	data, exists, step, cat, rerr := r.read()
	if rerr != nil {
		return step, cat, rerr
	}

	if !exists || len(bytes.TrimSpace(data)) == 0 {
		body := buildMinimalPermissionsFile(entryLines)
		return r.publish(body)
	}

	doc, perr := parser.ParseBytes(data, parser.ParseComments)
	if perr != nil {
		return fsutil.LoadStep, fserrors.IOError, perr
	}
	vals, verr := rootValues(doc)
	if verr != nil {
		return fsutil.LoadStep, "", verr
	}
	permsMV := findMV(vals, "permissions")

	if permsMV == nil {
		var entryMap yaml.MapSlice
		if err := yaml.UnmarshalWithOptions(entryBytes, &entryMap, yaml.UseOrderedMap()); err != nil {
			return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: re-decode permission entry: %w", err)
		}
		flow, err := flowYAML([]yaml.MapSlice{entryMap}, KeyPermissions)
		if err != nil {
			return fsutil.LoadStep, "", err
		}
		body, err := insertTopLevelEntry(data, doc, buildPermissionsBlock(entryLines, 0), KeyPermissions+": "+flow)
		if err != nil {
			return fsutil.LoadStep, "", err
		}
		return r.publish(body)
	}

	existing, perr := readExistingPermissions(data, r.path)
	if perr != nil {
		return fsutil.LoadStep, fserrors.IOError, perr
	}
	target := entry.DedupKey()
	for _, e := range existing {
		if e.DedupKey() == target {
			return "", "", nil
		}
	}

	idx := indexInValues(vals, permsMV)
	body, sErr := splicePermissionAppend(data, permsMV, vals, idx, entryLines)
	if sErr != nil {
		return fsutil.LoadStep, "", sErr
	}
	return r.publish(body)
}

// removePermissionEntry removes the permission entry whose DedupKey matches key
// from permissions:, preserving every unrelated entry, key, comment, and adjacent
// whitespace byte-for-byte — the destructive counterpart of rewritePermissions.
// An absent file, an absent permissions: key, or a key that matches no entry is a
// clean no-op that writes nothing. Removing the only entry drops the whole
// permissions: block (mirroring deleteAuthChatGPT's empty-container removal) so no
// stray permissions: [] artifact is left behind. Existing entries are re-validated
// first, so a malformed permission list is refused rather than rewritten.
func removePermissionEntry(r *settingsRewrite, op *PermissionDeleteOp) (fsutil.AtomicWriteStep, fserrors.Category, error) {
	op.Removed = false
	key := op.Key
	publish := func(body []byte) (fsutil.AtomicWriteStep, fserrors.Category, error) {
		step, cat, err := r.publish(body)
		op.Removed = err == nil
		return step, cat, err
	}
	data, exists, step, cat, rerr := r.read()
	if rerr != nil {
		return step, cat, rerr
	}
	if !exists || len(bytes.TrimSpace(data)) == 0 {
		return "", "", nil
	}

	existing, perr := readExistingPermissions(data, r.path)
	if perr != nil {
		return fsutil.LoadStep, fserrors.IOError, perr
	}
	target := -1
	for i, e := range existing {
		if e.DedupKey() == key {
			target = i
			break
		}
	}
	if target < 0 {
		return "", "", nil
	}

	doc, perr := parser.ParseBytes(data, parser.ParseComments)
	if perr != nil {
		return fsutil.LoadStep, fserrors.IOError, perr
	}
	vals, verr := rootValues(doc)
	if verr != nil {
		return fsutil.LoadStep, "", verr
	}
	permsMV := findMV(vals, "permissions")
	if permsMV == nil {
		return "", "", nil
	}
	seq, ok := permsMV.Value.(*ast.SequenceNode)
	if !ok || len(seq.Values) == 0 {
		return "", "", nil
	}
	if target >= len(seq.Values) {
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: permission entry %d out of range for %d sequence values", target, len(seq.Values))
	}

	// Removing the only entry would leave an empty sequence; drop the whole
	// permissions: block instead of leaving `permissions: []` behind.
	if len(seq.Values) == 1 {
		body, rErr := removeTopLevelBlock(data, doc, permsMV, vals)
		if rErr != nil {
			return fsutil.LoadStep, "", rErr
		}
		return publish(body)
	}

	permsIdx := indexInValues(vals, permsMV)
	if seq.IsFlowStyle {
		body, fErr := removeFlowSequenceEntry(data, seq, target)
		if fErr != nil {
			return fsutil.LoadStep, "", fErr
		}
		return publish(body)
	}
	return publish(removeBlockSequenceEntry(data, seq, vals, permsIdx, target))
}

// removeBlockSequenceEntry returns data with block-sequence entry j — together
// with its own leading head comment, if any — removed, preserving every other
// entry's bytes, ordering, and comments. For a non-final entry the removal stops
// at the next entry's leading edge (so that entry's head comment survives); for
// the final entry it stops just past the newline ending the entry's last line, so
// a blank-line separator before any following key and trailing bytes survive. The
// first entry's start is taken from the line after the permissions: key, not its
// leading edge: goccy attaches a comment between the key and the first dash to the
// block region rather than to entry 0, so this is what lets that comment go with
// the entry it labels. Caller guarantees 0 <= j < len(seq.Values).
func removeBlockSequenceEntry(data []byte, seq *ast.SequenceNode, rootSiblings []*ast.MappingValueNode, permsIdx, j int) []byte {
	var start int
	if j == 0 {
		start = lineAfterKey(data, rootSiblings[permsIdx])
	} else {
		start = seqEntryLeadingEdge(data, seq, j)
	}
	var end int
	if j+1 < len(seq.Values) {
		end = seqEntryLeadingEdge(data, seq, j+1)
	} else {
		end = lineEndAfter(data, subtreeEnd(data, seq))
	}
	return spliceBytes(data, start, end, "")
}

// lineAfterKey returns the byte offset of the start of the line immediately after
// mv's key line — i.e. just past the newline that ends "<key>:". Used to bound a
// first-entry removal at the line below permissions: so a comment goccy parked in
// the block region (between the key and the first dash) is taken with entry 0.
func lineAfterKey(data []byte, mv *ast.MappingValueNode) int {
	keyTok := mv.Key.GetToken()
	if keyTok == nil || keyTok.Position == nil {
		return 0
	}
	return lineEndAfter(data, startOfLine(data, tokenOffset(data, keyTok)))
}

// seqEntryLeadingEdge returns the start-of-line offset of block-sequence entry k's
// leading head-comment block, or of entry k's own dash line when no head comment
// is attached. It is the sequence-entry analogue of leadingEdge: bounding a
// removal at these edges makes a deleted entry take its own comment with it while
// every sibling entry's comment survives. The dash token (SequenceEntry.Start) is
// preferred over the value's first token so a dash on its own line is not orphaned.
func seqEntryLeadingEdge(data []byte, seq *ast.SequenceNode, k int) int {
	if k < len(seq.ValueHeadComments) {
		if cg := seq.ValueHeadComments[k]; cg != nil && len(cg.Comments) > 0 {
			if first := cg.Comments[0].GetToken(); first != nil && first.Position != nil {
				return startOfLine(data, tokenOffset(data, first))
			}
		}
	}
	if k < len(seq.Entries) && seq.Entries[k] != nil {
		if dash := seq.Entries[k].Start; dash != nil && dash.Position != nil {
			return startOfLine(data, tokenOffset(data, dash))
		}
	}
	if tok := seq.Values[k].GetToken(); tok != nil && tok.Position != nil {
		return startOfLine(data, tokenOffset(data, tok))
	}
	return 0
}

// removeFlowSequenceEntry returns data with flow-sequence entry j and one
// adjacent comma removed; no comment is ever removed, since a comment between
// entries may belong to a retained one. Caller guarantees
// 0 <= j < len(seq.Values).
func removeFlowSequenceEntry(data []byte, seq *ast.SequenceNode, j int) ([]byte, error) {
	start, end, err := flowEntryBraces(data, seq, j)
	if err != nil {
		return nil, err
	}
	prevEnd := -1
	if j > 0 {
		if _, prevEnd, err = flowEntryBraces(data, seq, j-1); err != nil {
			return nil, err
		}
		if !bytes.ContainsAny(data[prevEnd:start], "\r\n") {
			return spliceBytes(data, prevEnd, end, ""), nil
		}
	}
	bound := len(data)
	if seq.End != nil && seq.End.Position != nil {
		bound = tokenOffset(data, seq.End)
	}
	if comma := skipFlowGapComments(data, end, bound); comma < bound && data[comma] == ',' {
		if skipFlowBlanks(data, end, bound) == comma {
			s, e := flowRemovalRange(data, start, comma+1)
			return spliceBytes(data, s, e, ""), nil
		}
		s, e := flowRemovalRange(data, start, end)
		return spliceBytes(spliceBytes(data, comma, comma+1, ""), s, e, ""), nil
	}
	if j == 0 {
		if len(seq.Values) == 1 {
			s, e := flowRemovalRange(data, start, end)
			return spliceBytes(data, s, e, ""), nil
		}
		return nil, errors.New("config.RewriteKey: flow entry 0 has no ',' after it")
	}
	comma := skipFlowGapComments(data, prevEnd, start)
	if comma >= start || data[comma] != ',' {
		return nil, fmt.Errorf("config.RewriteKey: flow entry %d has no ',' before it", j)
	}
	s, e := flowRemovalRange(data, start, end)
	return spliceBytes(spliceBytes(data, s, e, ""), comma, comma+1, ""), nil
}

func skipFlowGapComments(data []byte, p, bound int) int {
	for p < bound {
		switch {
		case data[p] == '#':
			p = min(lineEnd(data, p), bound)
		case isFlowSpace(data[p]):
			p++
		default:
			return p
		}
	}
	return p
}

// flowEntryBraces returns [start, end) byte offsets of flow-sequence entry k:
// start at its '{' and end just past its '}'.
func flowEntryBraces(data []byte, seq *ast.SequenceNode, k int) (start, end int, err error) {
	mn, ok := seq.Values[k].(*ast.MappingNode)
	if !ok {
		return 0, 0, fmt.Errorf("config.RewriteKey: flow permission entry %d is not a mapping (got %T)", k, seq.Values[k])
	}
	if mn.Start == nil || mn.Start.Position == nil || mn.End == nil || mn.End.Position == nil {
		return 0, 0, fmt.Errorf("config.RewriteKey: flow permission entry %d missing '{'/'}' tokens", k)
	}
	return tokenOffset(data, mn.Start), tokenOffset(data, mn.End) + 1, nil
}

// buildMinimalPermissionsFile returns the bytes of a minimal settings document
// containing only permissions: <one entry>.
func buildMinimalPermissionsFile(entryLines []string) []byte {
	var b strings.Builder
	b.WriteString("permissions:\n")
	writeSequenceEntry(&b, entryLines, 2)
	return []byte(b.String())
}

// buildPermissionsBlock returns "permissions:\n" followed by one block sequence
// entry at the given key column (0 for top-level).
func buildPermissionsBlock(entryLines []string, keyCol int) string {
	var b strings.Builder
	b.WriteString(strings.Repeat(" ", keyCol))
	b.WriteString("permissions:\n")
	writeSequenceEntry(&b, entryLines, keyCol+2)
	return b.String()
}

// writeSequenceEntry writes one block-sequence entry: "<dashIndent>- <line0>"
// then "<dashIndent>  <lineN>" for each subsequent line. dashIndent is the
// column the "-" sits at.
func writeSequenceEntry(b *strings.Builder, entryLines []string, dashIndent int) {
	dash := strings.Repeat(" ", dashIndent)
	cont := strings.Repeat(" ", dashIndent+2)
	for i, line := range entryLines {
		if i == 0 {
			b.WriteString(dash)
			b.WriteString("- ")
			b.WriteString(line)
			b.WriteString("\n")
		} else {
			b.WriteString(cont)
			b.WriteString(line)
			b.WriteString("\n")
		}
	}
}

// appendBlockAtEnd appends block at the end of data, inserting a separating
// newline when data does not already end with one.
func appendBlockAtEnd(data []byte, block string) []byte {
	var b bytes.Buffer
	b.Write(data)
	if len(data) > 0 && !isLineBreak(data[len(data)-1]) {
		b.WriteByte('\n')
	}
	b.WriteString(block)
	return b.Bytes()
}

func rootMapping(doc *ast.File) yamlMapping {
	if doc == nil || len(doc.Docs) == 0 {
		return yamlMapping{}
	}
	root, _ := asYAMLMapping(doc.Docs[0].Body)
	return root
}

func insertTopLevelEntry(data []byte, doc *ast.File, block, flowEntry string) ([]byte, error) {
	root := rootMapping(doc)
	if root.flow != nil {
		return insertMappingEntry(data, root, nil, flowEntry)
	}
	if len(root.values) > 0 {
		if col := root.values[0].Key.GetToken().Position.Column - 1; col > 0 {
			lines := strings.SplitAfter(block, "\n")
			for i, ln := range lines {
				if strings.TrimSpace(ln) != "" {
					lines[i] = strings.Repeat(" ", col) + ln
				}
			}
			block = strings.Join(lines, "")
		}
	}
	at := documentEnd(data)
	return append(appendBlockAtEnd(data[:at:at], block), data[at:]...), nil
}

func flowYAML(v any, what string) (string, error) {
	b, err := yaml.MarshalWithOptions(v, yaml.Flow(true))
	if err != nil {
		return "", fmt.Errorf("config.RewriteKey: marshal %s flow value failed", what)
	}
	return strings.TrimSpace(string(b)), nil
}

// readExistingPermissions re-decodes the on-disk permissions: list into
// validated entries in source order; returns nil for an absent or null key.
func readExistingPermissions(data []byte, path string) ([]permissions.PermissionEntry, error) {
	var raw map[string]any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("config.RewriteKey: re-decode for permissions: %w", err)
	}
	listRaw, ok := raw["permissions"]
	if !ok || listRaw == nil {
		return nil, nil
	}
	list, ok := listRaw.([]any)
	if !ok {
		return nil, fmt.Errorf("config.RewriteKey: permissions is not a list (got %T)", listRaw)
	}
	out := make([]permissions.PermissionEntry, 0, len(list))
	for i, item := range list {
		m, ok := toStringMap(item)
		if !ok {
			return nil, fmt.Errorf("config.RewriteKey: permissions[%d] is not a mapping (got %T)", i, item)
		}
		e, perr := permissions.ParseEntry(m, path, i)
		if perr != nil {
			return nil, fmt.Errorf("config.RewriteKey: parse existing permissions[%d]: %w", i, perr)
		}
		out = append(out, e)
	}
	return out, nil
}

// toStringMap normalizes goccy's interface-keyed maps into string-keyed form
// so permissions.ParseEntry can validate them.
func toStringMap(v any) (map[string]any, bool) {
	switch m := v.(type) {
	case map[string]any:
		return m, true
	case map[any]any:
		out := make(map[string]any, len(m))
		for k, vv := range m {
			ks, ok := k.(string)
			if !ok {
				return nil, false
			}
			out[ks] = vv
		}
		return out, true
	default:
		return nil, false
	}
}

// splicePermissionAppend produces new bytes with entryLines appended to
// permissions:. permsMV must be the existing permissions: MappingValueNode.
// For a non-empty flow sequence the new entry is spliced before the closing
// ']' as a flow-form mapping so existing entry bytes — including inter-entry
// whitespace, quoting, and ordering the user authored — survive untouched.
func splicePermissionAppend(data []byte, permsMV *ast.MappingValueNode, siblings []*ast.MappingValueNode, idx int, entryLines []string) ([]byte, error) {
	keyTok := permsMV.Key.GetToken()
	if keyTok == nil || keyTok.Position == nil {
		return nil, errors.New("config.RewriteKey: permissions key has no position")
	}
	keyCol := keyTok.Position.Column - 1 // 0-based column for the key

	if seq, ok := permsMV.Value.(*ast.SequenceNode); ok && len(seq.Values) > 0 {
		if !seq.IsFlowStyle {
			// Block sequence: append at tail, preserving every existing entry's
			// bytes. Locate the dash column from source since goccy AST tokens
			// skip the dash character itself.
			dashCol := dashColumnFromSource(data, seq)
			if dashCol < 0 {
				dashCol = keyCol + 2
			}
			end := blockEnd(data, siblings, idx)
			insertAt, needNL := appendInsertionPoint(data, end)
			var rep strings.Builder
			if needNL {
				rep.WriteString("\n")
			}
			writeSequenceEntry(&rep, entryLines, dashCol)
			return spliceBytes(data, insertAt, insertAt, rep.String()), nil
		}
		// Non-empty flow sequence: insert the new entry as a flow mapping just
		// before the closing ']'. Every byte before the splice point survives,
		// so existing entry formatting, quoting, ordering, and inter-entry
		// whitespace are preserved.
		if seq.End == nil || seq.End.Position == nil {
			return nil, errors.New("config.RewriteKey: flow permissions has no closing ']' token")
		}
		endPos := tokenOffset(data, seq.End)
		ins := ", " + entryLinesToFlow(entryLines)
		return spliceBytes(data, endPos, endPos, ins), nil
	}

	// Empty flow sequence (`permissions: []`), null, or otherwise empty: replace
	// the entire value with a block-sequence containing the new entry.
	valStart, valEnd := valueRangeAfterColon(data, permsMV, siblings, idx)
	dashCol := keyCol + 2
	var rep strings.Builder
	rep.WriteString("\n")
	writeSequenceEntry(&rep, entryLines, dashCol)
	return spliceBytes(data, valStart, valEnd, strings.TrimRight(rep.String(), "\n")), nil
}

// entryLinesToFlow joins block-form "key: value" entry lines into a single
// flow mapping like "{kind: direct, subject: ls, path_scope: \"*\", grant_kind: global}".
// Caller must guarantee each line is a self-contained "key: value" pair, which
// permissions.MarshalEntry produces by construction.
func entryLinesToFlow(entryLines []string) string {
	var b strings.Builder
	b.WriteByte('{')
	for i, line := range entryLines {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(line)
	}
	b.WriteByte('}')
	return b.String()
}

// valueRangeAfterColon returns [start, end) covering everything after the
// MappingValueNode's ':' delimiter through the end of its value block. Used
// when we are replacing the entire value (flow {} or empty/null). Offsets
// returned are 0-based byte indices into data.
func valueRangeAfterColon(data []byte, mv *ast.MappingValueNode, siblings []*ast.MappingValueNode, idx int) (int, int) {
	start := 0
	if mv.Start != nil && mv.Start.Position != nil {
		// mv.Start is the ':' delimiter; advance one byte past it.
		start = tokenOffset(data, mv.Start) + 1
	} else if mv.Key.GetToken() != nil && mv.Key.GetToken().Position != nil {
		keyTok := mv.Key.GetToken()
		start = tokenOffset(data, keyTok) + len(keyTok.Origin)
		if start < len(data) && data[start] == ':' {
			start++
		}
	}
	end := blockEnd(data, siblings, idx)
	end = trimBackToContent(data, end)
	return start, end
}

// trimBackToContent moves end backward over any trailing '\n' bytes so the
// returned offset sits immediately after the last non-newline byte. It never
// crosses below start-of-data.
func trimBackToContent(data []byte, end int) int {
	for end > 0 && isLineBreak(data[end-1]) {
		end--
	}
	return end
}

// appendInsertionPoint returns the byte offset where appended content for a
// block ending at end (exclusive) should be inserted: just past the newline
// that terminates the last non-blank line in data[:end]. needLeadingNewline
// is true when data[:end]'s last content byte is not followed by a newline,
// signalling the caller must prefix its inserted bytes with '\n' to start a
// new line.
func appendInsertionPoint(data []byte, end int) (offset int, needLeadingNewline bool) {
	if end > len(data) {
		end = len(data)
	}
	i := end
	for i > 0 {
		c := data[i-1]
		if c == '\n' || c == ' ' || c == '\t' || c == '\r' {
			i--
			continue
		}
		break
	}
	nl := bytes.IndexAny(data[i:end], "\r\n")
	if nl < 0 {
		return i, true
	}
	if data[i+nl] == '\r' && i+nl+1 < end && data[i+nl+1] == '\n' {
		nl++
	}
	return i + nl + 1, false
}

// spliceBytes returns data[:start] + repl + data[end:].
func spliceBytes(data []byte, start, end int, repl string) []byte {
	out := make([]byte, 0, len(data)-end+start+len(repl))
	out = append(out, data[:start]...)
	out = append(out, repl...)
	out = append(out, data[end:]...)
	return out
}

// rewriteModelSubkey handles model.active and model.last_used writes, which
// share the same value shape (map of provider/id/effort) and on-disk layout.
func rewriteModelSubkey(r *settingsRewrite, sub string, newValue any) (fsutil.AtomicWriteStep, fserrors.Category, error) {
	valueYAML, mErr := yaml.Marshal(newValue)
	if mErr != nil {
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: marshal model.%s value: %w", sub, mErr)
	}
	valueLines := strings.Split(strings.TrimRight(string(valueYAML), "\n"), "\n")

	data, exists, step, cat, rerr := r.read()
	if rerr != nil {
		return step, cat, rerr
	}

	if !exists || len(bytes.TrimSpace(data)) == 0 {
		body := buildMinimalModelFile(sub, valueLines)
		return r.publish(body)
	}

	doc, perr := parser.ParseBytes(data, parser.ParseComments)
	if perr != nil {
		return fsutil.LoadStep, fserrors.IOError, perr
	}
	vals, verr := rootValues(doc)
	if verr != nil {
		return fsutil.LoadStep, "", verr
	}
	modelMV := findMV(vals, "model")
	if modelMV == nil {
		flow, err := flowYAML(yaml.MapSlice{{Key: sub, Value: newValue}}, "model."+sub)
		if err != nil {
			return fsutil.LoadStep, "", err
		}
		body, err := insertTopLevelEntry(data, doc, buildModelBlock(sub, valueLines, 0), "model: "+flow)
		if err != nil {
			return fsutil.LoadStep, "", err
		}
		return r.publish(body)
	}

	body, sErr := insertOrReplaceUnderModel(data, modelMV, vals, sub, valueLines)
	if sErr != nil {
		return fsutil.LoadStep, "", sErr
	}
	return r.publish(body)
}

// buildMinimalModelFile builds a minimal settings document for an
// absent-or-empty file containing only the requested model subkey.
// For model.last_used it includes the comment block above model:
// for model.active it includes the comment block above active:.
func buildMinimalModelFile(sub string, valueLines []string) []byte {
	var b strings.Builder
	if sub == "last_used" {
		b.WriteString(modelMapCommentBlock)
	}
	b.WriteString(buildModelBlock(sub, valueLines, 0))
	return []byte(b.String())
}

// buildModelBlock returns the textual form of a model: block at the given
// column with one subkey populated. For sub == "active" it interleaves the
// comment block above the active: key.
func buildModelBlock(sub string, valueLines []string, keyCol int) string {
	indent := strings.Repeat(" ", keyCol)
	subIndent := strings.Repeat(" ", keyCol+2)
	var b strings.Builder
	b.WriteString(indent)
	b.WriteString("model:\n")
	if sub == "active" {
		for _, ln := range strings.Split(strings.TrimRight(modelActiveCommentBlock, "\n"), "\n") {
			b.WriteString(subIndent)
			b.WriteString(ln)
			b.WriteString("\n")
		}
	}
	b.WriteString(subIndent)
	b.WriteString(sub)
	b.WriteString(":\n")
	valIndent := strings.Repeat(" ", keyCol+4)
	for _, ln := range valueLines {
		b.WriteString(valIndent)
		b.WriteString(ln)
		b.WriteString("\n")
	}
	return b.String()
}

// insertOrReplaceUnderModel handles the three subcases when model: already
// exists in the file: replace an existing subkey's value, insert a new subkey
// into a block model: mapping, or convert an empty/flow model: into a block
// mapping containing the new subkey.
func insertOrReplaceUnderModel(data []byte, modelMV *ast.MappingValueNode, rootSiblings []*ast.MappingValueNode, sub string, valueLines []string) ([]byte, error) {
	modelIdx := indexInValues(rootSiblings, modelMV)
	keyTok := modelMV.Key.GetToken()
	if keyTok == nil || keyTok.Position == nil {
		return nil, errors.New("config.RewriteKey: model key has no position")
	}
	modelKeyCol := keyTok.Position.Column - 1
	subCol := modelKeyCol + 2
	valCol := modelKeyCol + 4

	// Examine model:'s value type.
	switch v := modelMV.Value.(type) {
	case *ast.MappingNode:
		if v.IsFlowStyle {
			// `model: {}` or `model: {active: ..., ...}`.
			if len(v.Values) == 0 {
				// Empty flow: replace value bytes with a block mapping.
				start, end := valueRangeAfterColon(data, modelMV, rootSiblings, modelIdx)
				rep := buildModelValueBody(sub, valueLines, subCol, valCol, true)
				return spliceBytes(data, start, end, rep), nil
			}
			// Non-empty flow.
			subMV, _ := findSubMV(v.Values, sub)
			if subMV != nil {
				// Replace the target subkey's value bytes in place; every
				// other byte (including non-target subkey bytes) survives.
				return replaceFlowSubkeyValue(data, subMV, v, valueLines)
			}
			// Target subkey absent.
			if sub == "active" {
				// requires the comment block above active when
				// inserted into a file that did not previously contain the
				// key. Comments can not sit inside a flow mapping, so
				// convert the flow value to block form while preserving each
				// non-target subkey's source value bytes (formatting,
				// quoting, and any inner flow style intact).
				return convertFlowModelForActiveInsert(data, modelMV, rootSiblings, modelIdx, v, valueLines, subCol, valCol)
			}
			// last_used: insert as a flow entry before the closing '}'; the
			// preceding bytes (including every existing subkey) survive.
			return insertFlowSubkey(data, v, sub, valueLines)
		}
		// Block model: mapping. Walk its values.
		subMV, _ := findSubMV(v.Values, sub)
		if subMV != nil {
			return replaceBlockSubkeyValue(data, subMV, v.Values, rootSiblings, modelIdx, valueLines, valCol), nil
		}
		// Insert new subkey after the last existing one.
		return insertBlockSubkey(data, modelMV, rootSiblings, modelIdx, v, sub, valueLines, subCol, valCol), nil
	case *ast.NullNode, nil:
		// `model:` with null/implicit value. Replace value bytes with block.
		start, end := valueRangeAfterColon(data, modelMV, rootSiblings, modelIdx)
		rep := buildModelValueBody(sub, valueLines, subCol, valCol, true)
		return spliceBytes(data, start, end, rep), nil
	default:
		return nil, fmt.Errorf("config.RewriteKey: model: value has unsupported shape %T", v)
	}
}

// replaceFlowSubkeyValue replaces the bytes of subMV's value inside a flow
// `model: {...}` mapping with the new value rendered as a flow mapping. Every
// other byte — the surrounding `{...}` brackets, other subkeys, separators,
// and any user-authored inter-token whitespace — survives untouched per
func replaceFlowSubkeyValue(data []byte, subMV *ast.MappingValueNode, modelMap *ast.MappingNode, valueLines []string) ([]byte, error) {
	start, end, err := flowSubkeyValueRange(data, subMV, modelMap)
	if err != nil {
		return nil, err
	}
	return spliceBytes(data, start, end, flowValueReplacement(data, start, entryLinesToFlow(valueLines))), nil
}

// insertFlowSubkey inserts ", <sub>: <flow-value>" just before the flow
// mapping's closing '}'. Every preceding byte — including every existing
// subkey and its surrounding whitespace — survives.
func insertFlowSubkey(data []byte, modelMap *ast.MappingNode, sub string, valueLines []string) ([]byte, error) {
	if modelMap.End == nil || modelMap.End.Position == nil {
		return nil, errors.New("config.RewriteKey: flow model has no closing '}' token")
	}
	endPos := tokenOffset(data, modelMap.End)
	ins := ", " + sub + ": " + entryLinesToFlow(valueLines)
	return spliceBytes(data, endPos, endPos, ins), nil
}

// convertFlowModelForActiveInsert rewrites a non-empty flow `model: {...}` as
// a block mapping when inserting the active subkey, which carries the
// comment block that no flow mapping can host inline. Every non-target
// subkey's value bytes are copied verbatim from source — preserving quoting
// and any inner flow style the user authored — and emitted on its own block
// line; only key indentation changes.
func convertFlowModelForActiveInsert(data []byte, modelMV *ast.MappingValueNode, rootSiblings []*ast.MappingValueNode, modelIdx int, modelMap *ast.MappingNode, valueLines []string, subCol, valCol int) ([]byte, error) {
	var b strings.Builder
	b.WriteString("\n")

	subIndent := strings.Repeat(" ", subCol)
	for _, subMV := range modelMap.Values {
		keyStr := mappingKeyString(subMV)
		s, e, rErr := flowSubkeyValueRange(data, subMV, modelMap)
		if rErr != nil {
			return nil, rErr
		}
		valBytes := strings.TrimSpace(string(data[s:e]))
		b.WriteString(subIndent)
		b.WriteString(keyStr)
		b.WriteString(": ")
		b.WriteString(valBytes)
		b.WriteString("\n")
	}

	for _, ln := range strings.Split(strings.TrimRight(modelActiveCommentBlock, "\n"), "\n") {
		b.WriteString(subIndent)
		b.WriteString(ln)
		b.WriteString("\n")
	}
	b.WriteString(subIndent)
	b.WriteString("active:\n")
	for _, ln := range valueLines {
		b.WriteString(strings.Repeat(" ", valCol))
		b.WriteString(ln)
		b.WriteString("\n")
	}

	start, end := valueRangeAfterColon(data, modelMV, rootSiblings, modelIdx)
	return spliceBytes(data, start, end, strings.TrimRight(b.String(), "\n")), nil
}

// goccy token origins include leading scanner whitespace; derive the end from sibling positions.
func flowSubkeyValueRange(data []byte, subMV *ast.MappingValueNode, modelMap *ast.MappingNode) (int, int, error) {
	return flowSubkeyValueRangeTo(data, subMV, modelMap, tokenOffset(data, modelMap.End))
}

func flowSubkeyValueRangeTo(data []byte, subMV *ast.MappingValueNode, modelMap *ast.MappingNode, mappingEnd int) (int, int, error) {
	var start int
	if subMV.Start != nil && subMV.Start.Position != nil {
		start = tokenOffset(data, subMV.Start) + 1
	} else {
		keyTok := subMV.Key.GetToken()
		if keyTok == nil || keyTok.Position == nil {
			return 0, 0, errors.New("config.RewriteKey: flow subkey has no key position")
		}
		start = tokenOffset(data, keyTok) + len(keyTok.Origin)
		if start < len(data) && data[start] == ':' {
			start++
		}
	}

	subIdx := indexInValues(modelMap.Values, subMV)
	var bound int
	if subIdx >= 0 && subIdx+1 < len(modelMap.Values) {
		nextKeyTok := modelMap.Values[subIdx+1].Key.GetToken()
		if nextKeyTok == nil || nextKeyTok.Position == nil {
			return 0, 0, errors.New("config.RewriteKey: flow subkey sibling has no key position")
		}
		bound = tokenOffset(data, nextKeyTok)
	} else {
		if modelMap.End == nil || modelMap.End.Position == nil {
			return 0, 0, errors.New("config.RewriteKey: flow mapping has no closing '}' token")
		}
		bound = mappingEnd
	}
	start = flowValueStart(data, start, bound)
	end := flowValueEnd(data, start, bound)
	if end < start {
		end = start
	}
	return start, end, nil
}

func flowValueStart(data []byte, start, bound int) int {
	for start < bound {
		for start < bound && isFlowSpace(data[start]) {
			start++
		}
		if start >= bound || data[start] != '#' {
			return start
		}
		start = nextLineBreak(data, start, bound)
	}
	return start
}

func flowValueReplacement(data []byte, start int, value string) string {
	if start > 0 && data[start-1] == ':' {
		return " " + value
	}
	return value
}

func flowMappingEnd(data []byte, start int) int {
	depth := 0
	var quote byte
	node := flowNodeStart
	for i := start; i < len(data); i++ {
		c := data[i]
		switch {
		case quote == '"' && c == '\\':
			i++
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case (c == '\'' || c == '"') && node == flowNodeStart:
			quote = c
		case c == '{':
			depth++
			node = flowNodeStart
		case c == '}':
			depth--
			if depth == 0 {
				return i
			}
			node = flowNodeStart
		default:
			node = flowNodeAfter(data, i, len(data), node)
		}
	}
	return len(data)
}

func flowValueEnd(data []byte, start, bound int) int {
	if bound > len(data) {
		bound = len(data)
	}
	depth := 0
	var quote byte
	node := flowNodeStart
	for i := start; i < bound; i++ {
		c := data[i]
		switch {
		case quote == '"' && c == '\\':
			i++
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case (c == '\'' || c == '"') && node == flowNodeStart:
			quote = c
		case c == '[' || c == '{':
			depth++
			node = flowNodeStart
		case c == ']' || c == '}':
			if depth == 0 {
				return trimTrailingFlowSpace(data, start, i)
			}
			depth--
			node = flowNodeStart
		case depth == 0 && c == ',':
			return trimTrailingFlowSpace(data, start, i)
		case c == '#' && (i == start || isFlowSpace(data[i-1])):
			if depth == 0 {
				return trimTrailingFlowSpace(data, start, i)
			}
			i = nextLineBreak(data, i+1, bound) - 1
		default:
			node = flowNodeAfter(data, i, bound, node)
		}
	}
	return trimTrailingFlowSpace(data, start, bound)
}

const (
	flowNodeStart = iota
	flowInPlain
	flowInProperty
)

func flowNodeAfter(data []byte, i, bound, node int) int {
	c := data[i]
	indicatorNext := i+1 >= bound || isFlowSpace(data[i+1]) || strings.IndexByte(",[]{}", data[i+1]) >= 0
	switch {
	case strings.IndexByte(",[]{}", c) >= 0:
		return flowNodeStart
	case isFlowSpace(c):
		if node == flowInProperty {
			return flowNodeStart
		}
		return node
	case c == ':' && (node == flowNodeStart || indicatorNext):
		return flowNodeStart
	case node != flowNodeStart:
		return node
	case c == '?' && indicatorNext:
		return flowNodeStart
	case c == '!' || c == '&':
		return flowInProperty
	}
	return flowInPlain
}

func trimTrailingFlowSpace(data []byte, start, end int) int {
	for end > start && isFlowSpace(data[end-1]) {
		end--
	}
	return end
}

func isLineBreak(c byte) bool {
	return c == '\n' || c == '\r'
}

func nextLineBreak(data []byte, from, bound int) int {
	for from < bound && !isLineBreak(data[from]) {
		from++
	}
	return from
}

func isFlowSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}

// findSubMV returns the MappingValueNode with key sub, or nil.
func findSubMV(values []*ast.MappingValueNode, sub string) (*ast.MappingValueNode, int) {
	for i, mv := range values {
		if mappingKeyString(mv) == sub {
			return mv, i
		}
	}
	return nil, -1
}

// buildModelValueBody returns the textual body for a model: value when we are
// replacing the whole value (empty flow {} or null). leadingNewline causes a
// leading newline before the first subkey so it formats as `model:\n  ...`.
func buildModelValueBody(sub string, valueLines []string, subCol, valCol int, leadingNewline bool) string {
	var b strings.Builder
	if leadingNewline {
		b.WriteString("\n")
	}
	if sub == "active" {
		subIndent := strings.Repeat(" ", subCol)
		for _, ln := range strings.Split(strings.TrimRight(modelActiveCommentBlock, "\n"), "\n") {
			b.WriteString(subIndent)
			b.WriteString(ln)
			b.WriteString("\n")
		}
	}
	b.WriteString(strings.Repeat(" ", subCol))
	b.WriteString(sub)
	b.WriteString(":\n")
	for i, ln := range valueLines {
		b.WriteString(strings.Repeat(" ", valCol))
		b.WriteString(ln)
		if i < len(valueLines)-1 {
			b.WriteString("\n")
		}
	}
	return b.String()
}

func blockSubkeyValueRange(data []byte, subMV *ast.MappingValueNode, siblings []*ast.MappingValueNode, rootSiblings []*ast.MappingValueNode, parentIdx int) (int, int) {
	subIdx := indexInValues(siblings, subMV)
	var end int
	if subIdx+1 < len(siblings) {
		end = leadingEdge(data, siblings[subIdx+1])
	} else {
		end = blockEnd(data, rootSiblings, parentIdx)
	}
	end = trimBackToContent(data, end)

	start := 0
	if subMV.Start != nil && subMV.Start.Position != nil {
		start = tokenOffset(data, subMV.Start) + 1
	} else {
		keyTok := subMV.Key.GetToken()
		start = tokenOffset(data, keyTok) + len(keyTok.Origin)
		if start < len(data) && data[start] == ':' {
			start++
		}
	}
	return start, end
}

func replaceBlockSubkeyValue(data []byte, subMV *ast.MappingValueNode, siblings []*ast.MappingValueNode, rootSiblings []*ast.MappingValueNode, parentIdx int, valueLines []string, valCol int) []byte {
	start, end := blockSubkeyValueRange(data, subMV, siblings, rootSiblings, parentIdx)
	// The new value will live on its own indented lines; replace from just
	// after ':' through end of subkey block.
	var rep strings.Builder
	rep.WriteString("\n")
	for i, ln := range valueLines {
		rep.WriteString(strings.Repeat(" ", valCol))
		rep.WriteString(ln)
		if i < len(valueLines)-1 {
			rep.WriteString("\n")
		}
	}
	return spliceBytes(data, start, end, rep.String())
}

// insertBlockSubkey inserts a new subkey after the last existing subkey under
// model:.
func insertBlockSubkey(data []byte, modelMV *ast.MappingValueNode, rootSiblings []*ast.MappingValueNode, modelIdx int, modelMap *ast.MappingNode, sub string, valueLines []string, subCol, valCol int) []byte {
	if len(modelMap.Values) == 0 {
		start, e := valueRangeAfterColon(data, modelMV, rootSiblings, modelIdx)
		rep := buildModelValueBody(sub, valueLines, subCol, valCol, true)
		return spliceBytes(data, start, e, rep)
	}
	end := blockEnd(data, rootSiblings, modelIdx)
	insertAt, needNL := appendInsertionPoint(data, end)
	var rep strings.Builder
	if needNL {
		rep.WriteString("\n")
	}
	if sub == "active" {
		subIndent := strings.Repeat(" ", subCol)
		for _, ln := range strings.Split(strings.TrimRight(modelActiveCommentBlock, "\n"), "\n") {
			rep.WriteString(subIndent)
			rep.WriteString(ln)
			rep.WriteString("\n")
		}
	}
	rep.WriteString(strings.Repeat(" ", subCol))
	rep.WriteString(sub)
	rep.WriteString(":\n")
	for i, ln := range valueLines {
		rep.WriteString(strings.Repeat(" ", valCol))
		rep.WriteString(ln)
		if i < len(valueLines)-1 {
			rep.WriteString("\n")
		}
	}
	// Ensure the inserted subkey ends with a newline so the next byte
	// belongs to a clean line.
	rep.WriteString("\n")
	return spliceBytes(data, insertAt, insertAt, rep.String())
}

// setAuthChatGPT sets auth.openai-chatgpt to newValue (a yaml-marshalable
// mapping of the access_token/refresh_token/expires_at/account_id fields),
// preserving every other byte, comment, and unrelated key. It
// mirrors rewriteModelSubkey's nested-subkey handling but writes no managed
// comment block (auth carries none) and treats the auth container key.
func setAuthChatGPT(r *settingsRewrite, newValue any) (fsutil.AtomicWriteStep, fserrors.Category, error) {
	valueYAML, mErr := yaml.Marshal(newValue)
	if mErr != nil {
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: marshal auth.openai-chatgpt value: %w", mErr)
	}
	valueLines := strings.Split(strings.TrimRight(string(valueYAML), "\n"), "\n")

	data, exists, step, cat, rerr := r.read()
	if rerr != nil {
		return step, cat, rerr
	}

	if !exists || len(bytes.TrimSpace(data)) == 0 {
		return r.publish([]byte(buildAuthBlock(valueLines, 0)))
	}

	doc, perr := parser.ParseBytes(data, parser.ParseComments)
	if perr != nil {
		return fsutil.LoadStep, fserrors.IOError, perr
	}
	vals, verr := rootValues(doc)
	if verr != nil {
		return fsutil.LoadStep, "", verr
	}
	authMV := findMV(vals, authKey)
	if authMV == nil {
		flow, err := flowYAML(yaml.MapSlice{{Key: authChatGPTSub, Value: newValue}}, KeyAuthOpenAIChatGPT)
		if err != nil {
			return fsutil.LoadStep, "", err
		}
		body, err := insertTopLevelEntry(data, doc, buildAuthBlock(valueLines, 0), authKey+": "+flow)
		if err != nil {
			return fsutil.LoadStep, "", err
		}
		return r.publish(body)
	}

	body, sErr := insertOrReplaceAuthSub(data, authMV, vals, valueLines)
	if sErr != nil {
		return fsutil.LoadStep, "", sErr
	}
	return r.publish(body)
}

// buildAuthBlock returns the textual form of an auth: block at the given key
// column with the single openai-chatgpt subkey populated from valueLines.
func buildAuthBlock(valueLines []string, keyCol int) string {
	indent := strings.Repeat(" ", keyCol)
	subIndent := strings.Repeat(" ", keyCol+2)
	valIndent := strings.Repeat(" ", keyCol+4)
	var b strings.Builder
	b.WriteString(indent)
	b.WriteString(authKey)
	b.WriteString(":\n")
	b.WriteString(subIndent)
	b.WriteString(authChatGPTSub)
	b.WriteString(":\n")
	for _, ln := range valueLines {
		b.WriteString(valIndent)
		b.WriteString(ln)
		b.WriteString("\n")
	}
	return b.String()
}

// insertOrReplaceAuthSub handles the subcases when auth: already exists: replace
// the openai-chatgpt value in place, insert openai-chatgpt into a block auth:
// mapping, or convert an empty/flow/null auth: value into a block mapping
// holding openai-chatgpt. Every non-target byte survives.
func insertOrReplaceAuthSub(data []byte, authMV *ast.MappingValueNode, rootSiblings []*ast.MappingValueNode, valueLines []string) ([]byte, error) {
	authIdx := indexInValues(rootSiblings, authMV)
	keyTok := authMV.Key.GetToken()
	if keyTok == nil || keyTok.Position == nil {
		return nil, errors.New("config.RewriteKey: auth key has no position")
	}
	authKeyCol := keyTok.Position.Column - 1
	subCol := authKeyCol + 2
	valCol := authKeyCol + 4

	switch v := authMV.Value.(type) {
	case *ast.MappingNode:
		subMV, _ := findSubMV(v.Values, authChatGPTSub)
		if v.IsFlowStyle {
			if subMV != nil {
				return replaceFlowSubkeyValue(data, subMV, v, valueLines)
			}
			return insertFlowSubkey(data, v, authChatGPTSub, valueLines)
		}
		if subMV != nil {
			return replaceBlockSubkeyValue(data, subMV, v.Values, rootSiblings, authIdx, valueLines, valCol), nil
		}
		return insertAuthBlockSubkey(data, authMV, rootSiblings, authIdx, v, valueLines, subCol, valCol), nil
	case *ast.NullNode, nil:
		start, end := valueRangeAfterColon(data, authMV, rootSiblings, authIdx)
		return spliceBytes(data, start, end, buildAuthValueBody(valueLines, subCol, valCol)), nil
	default:
		return nil, fmt.Errorf("config.RewriteKey: auth: value has unsupported shape %T", v)
	}
}

// insertAuthBlockSubkey inserts the openai-chatgpt subkey after the last existing
// subkey of a block auth: mapping (or replaces an empty value with a block
// mapping). It carries no managed comment, unlike model.active's insert.
func insertAuthBlockSubkey(data []byte, authMV *ast.MappingValueNode, rootSiblings []*ast.MappingValueNode, authIdx int, authMap *ast.MappingNode, valueLines []string, subCol, valCol int) []byte {
	if len(authMap.Values) == 0 {
		start, e := valueRangeAfterColon(data, authMV, rootSiblings, authIdx)
		return spliceBytes(data, start, e, buildAuthValueBody(valueLines, subCol, valCol))
	}
	end := blockEnd(data, rootSiblings, authIdx)
	insertAt, needNL := appendInsertionPoint(data, end)
	var rep strings.Builder
	if needNL {
		rep.WriteString("\n")
	}
	writeAuthSubkey(&rep, valueLines, subCol, valCol)
	rep.WriteString("\n")
	return spliceBytes(data, insertAt, insertAt, rep.String())
}

// buildAuthValueBody returns the body for an auth: value when replacing the whole
// value (empty/flow {} or null): a leading newline then the openai-chatgpt block.
func buildAuthValueBody(valueLines []string, subCol, valCol int) string {
	var b strings.Builder
	b.WriteString("\n")
	writeAuthSubkey(&b, valueLines, subCol, valCol)
	return strings.TrimRight(b.String(), "\n")
}

// writeAuthSubkey writes "openai-chatgpt:\n" at subCol followed by each value
// line at valCol, each terminated by a newline.
func writeAuthSubkey(b *strings.Builder, valueLines []string, subCol, valCol int) {
	b.WriteString(strings.Repeat(" ", subCol))
	b.WriteString(authChatGPTSub)
	b.WriteString(":\n")
	for _, ln := range valueLines {
		b.WriteString(strings.Repeat(" ", valCol))
		b.WriteString(ln)
		b.WriteString("\n")
	}
}

func deleteAuthChatGPT(r *settingsRewrite) (fsutil.AtomicWriteStep, fserrors.Category, error) {
	data, exists, step, cat, rerr := r.read()
	if rerr != nil {
		return step, cat, rerr
	}
	if !exists || len(bytes.TrimSpace(data)) == 0 {
		return "", "", nil
	}

	doc, perr := parser.ParseBytes(data, parser.ParseComments)
	if perr != nil {
		return fsutil.LoadStep, fserrors.IOError, perr
	}
	vals, verr := rootValues(doc)
	if verr != nil {
		return fsutil.LoadStep, "", verr
	}
	authMV := findMV(vals, authKey)
	if authMV == nil {
		return "", "", nil
	}
	authMap, ok := authMV.Value.(*ast.MappingNode)
	if !ok {
		// auth: present but null/scalar (no session mapping): nothing to delete.
		return "", "", nil
	}
	subMV, idx := findSubMV(authMap.Values, authChatGPTSub)
	if idx < 0 {
		return "", "", nil
	}

	var body []byte
	var err error
	if len(authMap.Values) > 1 {
		m, _ := asYAMLMapping(authMV.Value)
		body, err = removeMappingEntry(data, m, subMV)
	} else {
		body, err = removeTopLevelBlock(data, doc, authMV, vals)
	}
	if err != nil {
		return fsutil.LoadStep, "", err
	}
	return r.publish(body)
}

// removeTopLevelBlock returns data with the whole top-level block at mv removed:
// from the start of mv's key line (preserving any preceding comment that belongs
// to a prior key) through the next sibling's leading edge, or end-of-file. When
// mv was the final block, the result is trimmed to end in a single trailing
// newline so no dangling blank line remains.
func removeTopLevelBlock(data []byte, doc *ast.File, mv *ast.MappingValueNode, siblings []*ast.MappingValueNode) ([]byte, error) {
	if root := rootMapping(doc); root.flow != nil {
		return removeMappingEntry(data, root, mv)
	}
	idx := indexInValues(siblings, mv)
	keyTok := mv.Key.GetToken()
	start := startOfLine(data, tokenOffset(data, keyTok))
	end := blockEnd(data, siblings, idx)
	out := spliceBytes(data, start, end, "")
	if end >= len(data) {
		out = trimToSingleTrailingNewline(out)
	}
	return out, nil
}

// trimToSingleTrailingNewline strips trailing whitespace-only bytes and, when any
// content remains, terminates the result with exactly one newline. An all-blank
// input yields empty bytes (a valid empty settings document).
func trimToSingleTrailingNewline(data []byte) []byte {
	end := len(data)
	for end > 0 {
		switch data[end-1] {
		case '\n', ' ', '\t', '\r':
			end--
			continue
		}
		break
	}
	if end == 0 {
		return []byte{}
	}
	out := make([]byte, 0, end+1)
	out = append(out, data[:end]...)
	return append(out, '\n')
}

// setAttribution creates or updates the top-level attribution boolean. An existing
// key is rewritten by replacing the scalar's own bytes rather than its whole value
// range, so an inline comment on the same line survives.
func setAttribution(r *settingsRewrite, on bool) (fsutil.AtomicWriteStep, fserrors.Category, error) {
	scalar := strconv.FormatBool(on)

	data, exists, step, cat, rerr := r.read()
	if rerr != nil {
		return step, cat, rerr
	}
	if !exists || len(bytes.TrimSpace(data)) == 0 {
		return r.publish([]byte(KeyAttribution + ": " + scalar + "\n"))
	}

	doc, perr := parser.ParseBytes(data, parser.ParseComments)
	if perr != nil {
		return fsutil.LoadStep, fserrors.IOError, perr
	}
	vals, verr := rootValues(doc)
	if verr != nil {
		return fsutil.LoadStep, "", verr
	}
	mv := findMV(vals, KeyAttribution)
	if mv == nil {
		body, err := insertTopLevelEntry(data, doc, KeyAttribution+": "+scalar+"\n", KeyAttribution+": "+scalar)
		if err != nil {
			return fsutil.LoadStep, "", err
		}
		return r.publish(body)
	}

	node, ok := mv.Value.(*ast.BoolNode)
	if !ok {
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: attribution is not a boolean scalar (got %T)", mv.Value)
	}
	tok := node.GetToken()
	if tok == nil || tok.Position == nil {
		return fsutil.LoadStep, "", errors.New("config.RewriteKey: attribution value has no position")
	}
	start := tokenOffset(data, tok)
	return r.publish(spliceBytes(data, start, start+len(tok.Value), scalar))
}

func setSystemOne(r *settingsRewrite, name string) (fsutil.AtomicWriteStep, fserrors.Category, error) {
	encoded, merr := yaml.Marshal(name)
	if merr != nil {
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: marshal %s value: %w", KeySystemOne, merr)
	}
	rendered := strings.TrimSpace(string(encoded))

	data, exists, step, cat, rerr := r.read()
	if rerr != nil {
		return step, cat, rerr
	}
	var body []byte
	if !exists || len(bytes.TrimSpace(data)) == 0 {
		body = []byte(KeySystemOne + ": " + rendered + "\n")
	} else {
		doc, perr := parser.ParseBytes(data, parser.ParseComments)
		if perr != nil {
			return fsutil.LoadStep, fserrors.IOError, perr
		}
		vals, verr := rootValues(doc)
		if verr != nil {
			return fsutil.LoadStep, "", verr
		}
		var root yamlMapping
		if len(doc.Docs) > 0 {
			root, _ = asYAMLMapping(doc.Docs[0].Body)
		}
		if findMV(vals, KeySystemOne) == nil && root.flow == nil {
			body = appendBlockAtEnd(data, KeySystemOne+": "+rendered+"\n")
		} else {
			var err error
			if body, err = setMappingScalar(data, root, KeySystemOne, rendered); err != nil {
				return fsutil.LoadStep, "", err
			}
		}
	}
	if err := Validate(body, r.path); err != nil {
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: %s failed schema validation: %w", KeySystemOne, err)
	}
	return r.publish(body)
}

type writableFolderAddValue struct{ entry string }

type writableFolderRemoveValue struct{ entry string }

func WritableFolderAdd(entry string) any { return writableFolderAddValue{entry: entry} }

func WritableFolderRemove(entry string) any { return writableFolderRemoveValue{entry: entry} }

func rewriteWritableFolders(r *settingsRewrite, key string, newValue any) (fsutil.AtomicWriteStep, fserrors.Category, error) {
	switch newValue.(type) {
	case writableFolderAddValue, writableFolderRemoveValue:
	default:
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: %q requires a WritableFolderAdd or WritableFolderRemove payload, got %T", key, newValue)
	}
	data, _, step, cat, err := r.read()
	if err != nil {
		return step, cat, err
	}
	var raw map[string]any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: re-decode for %s: %w", key, err)
	}
	folders := []string{}
	if v := raw[key]; v != nil {
		list, ok := v.([]any)
		if !ok {
			return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: %s is not a list (got %T)", key, v)
		}
		for _, item := range list {
			s, ok := item.(string)
			if !ok {
				return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: %s item is not a string (got %T)", key, item)
			}
			folders = append(folders, s)
		}
	}
	var next []string
	switch v := newValue.(type) {
	case writableFolderAddValue:
		if slices.Contains(folders, v.entry) {
			return "", "", nil
		}
		next = append(folders, v.entry)
	case writableFolderRemoveValue:
		next = slices.DeleteFunc(slices.Clone(folders), func(s string) bool { return s == v.entry })
		if len(next) == len(folders) {
			return "", "", nil
		}
	}
	return setWritableFolders(r, key, data, folders, next)
}

type hiddenEnvEdit struct {
	name       string
	add        bool
	allow      func(hide, show []string) bool
	hide, show []string
}

func rewriteHiddenEnvList(r *settingsRewrite, key string, newValue any) (fsutil.AtomicWriteStep, fserrors.Category, error) {
	var op *hiddenEnvEdit
	switch v := newValue.(type) {
	case writableFolderAddValue:
		op = &hiddenEnvEdit{name: v.entry, add: true}
	case writableFolderRemoveValue:
		op = &hiddenEnvEdit{name: v.entry}
	case *hiddenEnvEdit:
		op = v
	default:
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: %q requires a WritableFolderAdd or WritableFolderRemove payload, got %T", key, newValue)
	}
	data, _, step, cat, err := r.read()
	if err != nil {
		return step, cat, err
	}
	var raw map[string]any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: re-decode for %s: %w", key, err)
	}
	op.hide, op.show = hiddenEnvList(raw, "hide"), hiddenEnvList(raw, "show")
	if op.allow != nil && !op.allow(slices.Clone(op.hide), slices.Clone(op.show)) {
		return "", "", nil
	}
	field := key[strings.LastIndexByte(key, '.')+1:]
	list := op.hide
	if field == "show" {
		list = op.show
	}
	var kept []int
	for i, s := range list {
		if !strings.EqualFold(s, op.name) {
			kept = append(kept, i)
		}
	}
	if op.add {
		if len(kept) < len(list) {
			return "", "", nil
		}
	} else if len(kept) == len(list) {
		return "", "", nil
	}
	body, err := setHiddenEnvList(data, field, list, kept, op.add, op.name)
	if err != nil {
		return fsutil.LoadStep, "", err
	}
	var saved map[string]any
	if err := yaml.Unmarshal(body, &saved); err != nil {
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: re-decode rewritten %s: %w", key, err)
	}
	op.hide, op.show = hiddenEnvList(saved, "hide"), hiddenEnvList(saved, "show")
	return validateAndPublish(r, body)
}

func setHiddenEnvList(data []byte, field string, list []string, kept []int, add bool, name string) ([]byte, error) {
	doc, err := parser.ParseBytes(data, parser.ParseComments)
	if err != nil {
		return nil, err
	}
	root := rootMapping(doc)
	var conf, env yamlMapping
	var envMV, listMV *ast.MappingValueNode
	var seq *ast.SequenceNode
	confMV, confOwner := effectiveMV(data, doc, root, "confinement")
	if confMV != nil {
		var ok bool
		if conf, ok = aliasedChildMapping(data, doc, confOwner, confMV.Value); !ok {
			return nil, fmt.Errorf("config.RewriteKey: confinement is not a mapping (got %T)", confMV.Value)
		}
		var envOwner yamlMapping
		if envMV, envOwner = effectiveMV(data, doc, conf, "hidden_env"); envMV != nil {
			conf = envOwner
		}
	}
	if envMV != nil {
		var ok bool
		if env, ok = aliasedChildMapping(data, doc, conf, envMV.Value); !ok {
			return nil, fmt.Errorf("config.RewriteKey: confinement.hidden_env is not a mapping (got %T)", envMV.Value)
		}
		var listOwner yamlMapping
		if listMV, listOwner = effectiveMV(data, doc, env, field); listMV != nil {
			env = listOwner
			seq, _ = yamlNodeValue(listMV.Value).(*ast.SequenceNode)
		}
	}
	values := make([]string, 0, len(kept)+1)
	for _, i := range kept {
		values = append(values, list[i])
	}
	if add {
		values = append(values, name)
	}
	entries := make([]string, len(values))
	for k, v := range values {
		r, err := renderFlowValue([]string{v})
		if err != nil {
			return nil, err
		}
		entries[k] = strings.TrimSuffix(strings.TrimPrefix(r, "["), "]")
		if k < len(kept) && seq != nil && len(seq.Values) == len(list) {
			if _, props, _ := nodeProperties(data, seq.Values[kept[k]]); props != "" {
				entries[k] = props + " " + entries[k]
			}
		}
	}
	rendered := "[" + strings.Join(entries, ", ") + "]"
	entry := field + ": " + rendered
	switch {
	case confMV == nil:
		return insertTopLevelEntry(data, doc, "confinement:\n  hidden_env:\n    "+entry+"\n", "confinement: {hidden_env: {"+entry+"}}")
	case envMV == nil:
		return insertMappingEntry(data, conf, []string{"hidden_env:", "  " + entry}, "hidden_env: {"+entry+"}")
	case listMV == nil:
		return insertMappingEntry(data, env, []string{entry}, entry)
	}
	switch {
	case env.flow != nil || seq == nil:
		return setMappingScalar(data, env, field, rendered)
	case seq.IsFlowStyle:
		return spliceBytes(data, tokenOffset(data, seq.Start), tokenOffset(data, seq.End)+len("]"), rendered), nil
	}
	end := lineEndAfter(data, subtreeEnd(data, seq))
	if data[end-1] == '\n' {
		end--
	}
	if end > 0 && data[end-1] == '\r' {
		end--
	}
	start := tokenOffset(data, listMV.Start) + len(":")
	if _, _, propsEnd := nodeProperties(data, listMV.Value); propsEnd >= 0 {
		start = propsEnd
	}
	return spliceBytes(data, start, end, " "+rendered), nil
}

// effectiveMV returns key's entry and the mapping that holds it, following merge keys with the
// last-wins document order goccy uses for nested mappings.
func effectiveMV(data []byte, doc *ast.File, m yamlMapping, key string) (*ast.MappingValueNode, yamlMapping) {
	for i := len(m.values) - 1; i >= 0; i-- {
		mv := m.values[i]
		if !mv.Key.IsMergeKey() {
			if mappingKeyString(mv) == key {
				return mv, m
			}
			continue
		}
		sources := []ast.Node{mv.Value}
		if seq, ok := yamlNodeValue(resolveAlias(data, doc, mv.Value)).(*ast.SequenceNode); ok {
			sources = seq.Values
		}
		for j := len(sources) - 1; j >= 0; j-- {
			if src, ok := aliasedChildMapping(data, doc, m, sources[j]); ok {
				if found, owner := effectiveMV(data, doc, src, key); found != nil {
					return found, owner
				}
			}
		}
	}
	return nil, m
}

func aliasedChildMapping(data []byte, doc *ast.File, parent yamlMapping, n ast.Node) (yamlMapping, bool) {
	if _, ok := n.(*ast.AliasNode); !ok {
		m, ok := asYAMLMapping(n)
		m.wrapped = m.wrapped || parent.wrapped
		return m, ok
	}
	target := resolveAlias(data, doc, n)
	if target == nil {
		return yamlMapping{}, false
	}
	return asYAMLMapping(target)
}

func resolveAlias(data []byte, doc *ast.File, n ast.Node) ast.Node {
	alias, ok := n.(*ast.AliasNode)
	if !ok {
		return n
	}
	if alias.Value == nil || len(doc.Docs) == 0 {
		return nil
	}
	tok := alias.Value.GetToken()
	if tok == nil || tok.Position == nil {
		return nil
	}
	f := &anchorFinder{data: data, name: tok.Value, before: tokenOffset(data, tok)}
	ast.Walk(f, doc.Docs[0])
	if f.found == nil {
		return nil
	}
	return f.found
}

type anchorFinder struct {
	data   []byte
	name   string
	before int
	found  *ast.AnchorNode
}

func (f *anchorFinder) Visit(n ast.Node) ast.Visitor {
	if a, ok := n.(*ast.AnchorNode); ok && a.Name != nil {
		if tok := a.Name.GetToken(); tok != nil && tok.Value == f.name && tokenOffset(f.data, tok) < f.before {
			f.found = a
		}
	}
	return f
}

func setWritableFolders(r *settingsRewrite, key string, data []byte, source, folders []string) (fsutil.AtomicWriteStep, fserrors.Category, error) {
	var doc *ast.File
	var root yamlMapping
	var mv *ast.MappingValueNode
	anchors := make([]string, len(folders))
	heads := make([][]string, len(folders))
	inline := make([]string, len(folders))
	var listProps, keyComment string
	var foot []string
	if len(bytes.TrimSpace(data)) != 0 {
		var perr error
		doc, perr = parser.ParseBytes(data, parser.ParseComments)
		if perr != nil {
			return fsutil.LoadStep, fserrors.IOError, perr
		}
		root = rootMapping(doc)
		mv = findMV(root.values, key)
		if mv != nil {
			var aerr error
			var props string
			if props, anchors, aerr = writableFolderAnchors(key, data, mv, root.values, source, folders); aerr != nil {
				return fsutil.LoadStep, "", aerr
			}
			// writable_folders rewrites must keep their established output, which drops list properties and comments.
			if key == KeyOutsideSandboxCommands {
				listProps = props
				start := startOfLine(data, tokenOffset(data, mv.Key.GetToken()))
				end := lineEndAfter(data, subtreeEnd(data, mv))
				if root.flow != nil {
					start = tokenOffset(data, yamlNodeValue(mv.Value).GetToken())
					end = subtreeEnd(data, mv) + 1
				}
				keyComment, heads, inline, foot = writableFolderComments(data, mv, start, end, source, folders)
			}
		}
	}
	marshaled, err := yaml.Marshal(yaml.MapSlice{{Key: key, Value: folders}})
	if err != nil {
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: marshal %s value: %w", key, err)
	}
	lines := strings.Split(strings.TrimRight(string(marshaled), "\n"), "\n")
	if listProps != "" {
		lines[0] = key + ": " + listProps + strings.TrimPrefix(lines[0], key+":")
	}
	if keyComment != "" {
		lines[0] += " " + keyComment
	}
	out := lines[:1:1]
	item := 0
	for _, ln := range lines[1:] {
		if strings.HasPrefix(ln, "- ") {
			out = append(out, heads[item]...)
			if anchors[item] != "" {
				ln = "- " + anchors[item] + " " + ln[2:]
			}
			if inline[item] != "" {
				ln += " " + inline[item]
			}
			item++
		}
		out = append(out, ln)
	}
	out = append(out, foot...)
	block := []byte(strings.Join(out, "\n") + "\n")
	flowItems := make([]string, len(folders))
	for i, f := range folders {
		v, ferr := flowYAML(f, key)
		if ferr != nil {
			return fsutil.LoadStep, "", ferr
		}
		if anchors[i] != "" {
			v = anchors[i] + " " + v
		}
		flowItems[i] = v
	}
	flow := "[" + strings.Join(flowItems, ", ") + "]"
	if keyComment != "" || len(foot) != 0 || slices.ContainsFunc(heads, func(h []string) bool { return len(h) != 0 }) || slices.ContainsFunc(inline, func(c string) bool { return c != "" }) {
		var fb strings.Builder
		fb.WriteString("[")
		if keyComment != "" {
			fb.WriteString(" " + keyComment)
		}
		for i, v := range flowItems {
			for _, h := range heads[i] {
				fb.WriteString("\n  " + h)
			}
			fb.WriteString("\n  " + v)
			if i < len(flowItems)-1 {
				fb.WriteString(",")
			}
			if inline[i] != "" {
				fb.WriteString(" " + inline[i])
			}
		}
		for _, f := range foot {
			fb.WriteString("\n  " + f)
		}
		fb.WriteString("\n]")
		flow = fb.String()
	}
	var body []byte
	if doc == nil {
		body = block
	} else {
		switch {
		case mv == nil:
			body, err = insertTopLevelEntry(data, doc, string(block), key+": "+flow)
		case root.flow != nil:
			body, err = setMappingScalar(data, root, key, flow)
		default:
			start := startOfLine(data, tokenOffset(data, mv.Key.GetToken()))
			end := lineEndAfter(data, subtreeEnd(data, mv))
			indent := strings.Repeat(" ", mv.Key.GetToken().Position.Column-1)
			var b strings.Builder
			for _, ln := range strings.Split(strings.TrimRight(string(block), "\n"), "\n") {
				b.WriteString(indent)
				b.WriteString(ln)
				b.WriteByte('\n')
			}
			rep := b.String()
			if !isLineBreak(data[end-1]) {
				rep = strings.TrimSuffix(rep, "\n")
			}
			body = spliceBytes(data, start, end, rep)
		}
		if err != nil {
			return fsutil.LoadStep, "", err
		}
	}
	if err := Validate(body, r.path); err != nil {
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: %s failed schema validation: %w", key, err)
	}
	return r.publish(body)
}

func writableFolderComments(data []byte, mv *ast.MappingValueNode, start, end int, source, next []string) (string, [][]string, []string, []string) {
	heads := make([][]string, len(next))
	inline := make([]string, len(next))
	var key string
	var foot []string
	var values []ast.Node
	if seq, ok := yamlNodeValue(mv.Value).(*ast.SequenceNode); ok && len(seq.Values) == len(source) {
		values = seq.Values
	}
	lineOf := func(off int) int { return bytes.Count(data[:off], []byte("\n")) }
	keep := make([]int, len(values))
	starts := make([]int, len(values))
	endLines := make([]int, len(values))
	j := 0
	for i, v := range values {
		keep[i] = -1
		if j < len(next) && next[j] == source[i] {
			keep[i] = j
			j++
		}
		starts[i] = tokenOffset(data, v.GetToken())
		endLines[i] = lineOf(subtreeEnd(data, v))
	}
	keyLine := lineOf(tokenOffset(data, mv.Key.GetToken()))
	for _, tk := range lexer.Tokenize(string(data)) {
		if tk.Type != token.CommentType {
			continue
		}
		off := tokenOffset(data, tk)
		if off < start || off >= end {
			continue
		}
		text := strings.TrimSpace(tk.Origin)
		line := lineOf(off)
		if line == keyLine {
			key = text
			continue
		}
		owner := -1
		for i := range values {
			if starts[i] < off && endLines[i] == line {
				owner = i
			}
		}
		if owner >= 0 {
			if keep[owner] >= 0 {
				inline[keep[owner]] = text
			}
			continue
		}
		owner = slices.IndexFunc(starts, func(s int) bool { return s > off })
		switch {
		case owner < 0:
			foot = append(foot, text)
		case keep[owner] >= 0:
			heads[keep[owner]] = append(heads[keep[owner]], text)
		}
	}
	return key, heads, inline, foot
}

func writableFolderAnchors(key string, data []byte, mv *ast.MappingValueNode, siblings []*ast.MappingValueNode, source, next []string) (string, []string, error) {
	anchors := make([]string, len(next))
	inner, listProps, _ := nodeProperties(data, mv.Value)
	seq, ok := inner.(*ast.SequenceNode)
	if !ok || len(seq.Values) != len(source) {
		return listProps, anchors, nil
	}
	referenced := aliasNamesOutside(siblings, mv.Value)
	j := 0
	for i, s := range source {
		if j < len(next) && next[j] == s {
			_, anchors[j], _ = nodeProperties(data, seq.Values[i])
			j++
			continue
		}
		for _, name := range anchorNamesInSubtree(seq.Values[i]) {
			if referenced[name] {
				return "", nil, fmt.Errorf("config.RewriteKey: removing a %s entry drops anchor &%s referenced by an unchanged alias; refusing to publish an undefined YAML alias", key, name)
			}
		}
	}
	return listProps, anchors, nil
}

func setNestedScalar(r *settingsRewrite, container, field, value string) (fsutil.AtomicWriteStep, fserrors.Category, error) {
	entry := field + ": " + value
	block := container + ":\n  " + entry + "\n"

	data, exists, step, cat, rerr := r.read()
	if rerr != nil {
		return step, cat, rerr
	}
	if !exists || len(bytes.TrimSpace(data)) == 0 {
		return r.publish([]byte(block))
	}

	doc, perr := parser.ParseBytes(data, parser.ParseComments)
	if perr != nil {
		return fsutil.LoadStep, fserrors.IOError, perr
	}
	vals, verr := rootValues(doc)
	if verr != nil {
		return fsutil.LoadStep, "", verr
	}
	mv := findMV(vals, container)
	if mv == nil {
		var root yamlMapping
		if len(doc.Docs) > 0 {
			root, _ = asYAMLMapping(doc.Docs[0].Body)
		}
		if len(root.values) > 0 || root.flow != nil {
			body, err := insertMappingEntry(data, root, []string{container + ":", "  " + entry}, container+": {"+entry+"}")
			if err != nil {
				return fsutil.LoadStep, "", err
			}
			return r.publish(body)
		}
		at := documentEnd(data)
		return r.publish(append(appendBlockAtEnd(data[:at:at], block), data[at:]...))
	}

	switch mv.Value.(type) {
	case *ast.NullNode, nil:
		if root, _ := asYAMLMapping(doc.Docs[0].Body); root.flow != nil {
			start, end, err := flowSubkeyValueRange(data, mv, root.flow)
			if err != nil {
				return fsutil.LoadStep, "", err
			}
			return r.publish(spliceBytes(data, start, end, flowValueReplacement(data, start, "{"+entry+"}")))
		}
		keyTok := mv.Key.GetToken()
		if keyTok == nil || keyTok.Position == nil {
			return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: %s key has no position", container)
		}
		start, _ := valueRangeAfterColon(data, mv, vals, indexInValues(vals, mv))
		end := start
		if n, ok := mv.Value.(*ast.NullNode); ok {
			if tok := n.GetToken(); tok != nil && tok.Position != nil && tok.Value != "" {
				off := exactTokenOffset(data, tok)
				if e := off + len(tok.Value); off >= start && bytes.HasPrefix(data[off:], []byte(tok.Value)) && (e == len(data) || strings.IndexByte(" \t\r\n#", data[e]) >= 0) {
					end = e
				}
			}
		}
		at := lineEndAfter(data, end)
		if at > end && isLineBreak(data[at-1]) {
			at--
		}
		indent := strings.Repeat(" ", keyTok.Position.Column+1)
		body := spliceBytes(data, at, at, "\n"+indent+entry)
		return r.publish(spliceBytes(body, start, end, ""))
	}
	m, ok := asYAMLMapping(mv.Value)
	if !ok {
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: %s is not a mapping (got %T)", container, mv.Value)
	}
	body, err := setMappingScalar(data, m, field, value)
	if err != nil {
		return fsutil.LoadStep, "", err
	}
	return r.publish(body)
}

// setProviderEntry creates or updates the durable global provider.<name> mapping,
// preserving every other byte, comment, and unrelated key. It mirrors
// setAuthChatGPT's nested-subkey byte-splice but under the provider: container with
// a caller-supplied entry name. Writing the reserved openai-chatgpt id is refused
// before any file access (that provider's credentials live only under
// auth.openai-chatgpt). The value is marshaled to the provider.ProviderEntry shape
// and schema-validated before any write; a malformed value leaves the on-disk file
// untouched. The api key value never appears in a returned error.
func setProviderEntry(r *settingsRewrite, name string, newValue any) (fsutil.AtomicWriteStep, fserrors.Category, error) {
	if name == provider.ChatGPTProviderID {
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: refusing to write provider.%s: %w", name, ErrReservedProviderID)
	}

	valueYAML, mErr := yaml.Marshal(newValue)
	if mErr != nil {
		// Wrap with a static message only: valueYAML holds the plaintext api key.
		return fsutil.LoadStep, "", errors.New("config.RewriteKey: marshal provider entry value failed")
	}
	valueLines := strings.Split(strings.TrimRight(string(valueYAML), "\n"), "\n")

	// A hand-authored settings file may store provider: as a flow mapping
	// (`provider: {name: {...}}`). Editing that shape splices a single flow-form
	// entry, so render the value in flow too. Like valueYAML this holds the
	// plaintext api key, so any marshal error is reported with a static message.
	flowYAML, fErr := yaml.MarshalWithOptions(newValue, yaml.Flow(true))
	if fErr != nil {
		return fsutil.LoadStep, "", errors.New("config.RewriteKey: marshal provider entry value failed")
	}
	flowEntry := strings.TrimSpace(string(flowYAML))

	// Validate the entry shape against the settings schema before writing so a
	// malformed value is refused with the file untouched. A minimal
	// provider.<name> document is enough — unrelated on-disk keys are already
	// valid, and the schema error names offending keys, never the api key value.
	entryDoc := buildProviderBlock(name, valueLines, 0)
	if vErr := Validate([]byte(entryDoc), "provider."+name); vErr != nil {
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: provider.%s failed schema validation: %w", name, vErr)
	}

	data, exists, step, cat, rerr := r.read()
	if rerr != nil {
		return step, cat, rerr
	}
	if !exists || len(bytes.TrimSpace(data)) == 0 {
		return r.publish([]byte(entryDoc))
	}

	if name == openRouterProviderID {
		body, merged, mErr := mergeOpenRouterConnection(data, valueYAML)
		if mErr != nil {
			return fsutil.LoadStep, "", mErr
		}
		if merged {
			return validateAndPublish(r, body)
		}
	}

	doc, perr := parser.ParseBytes(data, parser.ParseComments)
	if perr != nil {
		return fsutil.LoadStep, fserrors.IOError, perr
	}
	vals, verr := rootValues(doc)
	if verr != nil {
		return fsutil.LoadStep, "", verr
	}
	provMV := findMV(vals, providerKey)
	if provMV == nil {
		flowName, err := renderFlowValue(name)
		if err != nil {
			return fsutil.LoadStep, "", err
		}
		body, err := insertTopLevelEntry(data, doc, entryDoc, providerKey+": {"+flowName+": "+flowEntry+"}")
		if err != nil {
			return fsutil.LoadStep, "", err
		}
		return r.publish(body)
	}

	body, sErr := insertOrReplaceProviderSub(data, provMV, vals, name, valueLines, flowEntry)
	if sErr != nil {
		return fsutil.LoadStep, "", sErr
	}
	return r.publish(body)
}

// insertOrReplaceProviderSub handles the subcases when provider: already exists:
// replace the <name> entry's value in place, insert <name> into an existing
// provider: mapping, or convert an empty/null provider: value into a block mapping
// holding <name>. Every non-target byte survives. Both block and non-empty
// flow-style (`provider: {...}`) maps are supported: a flow map is edited in flow
// form — replace the target's value range, or splice `, <name>: <flowEntry>` before
// the closing '}' — so each sibling's original flow bytes are preserved. flowEntry
// is the value rendered as a single flow mapping for that path.
func insertOrReplaceProviderSub(data []byte, provMV *ast.MappingValueNode, rootSiblings []*ast.MappingValueNode, name string, valueLines []string, flowEntry string) ([]byte, error) {
	provIdx := indexInValues(rootSiblings, provMV)
	keyTok := provMV.Key.GetToken()
	if keyTok == nil || keyTok.Position == nil {
		return nil, errors.New("config.RewriteKey: provider key has no position")
	}
	provKeyCol := keyTok.Position.Column - 1
	subCol := provKeyCol + 2
	valCol := provKeyCol + 4

	switch v := provMV.Value.(type) {
	case *ast.MappingNode:
		if v.IsFlowStyle {
			// Empty `provider: {}`: no siblings to keep, so materialize a block
			// mapping holding <name> (the form codemeld otherwise writes).
			if len(v.Values) == 0 {
				start, end := valueRangeAfterColon(data, provMV, rootSiblings, provIdx)
				return spliceBytes(data, start, end, buildProviderValueBody(name, valueLines, subCol, valCol)), nil
			}
			// Replace the target's flow value range in place.
			if subMV, _ := findSubMV(v.Values, name); subMV != nil {
				start, end, rErr := flowSubkeyValueRange(data, subMV, v)
				if rErr != nil {
					return nil, rErr
				}
				return spliceBytes(data, start, end, flowValueReplacement(data, start, flowEntry)), nil
			}
			// Absent target: splice a new flow entry before the closing '}',
			// leaving every existing sibling's bytes untouched.
			if v.End == nil || v.End.Position == nil {
				return nil, errors.New("config.RewriteKey: flow provider map has no closing '}' token")
			}
			endPos := tokenOffset(data, v.End)
			return spliceBytes(data, endPos, endPos, ", "+name+": "+flowEntry), nil
		}
		if subMV, _ := findSubMV(v.Values, name); subMV != nil {
			return replaceBlockSubkeyValue(data, subMV, v.Values, rootSiblings, provIdx, valueLines, valCol), nil
		}
		return insertProviderSubkey(data, provMV, rootSiblings, provIdx, v, name, valueLines, subCol, valCol), nil
	case *ast.NullNode, nil:
		start, end := valueRangeAfterColon(data, provMV, rootSiblings, provIdx)
		return spliceBytes(data, start, end, buildProviderValueBody(name, valueLines, subCol, valCol)), nil
	default:
		return nil, fmt.Errorf("config.RewriteKey: provider: value has unsupported shape %T", v)
	}
}

// insertProviderSubkey inserts a new <name> entry after the last existing entry of
// a block provider: mapping (or replaces an empty value with a block mapping). It
// carries no managed comment, mirroring insertBlockSubkey's newline handling so no
// trailing blank line is introduced.
func insertProviderSubkey(data []byte, provMV *ast.MappingValueNode, rootSiblings []*ast.MappingValueNode, provIdx int, provMap *ast.MappingNode, name string, valueLines []string, subCol, valCol int) []byte {
	if len(provMap.Values) == 0 {
		start, e := valueRangeAfterColon(data, provMV, rootSiblings, provIdx)
		return spliceBytes(data, start, e, buildProviderValueBody(name, valueLines, subCol, valCol))
	}
	end := blockEnd(data, rootSiblings, provIdx)
	insertAt, needNL := appendInsertionPoint(data, end)
	var rep strings.Builder
	if needNL {
		rep.WriteString("\n")
	}
	writeProviderSubkey(&rep, name, valueLines, subCol, valCol)
	rep.WriteString("\n")
	return spliceBytes(data, insertAt, insertAt, rep.String())
}

// buildProviderBlock returns a provider: block at the given key column with the
// single <name> entry populated from valueLines, each value line terminated by a
// newline (so a create-from-absence file ends with a newline).
func buildProviderBlock(name string, valueLines []string, keyCol int) string {
	indent := strings.Repeat(" ", keyCol)
	subIndent := strings.Repeat(" ", keyCol+2)
	valIndent := strings.Repeat(" ", keyCol+4)
	var b strings.Builder
	b.WriteString(indent)
	b.WriteString(providerKey)
	b.WriteString(":\n")
	b.WriteString(subIndent)
	b.WriteString(name)
	b.WriteString(":\n")
	for _, ln := range valueLines {
		b.WriteString(valIndent)
		b.WriteString(ln)
		b.WriteString("\n")
	}
	return b.String()
}

// buildProviderValueBody returns the body for a provider: value when replacing the
// whole value (empty flow {} or null): a leading newline then the <name> block,
// with no trailing newline so the original file's trailing bytes survive.
func buildProviderValueBody(name string, valueLines []string, subCol, valCol int) string {
	var b strings.Builder
	b.WriteString("\n")
	writeProviderSubkey(&b, name, valueLines, subCol, valCol)
	return b.String()
}

// writeProviderSubkey writes "<name>:\n" at subCol followed by each value line at
// valCol. Value lines are joined by newlines with no trailing newline; the caller
// adds the terminating newline (matching insertBlockSubkey).
func writeProviderSubkey(b *strings.Builder, name string, valueLines []string, subCol, valCol int) {
	b.WriteString(strings.Repeat(" ", subCol))
	b.WriteString(name)
	b.WriteString(":\n")
	for i, ln := range valueLines {
		b.WriteString(strings.Repeat(" ", valCol))
		b.WriteString(ln)
		if i < len(valueLines)-1 {
			b.WriteString("\n")
		}
	}
}

type yamlMapping struct {
	values  []*ast.MappingValueNode
	flow    *ast.MappingNode
	wrapped bool
}

func yamlNodeValue(n ast.Node) ast.Node {
	for {
		switch v := n.(type) {
		case *ast.AnchorNode:
			n = v.Value
		case *ast.TagNode:
			n = v.Value
		default:
			return n
		}
	}
}

func asYAMLMapping(n ast.Node) (yamlMapping, bool) {
	inner := yamlNodeValue(n)
	switch v := inner.(type) {
	case *ast.MappingNode:
		m := yamlMapping{values: v.Values, wrapped: inner != n}
		if v.IsFlowStyle {
			m.flow = v
		}
		return m, true
	case *ast.MappingValueNode:
		return yamlMapping{values: []*ast.MappingValueNode{v}, wrapped: inner != n}, true
	default:
		return yamlMapping{}, false
	}
}

func findOpenRouterEntry(data []byte) (yamlMapping, bool, error) {
	doc, err := parser.ParseBytes(data, parser.ParseComments)
	if err != nil {
		return yamlMapping{}, false, err
	}
	vals, err := rootValues(doc)
	if err != nil {
		return yamlMapping{}, false, err
	}
	provMV := findMV(vals, providerKey)
	if provMV == nil {
		return yamlMapping{}, false, nil
	}
	prov, ok := asYAMLMapping(provMV.Value)
	if !ok {
		return yamlMapping{}, false, nil
	}
	entryMV := findMV(prov.values, openRouterProviderID)
	if entryMV == nil {
		return yamlMapping{}, false, nil
	}
	entry, ok := asYAMLMapping(entryMV.Value)
	if !ok {
		return yamlMapping{}, false, fmt.Errorf("config.RewriteKey: provider.openrouter is not a mapping (got %T)", entryMV.Value)
	}
	entry.wrapped = entry.wrapped || prov.wrapped
	return entry, true, nil
}

func readOpenRouterEntry(r *settingsRewrite) ([]byte, yamlMapping, fsutil.AtomicWriteStep, fserrors.Category, error) {
	data, exists, step, cat, err := r.read()
	if err != nil {
		return nil, yamlMapping{}, step, cat, err
	}
	if !exists {
		return nil, yamlMapping{}, fsutil.LoadStep, "", errNoOpenRouterEntry
	}
	entry, found, err := findOpenRouterEntry(data)
	if err != nil {
		return nil, yamlMapping{}, fsutil.LoadStep, "", err
	}
	if !found {
		return nil, yamlMapping{}, fsutil.LoadStep, "", errNoOpenRouterEntry
	}
	return data, entry, "", "", nil
}

func childMapping(parent yamlMapping, mv *ast.MappingValueNode) (yamlMapping, bool) {
	m, ok := asYAMLMapping(mv.Value)
	m.wrapped = m.wrapped || parent.wrapped
	return m, ok
}

func findOpenRouterMapping(data []byte, path ...string) (yamlMapping, error) {
	m, found, err := findOpenRouterEntry(data)
	if err != nil {
		return yamlMapping{}, err
	}
	if !found {
		return yamlMapping{}, errNoOpenRouterEntry
	}
	for _, key := range path {
		mv := findMV(m.values, key)
		if mv == nil {
			return yamlMapping{}, fmt.Errorf("config.RewriteKey: provider.openrouter has no %s mapping", key)
		}
		var ok bool
		if m, ok = childMapping(m, mv); !ok {
			return yamlMapping{}, fmt.Errorf("config.RewriteKey: provider.openrouter %s is not a mapping (got %T)", key, mv.Value)
		}
	}
	return m, nil
}

func setOpenRouterRouting(r *settingsRewrite, field, value string) (fsutil.AtomicWriteStep, fserrors.Category, error) {
	data, entry, step, cat, err := readOpenRouterEntry(r)
	if err != nil {
		return step, cat, err
	}
	remove := field == "sort" && value == routingSortDefault
	rendered, err := renderFlowValue(value)
	if err != nil {
		return fsutil.LoadStep, "", err
	}

	routingMV := findMV(entry.values, routingKey)
	var body []byte
	switch {
	case routingMV == nil && remove:
		return "", "", nil
	case routingMV == nil:
		body, err = insertMappingEntry(data, entry, []string{routingKey + ":", "  " + field + ": " + rendered}, routingKey+": {"+field+": "+rendered+"}")
	default:
		routing, ok := asYAMLMapping(routingMV.Value)
		if !ok {
			return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: provider.openrouter.routing is not a mapping (got %T)", routingMV.Value)
		}
		target := findMV(routing.values, field)
		switch {
		case remove && target == nil:
			return "", "", nil
		case remove && len(routing.values) == 1:
			body, err = removeEmptyMappingEntry(data, entry, routingMV)
		case remove:
			body, err = removeMappingEntry(data, routing, target)
		case target != nil && target.Value.Type() == ast.LiteralType:
			body = replaceBlockScalar(data, target, rendered)
		default:
			body, err = setMappingScalar(data, routing, field, rendered)
		}
	}
	if err != nil {
		return fsutil.LoadStep, "", err
	}
	return validateAndPublish(r, body)
}

func setOpenRouterMaxPrice(r *settingsRewrite, model string, p provider.MaxPrice) (fsutil.AtomicWriteStep, fserrors.Category, error) {
	data, entry, step, cat, err := readOpenRouterEntry(r)
	if err != nil {
		return step, cat, err
	}
	var routing, prices yamlMapping
	var pricesMV, modelMV *ast.MappingValueNode
	routingMV := findMV(entry.values, routingKey)
	if routingMV != nil {
		var ok bool
		if routing, ok = childMapping(entry, routingMV); !ok {
			return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: provider.openrouter.routing is not a mapping (got %T)", routingMV.Value)
		}
		pricesMV = findMV(routing.values, maxPriceKey)
	}
	if pricesMV != nil {
		var ok bool
		if prices, ok = childMapping(routing, pricesMV); !ok {
			return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: provider.openrouter.routing.max_price is not a mapping (got %T)", pricesMV.Value)
		}
		modelMV = findMV(prices.values, model)
	}

	remove := !p.HasPrompt && !p.HasCompletion
	line := strconv.Quote(model) + ": {" + strings.Join(maxPriceFields(p), ", ") + "}"
	var body []byte
	switch {
	case modelMV == nil && remove:
		return "", "", nil
	case routingMV == nil:
		body, err = insertMappingEntry(data, entry, []string{routingKey + ":", "  " + maxPriceKey + ":", "    " + line}, routingKey+": {"+maxPriceKey+": {"+line+"}}")
	case pricesMV == nil:
		body, err = insertMappingEntry(data, routing, []string{maxPriceKey + ":", "  " + line}, maxPriceKey+": {"+line+"}")
	case modelMV == nil:
		body, err = insertMappingEntry(data, prices, []string{line}, line)
	case !remove:
		body, err = setMaxPriceFields(data, model, p)
	case len(prices.values) > 1:
		body, err = removeMappingEntry(data, prices, modelMV)
	case len(routing.values) > 1:
		body, err = removeEmptyMappingEntry(data, routing, pricesMV, routingKey)
	default:
		body, err = removeEmptyMappingEntry(data, entry, routingMV)
	}
	if err != nil {
		return fsutil.LoadStep, "", err
	}
	return validateAndPublish(r, body)
}

func setOpenRouterQuantization(r *settingsRewrite, v OpenRouterQuantization) (fsutil.AtomicWriteStep, fserrors.Category, error) {
	data, entry, step, cat, err := readOpenRouterEntry(r)
	if err != nil {
		return step, cat, err
	}
	var routing, quants yamlMapping
	var quantsMV, modelMV *ast.MappingValueNode
	routingMV := findMV(entry.values, routingKey)
	if routingMV != nil {
		var ok bool
		if routing, ok = childMapping(entry, routingMV); !ok {
			return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: provider.openrouter.routing is not a mapping (got %T)", routingMV.Value)
		}
		quantsMV = findMV(routing.values, quantizationsKey)
	}
	if quantsMV != nil {
		var ok bool
		if quants, ok = childMapping(routing, quantsMV); !ok {
			return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: provider.openrouter.routing.quantizations is not a mapping (got %T)", quantsMV.Value)
		}
		modelMV = findMV(quants.values, v.Model)
	}

	levels := "[" + strings.Join(v.Quantization.Levels, ", ") + "]"
	line := strconv.Quote(v.Model) + ": {levels: " + levels + ", mode: " + v.Quantization.Mode + "}"
	var body []byte
	switch {
	case modelMV == nil && v.Delete:
		return "", "", nil
	case routingMV == nil:
		body, err = insertMappingEntry(data, entry, []string{routingKey + ":", "  " + quantizationsKey + ":", "    " + line}, routingKey+": {"+quantizationsKey+": {"+line+"}}")
	case quantsMV == nil:
		body, err = insertMappingEntry(data, routing, []string{quantizationsKey + ":", "  " + line}, quantizationsKey+": {"+line+"}")
	case modelMV == nil:
		body, err = insertMappingEntry(data, quants, []string{line}, line)
	case !v.Delete:
		body, err = setQuantizationFields(data, v.Model, v.Quantization.Mode, levels, v.Quantization.Levels)
	case len(quants.values) > 1:
		body, err = removeMappingEntry(data, quants, modelMV)
	case len(routing.values) > 1:
		body, err = removeEmptyMappingEntry(data, routing, quantsMV, routingKey)
	default:
		body, err = removeEmptyMappingEntry(data, entry, routingMV)
	}
	if err != nil {
		return fsutil.LoadStep, "", err
	}
	return validateAndPublish(r, body)
}

func setQuantizationFields(data []byte, model, mode, flowLevels string, levels []string) ([]byte, error) {
	m, err := findOpenRouterMapping(data, routingKey, quantizationsKey, model)
	if err != nil {
		return nil, err
	}
	if mv := findMV(m.values, "mode"); mv != nil && mv.Value.Type() == ast.LiteralType {
		data = replaceBlockScalar(data, mv, mode)
	} else if data, err = setMappingScalar(data, m, "mode", mode); err != nil {
		return nil, err
	}
	if m, err = findOpenRouterMapping(data, routingKey, quantizationsKey, model); err != nil {
		return nil, err
	}
	mv := findMV(m.values, "levels")
	var seq *ast.SequenceNode
	if mv != nil {
		seq, _ = yamlNodeValue(mv.Value).(*ast.SequenceNode)
	}
	switch {
	case seq == nil:
		return setMappingScalar(data, m, "levels", flowLevels)
	case seq.IsFlowStyle:
		return spliceBytes(data, tokenOffset(data, seq.Start), tokenOffset(data, seq.End)+len("]"), flowLevelsKeepingComments(data, seq, levels)), nil
	}
	dash := dashColumnFromSource(data, seq)
	if dash < 0 {
		return nil, errors.New("config.RewriteKey: quantizations levels sequence has no '-' entry")
	}
	indent := strings.Repeat(" ", dash)
	start := lineEndAfter(data, tokenOffset(data, mv.Key.GetToken()))
	end := lineEndAfter(data, subtreeEnd(data, mv))
	entries := make([]string, len(seq.Values))
	for i := range seq.Values {
		from, to := start, end
		if i > 0 {
			from = seqEntryLeadingEdge(data, seq, i)
		}
		if i+1 < len(seq.Values) {
			to = seqEntryLeadingEdge(data, seq, i+1)
		}
		entries[i] = string(data[from:to])
		if e := entries[i]; e == "" || !isLineBreak(e[len(e)-1]) {
			entries[i] += "\n"
		}
	}
	used := make([]bool, len(seq.Values))
	var b strings.Builder
	for _, l := range levels {
		if i := unusedLevel(seq, used, l); i >= 0 {
			b.WriteString(entries[i])
			continue
		}
		b.WriteString(indent + "- " + l + "\n")
	}
	var kept strings.Builder
	for i, entry := range entries {
		if used[i] {
			continue
		}
		for _, c := range mappingComments([]byte(entry)) {
			kept.WriteString(indent + strings.TrimSpace(c.text) + "\n")
		}
	}
	rep := kept.String() + b.String()
	if !isLineBreak(data[end-1]) {
		rep = strings.TrimSuffix(rep, "\n")
	}
	return spliceBytes(data, start, end, rep), nil
}

func unusedLevel(seq *ast.SequenceNode, used []bool, level string) int {
	for i, v := range seq.Values {
		value := ""
		switch n := yamlNodeValue(v).(type) {
		case *ast.LiteralNode:
			if n.Value != nil {
				value = n.Value.Value
			}
		default:
			if tok := n.GetToken(); tok != nil {
				value = tok.Value
			}
		}
		if !used[i] && value == level {
			used[i] = true
			return i
		}
	}
	return -1
}

func flowLevelsKeepingComments(data []byte, seq *ast.SequenceNode, levels []string) string {
	open, closing := tokenOffset(data, seq.Start), tokenOffset(data, seq.End)
	starts := make([]int, len(seq.Values)+1)
	indent := strings.Repeat(" ", open-startOfLine(data, open)+1)
	for i, v := range seq.Values {
		starts[i] = tokenOffset(data, yamlNodeValue(v).GetToken())
		if lead := data[startOfLine(data, starts[i]):starts[i]]; len(bytes.TrimLeft(lead, " ")) == 0 {
			indent = string(lead)
		}
	}
	starts[len(seq.Values)] = closing
	head := mappingComments(data[open+1 : starts[0]])
	used := make([]bool, len(seq.Values))
	trailing := make([][]mappingComment, len(levels))
	for j, l := range levels {
		if i := unusedLevel(seq, used, l); i >= 0 {
			trailing[j] = mappingComments(data[starts[i]:starts[i+1]])
		}
	}
	for i := range seq.Values {
		if !used[i] {
			head = append(head, mappingComments(data[starts[i]:starts[i+1]])...)
		}
	}
	var b strings.Builder
	writeComments := func(comments []mappingComment) {
		if len(comments) == 0 {
			return
		}
		b.WriteByte(' ')
		for _, c := range comments {
			b.WriteString(strings.TrimSpace(c.text) + "\n" + indent)
		}
	}
	b.WriteByte('[')
	writeComments(head)
	for j, l := range levels {
		b.WriteString(l)
		if j < len(levels)-1 {
			b.WriteByte(',')
			if len(trailing[j]) == 0 {
				b.WriteByte(' ')
			}
		}
		writeComments(trailing[j])
	}
	b.WriteByte(']')
	return b.String()
}

func maxPriceFields(p provider.MaxPrice) []string {
	var fields []string
	if p.HasPrompt {
		fields = append(fields, "prompt: "+strconv.FormatFloat(p.Prompt, 'f', -1, 64))
	}
	if p.HasCompletion {
		fields = append(fields, "completion: "+strconv.FormatFloat(p.Completion, 'f', -1, 64))
	}
	return fields
}

// Fields are set before any is removed so the model's mapping never becomes empty mid-edit.
func setMaxPriceFields(data []byte, model string, p provider.MaxPrice) ([]byte, error) {
	type field struct {
		name  string
		set   bool
		value float64
	}
	fields := []field{{"prompt", p.HasPrompt, p.Prompt}, {"completion", p.HasCompletion, p.Completion}}
	if !p.HasPrompt {
		fields[0], fields[1] = fields[1], fields[0]
	}
	for _, f := range fields {
		m, err := findOpenRouterMapping(data, routingKey, maxPriceKey, model)
		if err != nil {
			return nil, err
		}
		mv := findMV(m.values, f.name)
		switch {
		case f.set:
			data, err = setMappingScalar(data, m, f.name, strconv.FormatFloat(f.value, 'f', -1, 64))
		case mv != nil:
			data, err = removeMappingEntry(data, m, mv)
		}
		if err != nil {
			return nil, err
		}
	}
	return data, nil
}

func mergeOpenRouterConnection(data, valueYAML []byte) ([]byte, bool, error) {
	var fields yaml.MapSlice
	if err := yaml.Unmarshal(valueYAML, &fields); err != nil {
		return nil, false, errors.New("config.RewriteKey: decode provider entry value failed")
	}
	windows := false
	for _, f := range fields {
		key, ok := f.Key.(string)
		if !ok {
			return nil, false, fmt.Errorf("config.RewriteKey: provider entry key %v is not a string", f.Key)
		}
		entry, found, err := findOpenRouterEntry(data)
		if err != nil {
			return nil, false, err
		}
		if !found {
			return nil, false, nil
		}
		if key == contextWindowsKey {
			windows = true
			if data, err = setContextWindows(data, entry, f.Value); err != nil {
				return nil, false, err
			}
			continue
		}
		rendered, err := renderFlowValue(f.Value)
		if err != nil {
			return nil, false, err
		}
		if data, err = setMappingScalar(data, entry, key, rendered); err != nil {
			return nil, false, err
		}
	}
	if !windows {
		entry, _, err := findOpenRouterEntry(data)
		if err != nil {
			return nil, false, err
		}
		if mv := findMV(entry.values, contextWindowsKey); mv != nil {
			if data, err = removeMappingEntry(data, entry, mv); err != nil {
				return nil, false, err
			}
		}
	}
	return data, true, nil
}

const contextWindowsKey = "context_windows"

func setContextWindows(data []byte, m yamlMapping, value any) ([]byte, error) {
	flow, err := renderFlowValue(value)
	if err != nil {
		return nil, err
	}
	block, err := yaml.Marshal(yaml.MapSlice{{Key: contextWindowsKey, Value: value}})
	if err != nil {
		return nil, errors.New("config.RewriteKey: marshal provider entry value failed")
	}
	blockLines := strings.Split(strings.TrimRight(string(block), "\n"), "\n")
	mv := findMV(m.values, contextWindowsKey)
	if mv == nil {
		return insertMappingEntry(data, m, blockLines, contextWindowsKey+": "+flow)
	}
	if m.flow != nil {
		return setMappingScalar(data, m, contextWindowsKey, flow)
	}
	if v, ok := yamlNodeValue(mv.Value).(*ast.MappingNode); ok && v.IsFlowStyle {
		return spliceBytes(data, tokenOffset(data, v.Start), tokenOffset(data, v.End)+len("}"), flow), nil
	}
	start := startOfLine(data, tokenOffset(data, mv.Key.GetToken()))
	end := lineEndAfter(data, subtreeEnd(data, mv))
	indent := strings.Repeat(" ", mv.Key.GetToken().Position.Column-1)
	var b strings.Builder
	for _, ln := range blockLines {
		b.WriteString(indent)
		b.WriteString(ln)
		b.WriteByte('\n')
	}
	rep := b.String()
	if !isLineBreak(data[end-1]) {
		rep = strings.TrimSuffix(rep, "\n")
	}
	return spliceBytes(data, start, end, rep), nil
}

func validateAndPublish(r *settingsRewrite, body []byte) (fsutil.AtomicWriteStep, fserrors.Category, error) {
	if err := Validate(body, r.path); err != nil {
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: provider.openrouter failed schema validation: %w", err)
	}
	return r.publish(body)
}

// The rendered value can hold the plaintext api key, so a marshal failure is reported statically.
func renderFlowValue(v any) (string, error) {
	b, err := yaml.MarshalWithOptions(v, yaml.Flow(true))
	if err != nil {
		return "", errors.New("config.RewriteKey: marshal provider entry value failed")
	}
	return strings.TrimSpace(string(b)), nil
}

func setMappingScalar(data []byte, m yamlMapping, key, rendered string) ([]byte, error) {
	mv := findMV(m.values, key)
	if mv == nil {
		return insertMappingEntry(data, m, []string{key + ": " + rendered}, key+": "+rendered)
	}
	if m.flow != nil {
		start, end, err := flowSubkeyValueRange(data, mv, m.flow)
		if err != nil {
			return nil, err
		}
		value := yamlNodeValue(mv.Value)
		if value != mv.Value {
			tok := value.GetToken()
			if tok == nil || tok.Position == nil {
				return nil, fmt.Errorf("config.RewriteKey: %s value has no position", key)
			}
			start = exactTokenOffset(data, tok)
		}
		return spliceBytes(data, start, end, flowValueReplacement(data, start, rendered)), nil
	}
	value := yamlNodeValue(mv.Value)
	switch value.(type) {
	case *ast.MappingNode, *ast.MappingValueNode, *ast.SequenceNode, *ast.NullNode, *ast.LiteralNode:
		return nil, fmt.Errorf("config.RewriteKey: %s is not a single-line scalar (got %T)", key, value)
	}
	_, properties, _ := nodeProperties(data, mv.Value)
	tok := value.GetToken()
	if tok == nil || tok.Position == nil {
		return nil, fmt.Errorf("config.RewriteKey: %s value has no position", key)
	}
	start := tokenOffset(data, tok)
	if properties != "" {
		start = exactTokenOffset(data, tok)
	}
	end := nextLineBreak(data, start, len(data))
	if subtreeEnd(data, value) > end {
		return nil, fmt.Errorf("config.RewriteKey: %s is not a single-line scalar", key)
	}
	if c, _, ok := inlineKeyComment(data, start, end); ok {
		end = c
	}
	return spliceBytes(data, start, trimTrailingFlowSpace(data, start, end), rendered), nil
}

func insertMappingEntry(data []byte, m yamlMapping, blockLines []string, flowText string) ([]byte, error) {
	if m.flow != nil {
		if m.flow.End == nil || m.flow.End.Position == nil {
			return nil, errors.New("config.RewriteKey: flow mapping has no closing '}' token")
		}
		at := tokenOffset(data, m.flow.End)
		if m.wrapped {
			at = flowMappingEnd(data, tokenOffset(data, m.flow.Start))
		}
		sep := ""
		if len(m.values) > 0 {
			_, lastEnd, err := flowSubkeyValueRangeTo(data, m.values[len(m.values)-1], m.flow, at)
			if err != nil {
				return nil, err
			}
			sep = ", "
			if p := flowValueStart(data, lastEnd, at); p < at && data[p] == ',' {
				sep = ""
				if !isFlowSpace(data[at-1]) {
					sep = " "
				}
			}
		}
		return spliceBytes(data, at, at, sep+flowText), nil
	}
	keyTok := m.values[0].Key.GetToken()
	if keyTok == nil || keyTok.Position == nil {
		return nil, errors.New("config.RewriteKey: mapping key has no position")
	}
	indent := strings.Repeat(" ", keyTok.Position.Column-1)
	at := lineEndAfter(data, subtreeEnd(data, m.values[len(m.values)-1]))
	var b strings.Builder
	if at > 0 && !isLineBreak(data[at-1]) {
		b.WriteByte('\n')
	}
	for _, ln := range blockLines {
		b.WriteString(indent)
		b.WriteString(ln)
		b.WriteByte('\n')
	}
	return spliceBytes(data, at, at, b.String()), nil
}

func removeEmptyMappingEntry(data []byte, parent yamlMapping, mv *ast.MappingValueNode, parentPath ...string) ([]byte, error) {
	value, ok := mv.Value.(*ast.MappingNode)
	if !ok {
		return removeMappingEntry(data, parent, mv)
	}
	var valueStart, valueEnd int
	if value.IsFlowStyle {
		if value.Start == nil || value.End == nil {
			return nil, errors.New("config.RewriteKey: flow mapping has no braces")
		}
		valueStart = tokenOffset(data, value.Start)
		valueEnd = tokenOffset(data, value.End) + len("}")
	} else {
		valueStart = lineEndAfter(data, tokenOffset(data, mv.Key.GetToken()))
		valueEnd = lineEndAfter(data, subtreeEnd(data, mv))
	}
	comments := mappingComments(data[valueStart:valueEnd])
	if parent.flow == nil {
		keyStart := tokenOffset(data, mv.Key.GetToken())
		if value.IsFlowStyle {
			comments = append(comments, mappingComments(data[valueEnd:lineEndAfter(data, valueEnd)])...)
		} else {
			comments = append(mappingComments(data[keyStart:valueStart]), comments...)
		}
	}
	if len(comments) == 0 {
		return removeMappingEntry(data, parent, mv)
	}
	if parent.flow == nil {
		start := startOfLine(data, tokenOffset(data, mv.Key.GetToken()))
		end := lineEndAfter(data, subtreeEnd(data, mv))
		indent := value.Values[0].Key.GetToken().Position.Column - 1
		if value.IsFlowStyle {
			indent = mv.Key.GetToken().Position.Column + 1
		}
		var kept strings.Builder
		for _, comment := range comments {
			kept.WriteString(strings.Repeat(" ", indent))
			kept.WriteString(strings.TrimSpace(comment.text))
			kept.WriteByte('\n')
		}
		return spliceBytes(data, start, end, kept.String()), nil
	}

	key := mappingKeyString(mv)
	body := spliceBytes(data, valueStart, valueEnd, "{}")
	parent, err := findOpenRouterMapping(body, parentPath...)
	if err != nil {
		return nil, err
	}
	target := findMV(parent.values, key)
	if target == nil {
		return nil, fmt.Errorf("config.RewriteKey: %s disappeared during comment preservation", key)
	}
	body, err = removeMappingEntry(body, parent, target)
	if err != nil {
		return nil, err
	}
	if parent, err = findOpenRouterMapping(body, parentPath...); err != nil {
		return nil, err
	}
	if parent.flow == nil || parent.flow.End == nil {
		return nil, fmt.Errorf("config.RewriteKey: the mapping holding %s changed style during comment preservation", key)
	}
	var moved strings.Builder
	for i, comment := range comments {
		if i == 0 {
			moved.WriteByte(' ')
		}
		moved.WriteString(strings.TrimRight(comment.text, "\r\n"))
		moved.WriteByte('\n')
	}
	at := tokenOffset(body, parent.flow.End)
	return spliceBytes(body, at, at, moved.String()), nil
}

type mappingComment struct {
	text string
}

func mappingComments(data []byte) []mappingComment {
	var comments []mappingComment
	for _, tok := range lexer.Tokenize(string(data)) {
		if tok.Type == token.CommentType {
			comments = append(comments, mappingComment{text: tok.Origin})
		}
	}
	return comments
}

func removeMappingEntry(data []byte, m yamlMapping, mv *ast.MappingValueNode) ([]byte, error) {
	if m.flow == nil {
		start := startOfLine(data, tokenOffset(data, mv.Key.GetToken()))
		end := lineEndAfter(data, subtreeEnd(data, mv))
		comments := mappingComments(data[start:end])
		if len(comments) == 0 {
			return spliceBytes(data, start, end, ""), nil
		}
		indent := mv.Key.GetToken().Position.Column - 1
		var kept strings.Builder
		for _, comment := range comments {
			kept.WriteString(strings.Repeat(" ", indent))
			kept.WriteString(strings.TrimRight(comment.text, "\r\n"))
			kept.WriteByte('\n')
		}
		return spliceBytes(data, start, end, kept.String()), nil
	}
	if len(m.values) == 1 {
		if m.flow.Start == nil || m.flow.End == nil {
			return nil, errors.New("config.RewriteKey: flow mapping has no braces")
		}
		start, end := tokenOffset(data, m.flow.Start)+1, tokenOffset(data, m.flow.End)
		return spliceBytes(data, start, end, flowKeptComments(data, start, end)), nil
	}
	idx := indexInValues(m.values, mv)
	keyStart := tokenOffset(data, mv.Key.GetToken())
	_, end, err := flowSubkeyValueRange(data, mv, m.flow)
	if err != nil {
		return nil, err
	}
	kept := flowKeptComments(data, keyStart, end)
	if idx == 0 {
		next := tokenOffset(data, m.values[1].Key.GetToken())
		comma := flowValueStart(data, end, next)
		if comma >= next || data[comma] != ',' {
			return nil, errors.New("config.RewriteKey: flow mapping entry has no ',' separator")
		}
		if bytes.IndexByte(data[end:next], '#') < 0 {
			return spliceBytes(data, keyStart, next, kept), nil
		}
		return spliceBytes(spliceBytes(data, comma, comma+1, ""), keyStart, end, kept), nil
	}
	_, prevEnd, err := flowSubkeyValueRange(data, m.values[idx-1], m.flow)
	if err != nil {
		return nil, err
	}
	comma := flowValueStart(data, prevEnd, keyStart)
	if comma >= keyStart || data[comma] != ',' {
		return nil, errors.New("config.RewriteKey: flow mapping entry has no ',' separator")
	}
	if bytes.IndexByte(data[comma:keyStart], '#') < 0 {
		return spliceBytes(data, comma, end, kept), nil
	}
	return spliceBytes(spliceBytes(data, keyStart, end, kept), comma, comma+1, ""), nil
}

// A comment runs to the end of its line, so the text after each kept comment resumes on a new line
// at the indentation the removed range ended on.
func flowKeptComments(data []byte, start, end int) string {
	comments := mappingComments(data[start:end])
	if len(comments) == 0 {
		return ""
	}
	line := data[startOfLine(data, end):end]
	indent := string(line[:len(line)-len(bytes.TrimLeft(line, " "))])
	var b strings.Builder
	b.WriteByte(' ')
	for _, comment := range comments {
		b.WriteString(strings.TrimSpace(comment.text))
		b.WriteByte('\n')
		b.WriteString(indent)
	}
	return b.String()
}

func subtreeEnd(data []byte, n ast.Node) int {
	if inner := yamlNodeValue(n); inner != n {
		return subtreeEnd(data, inner)
	}
	switch v := n.(type) {
	case *ast.MappingNode:
		if v.IsFlowStyle || len(v.Values) == 0 {
			return tokenOffset(data, v.End)
		}
		return subtreeEnd(data, v.Values[len(v.Values)-1])
	case *ast.MappingValueNode:
		if v.Value.Type() == ast.LiteralType {
			return blockScalarLastLine(data, v)
		}
		return subtreeEnd(data, v.Value)
	case *ast.SequenceNode:
		if v.IsFlowStyle || len(v.Values) == 0 {
			return tokenOffset(data, v.End)
		}
		last := v.Values[len(v.Values)-1]
		if lit, ok := yamlNodeValue(last).(*ast.LiteralNode); ok {
			dash := tokenOffset(data, v.Start)
			return blockScalarContentEnd(data, tokenOffset(data, lit.Start), dash-startOfLine(data, dash))
		}
		return subtreeEnd(data, last)
	default:
		tok := n.GetToken()
		offset := tokenOffset(data, tok)
		if tok != nil {
			for range strings.Count(strings.TrimSpace(tok.Origin), "\n") {
				offset = lineEndAfter(data, offset)
			}
		}
		return offset
	}
}

func blockScalarLastLine(data []byte, mv *ast.MappingValueNode) int {
	key := tokenOffset(data, mv.Key.GetToken())
	return blockScalarContentEnd(data, tokenOffset(data, mv.Value.GetToken()), key-startOfLine(data, key))
}

func blockScalarContentEnd(data []byte, header, parent int) int {
	content := -1
	for i := header + 1; i < len(data) && i <= header+2; i++ {
		if c := data[i]; c >= '1' && c <= '9' {
			content = parent + int(c-'0')
		}
	}
	last := header
	for pos := lineEndAfter(data, header); pos < len(data); pos = lineEndAfter(data, pos) {
		line := data[pos:lineEndAfter(data, pos)]
		text := bytes.TrimLeft(line, " ")
		if len(bytes.TrimSpace(text)) == 0 {
			continue
		}
		indent := len(line) - len(text)
		if content < 0 {
			if indent <= parent {
				break
			}
			content = indent
		}
		if indent < content {
			break
		}
		last = pos
	}
	return last
}

func replaceBlockScalar(data []byte, mv *ast.MappingValueNode, rendered string) []byte {
	header := tokenOffset(data, mv.Value.GetToken())
	headerEnd := lineEndAfter(data, header)
	if headerEnd > header && data[headerEnd-1] == '\n' {
		headerEnd--
	}
	contentEnd := headerEnd
	if last := blockScalarLastLine(data, mv); last != header {
		contentEnd = lineEndAfter(data, last)
		if data[contentEnd-1] == '\n' {
			contentEnd--
		}
	}
	valueEnd := headerEnd
	if c, _, ok := inlineKeyComment(data, header, headerEnd); ok {
		valueEnd = c
	}
	out := spliceBytes(data, headerEnd, contentEnd, "")
	return spliceBytes(out, header, trimTrailingFlowSpace(out, header, valueEnd), rendered)
}

func lineEndAfter(data []byte, offset int) int {
	end := nextLineBreak(data, offset, len(data))
	if end == len(data) {
		return end
	}
	if data[end] == '\r' && end+1 < len(data) && data[end+1] == '\n' {
		end++
	}
	return end + 1
}

func rewriteModelFavorites(r *settingsRewrite, op *favoriteToggleValue) (fsutil.AtomicWriteStep, fserrors.Category, error) {
	if op == nil || !op.prepared {
		return fsutil.LoadStep, "", errors.New("config.RewriteKey: model.favorites payload was not prepared under the settings lock")
	}
	if op.target.Provider == "" || op.target.ID == "" {
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: model.favorites target needs a non-empty provider and id, got %+v", op.target)
	}
	if slices.Equal(op.source, op.next) {
		return "", "", nil
	}

	data, exists, step, cat, rerr := r.read()
	if rerr != nil {
		return step, cat, rerr
	}
	if !exists || len(bytes.TrimSpace(data)) == 0 {
		valueLines, mErr := favoritesValueLines(op.next, nil)
		if mErr != nil {
			return fsutil.LoadStep, "", mErr
		}
		return r.publish([]byte(buildFavoritesBlock(valueLines, 0)))
	}

	doc, perr := parser.ParseBytes(data, parser.ParseComments)
	if perr != nil {
		return fsutil.LoadStep, fserrors.IOError, perr
	}
	vals, verr := rootValues(doc)
	if verr != nil {
		return fsutil.LoadStep, "", verr
	}
	modelMV := findMV(vals, "model")
	if modelMV == nil {
		valueLines, mErr := favoritesValueLines(op.next, nil)
		if mErr != nil {
			return fsutil.LoadStep, "", mErr
		}
		flow, mErr := favoritesFlowValue(op.next, nil)
		if mErr != nil {
			return fsutil.LoadStep, "", mErr
		}
		body, err := insertTopLevelEntry(data, doc, buildFavoritesBlock(valueLines, 0), "model: {"+favoritesSub+": "+flow+"}")
		if err != nil {
			return fsutil.LoadStep, "", err
		}
		return r.publish(body)
	}

	body, sErr := insertOrReplaceFavoritesUnderModel(data, modelMV, vals, op.source, op.next)
	if sErr != nil {
		return fsutil.LoadStep, "", sErr
	}
	return r.publish(body)
}

func insertOrReplaceFavoritesUnderModel(data []byte, modelMV *ast.MappingValueNode, rootSiblings []*ast.MappingValueNode, source, next []Favorite) ([]byte, error) {
	modelIdx := indexInValues(rootSiblings, modelMV)
	keyTok := modelMV.Key.GetToken()
	if keyTok == nil || keyTok.Position == nil {
		return nil, errors.New("config.RewriteKey: model key has no position")
	}
	modelKeyCol := keyTok.Position.Column - 1
	subCol := modelKeyCol + 2
	valCol := modelKeyCol + 4

	modelValue, _, modelPropsEnd := nodeProperties(data, modelMV.Value)

	switch v := modelValue.(type) {
	case *ast.MappingNode:
		if v.IsFlowStyle {
			if subMV, _ := findSubMV(v.Values, favoritesSub); subMV != nil {
				if name, orphaned := removalOrphansAlias(data, subMV.Value, rootSiblings, source, next); orphaned {
					return nil, fmt.Errorf("config.RewriteKey: removing a model.favorites entry drops anchor &%s referenced by an unchanged alias; refusing to publish an undefined YAML alias", name)
				}
				_, flowEntries := favoriteEntryRepresentations(data, subMV.Value, source, next, 0, 0)
				flowValue, fErr := favoritesFlowValue(next, flowEntries)
				if fErr != nil {
					return nil, fErr
				}
				start, end, rErr := flowSubkeyValueRange(data, subMV, v)
				if rErr != nil {
					return nil, rErr
				}
				value := flowValue
				if _, props, _ := nodeProperties(data, subMV.Value); props != "" {
					value = props + " " + value
				}
				return spliceBytes(data, start, end, flowValueReplacement(data, start, value)), nil
			}
			if v.End == nil || v.End.Position == nil {
				return nil, errors.New("config.RewriteKey: flow model has no closing '}' token")
			}
			flowValue, fErr := favoritesFlowValue(next, nil)
			if fErr != nil {
				return nil, fErr
			}
			sep := ", "
			if len(v.Values) == 0 {
				sep = ""
			}
			endPos := tokenOffset(data, v.End)
			return spliceBytes(data, endPos, endPos, sep+favoritesSub+": "+flowValue), nil
		}
		if subMV, _ := findSubMV(v.Values, favoritesSub); subMV != nil {
			if name, orphaned := removalOrphansAlias(data, subMV.Value, rootSiblings, source, next); orphaned {
				return nil, fmt.Errorf("config.RewriteKey: removing a model.favorites entry drops anchor &%s referenced by an unchanged alias; refusing to publish an undefined YAML alias", name)
			}
			start, end := blockSubkeyValueRange(data, subMV, v.Values, rootSiblings, modelIdx)
			blockEntries, _ := favoriteEntryRepresentations(data, subMV.Value, source, next, valCol, end)
			valueLines, mErr := favoritesValueLines(next, blockEntries)
			if mErr != nil {
				return nil, mErr
			}
			var anchor string
			if _, props, _ := nodeProperties(data, subMV.Value); props != "" {
				anchor = " " + props
			}
			if cStart, cEnd, ok := inlineKeyComment(data, start, end); ok {
				kept := anchor + " " + string(data[cStart:cEnd])
				return spliceBytes(data, start, end, kept+favoritesIndentedValue(valueLines, valCol)), nil
			}
			return spliceBytes(data, start, end, anchor+favoritesBlockValue(valueLines, valCol)), nil
		}
		valueLines, mErr := favoritesValueLines(next, nil)
		if mErr != nil {
			return nil, mErr
		}
		return insertFavoritesBlockSubkey(data, modelMV, rootSiblings, modelIdx, v, valueLines, subCol, valCol), nil
	case *ast.NullNode, nil:
		valueLines, mErr := favoritesValueLines(next, nil)
		if mErr != nil {
			return nil, mErr
		}
		start, end := valueRangeAfterColon(data, modelMV, rootSiblings, modelIdx)
		if modelPropsEnd > start {
			start = modelPropsEnd
		}
		if end < start {
			end = start
		}
		return spliceBytes(data, start, end, buildFavoritesValueBody(valueLines, subCol, valCol)), nil
	default:
		return nil, fmt.Errorf("config.RewriteKey: model: value has unsupported shape %T", v)
	}
}

func insertFavoritesBlockSubkey(data []byte, modelMV *ast.MappingValueNode, rootSiblings []*ast.MappingValueNode, modelIdx int, modelMap *ast.MappingNode, valueLines []string, subCol, valCol int) []byte {
	if len(modelMap.Values) == 0 {
		start, e := valueRangeAfterColon(data, modelMV, rootSiblings, modelIdx)
		return spliceBytes(data, start, e, buildFavoritesValueBody(valueLines, subCol, valCol))
	}
	end := blockEnd(data, rootSiblings, modelIdx)
	insertAt, needNL := appendInsertionPoint(data, end)
	var rep strings.Builder
	if needNL {
		rep.WriteString("\n")
	}
	writeFavoritesSubkey(&rep, valueLines, subCol, valCol)
	return spliceBytes(data, insertAt, insertAt, rep.String())
}

func buildFavoritesBlock(valueLines []string, keyCol int) string {
	var b strings.Builder
	b.WriteString(strings.Repeat(" ", keyCol))
	b.WriteString("model:\n")
	writeFavoritesSubkey(&b, valueLines, keyCol+2, keyCol+4)
	return b.String()
}

func buildFavoritesValueBody(valueLines []string, subCol, valCol int) string {
	var b strings.Builder
	b.WriteString("\n")
	writeFavoritesSubkey(&b, valueLines, subCol, valCol)
	return strings.TrimRight(b.String(), "\n")
}

func writeFavoritesSubkey(b *strings.Builder, valueLines []string, subCol, valCol int) {
	b.WriteString(strings.Repeat(" ", subCol))
	b.WriteString(favoritesSub)
	b.WriteString(":")
	b.WriteString(favoritesBlockValue(valueLines, valCol))
	b.WriteString("\n")
}

func favoritesBlockValue(valueLines []string, valCol int) string {
	if len(valueLines) == 0 {
		return " []"
	}
	var b strings.Builder
	for _, ln := range valueLines {
		b.WriteString("\n")
		b.WriteString(strings.Repeat(" ", valCol))
		b.WriteString(ln)
	}
	return b.String()
}

func inlineKeyComment(data []byte, start, end int) (int, int, bool) {
	if start < 0 || end > len(data) || start >= end {
		return 0, 0, false
	}
	lineEnd := nextLineBreak(data, start, end)
	var quote byte
	for i := start; i < lineEnd; i++ {
		c := data[i]
		switch {
		case quote == '"' && c == '\\':
			i++
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '#' && (i == start || data[i-1] == ' ' || data[i-1] == '\t'):
			return i, lineEnd, true
		}
	}
	return 0, 0, false
}

func nodeProperties(data []byte, v ast.Node) (ast.Node, string, int) {
	var parts []string
	end := -1
	for {
		switch n := v.(type) {
		case *ast.TagNode:
			if n == nil || n.Start == nil || n.Start.Position == nil {
				return v, strings.Join(parts, " "), end
			}
			parts = append(parts, n.Start.Value)
			end = tokenOffset(data, n.Start) + len(n.Start.Value)
			v = n.Value
		case *ast.AnchorNode:
			if n == nil || n.Name == nil {
				return v, strings.Join(parts, " "), end
			}
			tok := n.Name.GetToken()
			if tok == nil || tok.Position == nil {
				return v, strings.Join(parts, " "), end
			}
			parts = append(parts, "&"+tok.Value)
			end = tokenOffset(data, tok) + len(tok.Value)
			v = n.Value
		default:
			return v, strings.Join(parts, " "), end
		}
	}
}

func favoritesIndentedValue(valueLines []string, valCol int) string {
	if len(valueLines) == 0 {
		return "\n" + strings.Repeat(" ", valCol) + "[]"
	}
	return favoritesBlockValue(valueLines, valCol)
}

func favoriteEntryRepresentations(data []byte, value ast.Node, source, next []Favorite, valCol, blockEnd int) ([][]string, []string) {
	inner, _, _ := nodeProperties(data, value)
	sequence, ok := inner.(*ast.SequenceNode)
	if !ok || len(sequence.Values) != len(source) {
		return nil, nil
	}
	blockEntries := make([][]string, len(next))
	flowEntries := make([]string, len(next))
	matched := make([]bool, len(next))
	for i, favorite := range source {
		for j, replacement := range next {
			if matched[j] || favorite != replacement {
				continue
			}
			isFlow := sequence.IsFlowStyle || (sequence.Start != nil && (sequence.Start.Value == "[" || sequence.Start.Origin == "["))
			if isFlow {
				_, properties, _ := nodeProperties(data, sequence.Values[i])
				start, end, ok := flowFavoriteEntryRange(data, sequence, i)
				if !ok {
					break
				}
				entry := string(data[start:end])
				if properties != "" {
					entry = properties + " " + entry
				}
				flowEntries[j] = entry
			} else {
				start := seqEntryLeadingEdge(data, sequence, i)
				end := blockEnd
				if i+1 < len(sequence.Values) {
					end = seqEntryLeadingEdge(data, sequence, i+1)
				}
				if end <= start {
					break
				}
				entry := strings.TrimRight(string(data[start:end]), " \t\r\n")
				lines := strings.Split(entry, "\n")
				indent := strings.Repeat(" ", valCol)
				for k, line := range lines {
					lines[k] = strings.TrimPrefix(line, indent)
				}
				blockEntries[j] = lines
			}
			matched[j] = true
			break
		}
	}
	return blockEntries, flowEntries
}

func flowFavoriteEntryRange(data []byte, sequence *ast.SequenceNode, index int) (int, int, bool) {
	if sequence.Start == nil || sequence.Start.Position == nil {
		return 0, 0, false
	}
	start := tokenOffset(data, sequence.Start) + 1
	end := len(data)
	entry := 0
	depth := 0
	var quote byte
	for i := start; i < end; i++ {
		c := data[i]
		switch {
		case quote == '"' && c == '\\':
			i++
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '{':
			if depth == 0 && entry == index {
				return i, flowValueEnd(data, i, end), true
			}
			depth++
		case c == '}' && depth > 0:
			depth--
		case c == ',' && depth == 0:
			entry++
		}
	}
	return 0, 0, false
}

func removalOrphansAlias(data []byte, favoritesValue ast.Node, rootSiblings []*ast.MappingValueNode, source, next []Favorite) (string, bool) {
	removed := removedFavoriteAnchorNames(data, favoritesValue, source, next)
	if len(removed) == 0 {
		return "", false
	}
	referenced := aliasNamesOutside(rootSiblings, favoritesValue)
	for _, name := range removed {
		if referenced[name] {
			return name, true
		}
	}
	return "", false
}

func removedFavoriteAnchorNames(data []byte, favoritesValue ast.Node, source, next []Favorite) []string {
	inner, _, _ := nodeProperties(data, favoritesValue)
	sequence, ok := inner.(*ast.SequenceNode)
	if !ok || len(sequence.Values) != len(source) {
		return nil
	}
	matched := make([]bool, len(next))
	var names []string
	for i, favorite := range source {
		found := false
		for j, replacement := range next {
			if matched[j] || favorite != replacement {
				continue
			}
			matched[j] = true
			found = true
			break
		}
		if !found {
			names = append(names, anchorNamesInSubtree(sequence.Values[i])...)
		}
	}
	return names
}

func anchorNamesInSubtree(node ast.Node) []string {
	if node == nil {
		return nil
	}
	c := &anchorNameCollector{}
	ast.Walk(c, node)
	return c.names
}

func aliasNamesOutside(rootSiblings []*ast.MappingValueNode, skip ast.Node) map[string]bool {
	c := &aliasNameCollector{names: map[string]bool{}, skip: skip}
	for _, mv := range rootSiblings {
		if mv == nil {
			continue
		}
		ast.Walk(c, mv)
	}
	return c.names
}

type anchorNameCollector struct{ names []string }

func (c *anchorNameCollector) Visit(n ast.Node) ast.Visitor {
	if a, ok := n.(*ast.AnchorNode); ok && a.Name != nil {
		if tok := a.Name.GetToken(); tok != nil {
			c.names = append(c.names, tok.Value)
		}
	}
	return c
}

type aliasNameCollector struct {
	names map[string]bool
	skip  ast.Node
}

func (c *aliasNameCollector) Visit(n ast.Node) ast.Visitor {
	if n == nil {
		return c
	}
	if c.skip != nil && n == c.skip {
		return nil
	}
	if a, ok := n.(*ast.AliasNode); ok && a.Value != nil {
		if tok := a.Value.GetToken(); tok != nil {
			c.names[tok.Value] = true
		}
	}
	return c
}

func favoriteItems(favs []Favorite) []yaml.MapSlice {
	items := make([]yaml.MapSlice, 0, len(favs))
	for _, f := range favs {
		items = append(items, yaml.MapSlice{
			{Key: "provider", Value: f.Provider},
			{Key: "id", Value: f.ID},
		})
	}
	return items
}

func favoritesValueLines(favs []Favorite, entries [][]string) ([]string, error) {
	if len(favs) == 0 {
		return nil, nil
	}
	b, err := yaml.Marshal(favoriteItems(favs))
	if err != nil {
		return nil, fmt.Errorf("config.RewriteKey: marshal model.favorites value: %w", err)
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	withEntries := make([]string, 0, len(lines)+len(entries))
	entry := 0
	for i := 0; i < len(lines); {
		if !strings.HasPrefix(lines[i], "- ") {
			withEntries = append(withEntries, lines[i])
			i++
			continue
		}
		end := i + 1
		for end < len(lines) && !strings.HasPrefix(lines[end], "- ") {
			end++
		}
		if entry < len(entries) && len(entries[entry]) > 0 {
			withEntries = append(withEntries, entries[entry]...)
		} else {
			withEntries = append(withEntries, lines[i:end]...)
		}
		entry++
		i = end
	}
	return withEntries, nil
}

func favoritesFlowValue(favs []Favorite, entries []string) (string, error) {
	if len(favs) == 0 {
		return "[]", nil
	}
	b, err := yaml.MarshalWithOptions(favoriteItems(favs), yaml.Flow(true))
	if err != nil {
		return "", fmt.Errorf("config.RewriteKey: marshal model.favorites flow value: %w", err)
	}
	value := strings.TrimSpace(string(b))
	start := 0
	for i := range favs {
		entry := strings.Index(value[start:], "{")
		if entry < 0 {
			break
		}
		entry += start
		if i < len(entries) && entries[i] != "" {
			end := flowValueEnd([]byte(value), entry, len(value))
			value = value[:entry] + entries[i] + value[end:]
			entry += len(entries[i])
		}
		start = entry + 1
	}
	return value, nil
}

func addDomainGrant(r *settingsRewrite, g DomainGrant) (fsutil.AtomicWriteStep, fserrors.Category, error) {
	host, err := flowYAML(g.Host, KeyDomainGrants)
	if err != nil {
		return fsutil.LoadStep, "", err
	}
	port := strconv.Itoa(g.Port)
	lines := []string{"host: " + host, "port: " + port}
	flow := "{host: " + host + ", port: " + port + "}"
	want := net.JoinHostPort(g.Host, port)

	data, exists, step, cat, err := r.read()
	if err != nil {
		return step, cat, err
	}
	if !exists || len(bytes.TrimSpace(data)) == 0 {
		var b strings.Builder
		b.WriteString(KeyDomainGrants + ":\n")
		writeSequenceEntry(&b, lines, 2)
		return publishDomainGrants(r, []byte(b.String()), []string{want})
	}
	existing, err := decodeDomainGrants(data)
	if err != nil {
		return fsutil.LoadStep, "", err
	}
	body, err := spliceListEntry(data, KeyDomainGrants, lines, flow)
	if err != nil {
		return fsutil.LoadStep, "", err
	}
	if slices.Contains(existing, want) {
		return "", "", nil
	}
	return publishDomainGrants(r, body, append(existing, want))
}

func MCPServerAdd(s MCPServer) any { return s }

func addMCPServer(r *settingsRewrite, s MCPServer) (fsutil.AtomicWriteStep, fserrors.Category, error) {
	fields := yaml.MapSlice{{Key: "name", Value: s.Name}}
	if s.ID != "" {
		fields = append(fields, yaml.MapItem{Key: "id", Value: s.ID})
	}
	if s.URL != "" {
		fields = append(fields, yaml.MapItem{Key: "url", Value: s.URL})
	} else {
		fields = append(fields, yaml.MapItem{Key: "command", Value: s.Command})
	}
	if len(s.Args) > 0 {
		fields = append(fields, yaml.MapItem{Key: "args", Value: s.Args})
	}
	if len(s.Env) > 0 {
		env := yaml.MapSlice{}
		for _, name := range slices.Sorted(maps.Keys(s.Env)) {
			env = append(env, yaml.MapItem{Key: name, Value: s.Env[name]})
		}
		fields = append(fields, yaml.MapItem{Key: "env", Value: env})
	}
	var lines []string
	for _, f := range fields {
		v, err := flowYAML(f.Value, KeyMCPServers)
		if err != nil {
			return fsutil.LoadStep, "", err
		}
		lines = append(lines, f.Key.(string)+": "+v)
	}

	data, exists, step, cat, err := r.read()
	if err != nil {
		return step, cat, err
	}
	var body []byte
	if !exists || len(bytes.TrimSpace(data)) == 0 {
		var b strings.Builder
		b.WriteString(KeyMCPServers + ":\n")
		writeSequenceEntry(&b, lines, 2)
		body = []byte(b.String())
	} else if body, err = spliceListEntry(data, KeyMCPServers, lines, "{"+strings.Join(lines, ", ")+"}"); err != nil {
		return fsutil.LoadStep, "", err
	}
	validate := ValidateProjectSettingsBytes
	if filepath.Base(r.path) == localSettingsName {
		validate = ValidateLocalSettingsBytes
	}
	raw, loaded, err := validate(body, r.path)
	if loaded != LoadOK {
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: mcp_servers edit failed validation: %w", err)
	}
	list, _ := raw[KeyMCPServers].([]any)
	var last map[string]any
	if len(list) > 0 {
		last, _ = list[len(list)-1].(map[string]any)
	}
	if id, _ := last["id"].(string); last["name"] != s.Name || id != s.ID {
		return fsutil.LoadStep, "", errors.New("config.RewriteKey: mcp_servers edit did not append the entry")
	}
	return r.publish(body)
}

type mcpServerRemove string

func MCPServerRemove(id string) any { return mcpServerRemove(id) }

func removeMCPServer(r *settingsRewrite, id string) (fsutil.AtomicWriteStep, fserrors.Category, error) {
	data, exists, step, cat, err := r.read()
	if err != nil {
		return step, cat, err
	}
	if !exists || len(bytes.TrimSpace(data)) == 0 {
		return "", "", nil
	}
	var raw map[string]any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: re-decode for %s: %w", KeyMCPServers, err)
	}
	list, _ := raw[KeyMCPServers].([]any)
	j := slices.IndexFunc(list, func(item any) bool {
		m, _ := item.(map[string]any)
		return m["id"] == id
	})
	if j < 0 {
		return "", "", nil
	}
	doc, err := parser.ParseBytes(data, parser.ParseComments)
	if err != nil {
		return fsutil.LoadStep, fserrors.IOError, err
	}
	vals, err := rootValues(doc)
	if err != nil {
		return fsutil.LoadStep, "", err
	}
	mv := findMV(vals, KeyMCPServers)
	var seq *ast.SequenceNode
	if mv != nil {
		seq, _ = mv.Value.(*ast.SequenceNode)
	}
	if seq == nil || len(seq.Values) != len(list) {
		return fsutil.LoadStep, "", errors.New("config.RewriteKey: mcp_servers is not a plain list; remove the entry by hand")
	}
	var body []byte
	if seq.IsFlowStyle {
		if body, err = removeFlowSequenceEntry(data, seq, j); err != nil {
			return fsutil.LoadStep, "", err
		}
		if open := tokenOffset(data, seq.Start); len(list) == 1 {
			// goccy rejects an empty flow list holding a comment line, so the ']' moves up beside '[' and the comments follow it.
			if end := skipFlowGapComments(body, open+1, len(body)); end > open+1 && end < len(body) && body[end] == ']' {
				s, e := flowRemovalRange(body, end, end+1)
				body = spliceBytes(spliceBytes(body, s, e, ""), open+1, open+1, "]")
			}
		}
	} else {
		body = removeBlockSequenceEntry(data, seq, vals, indexInValues(vals, mv), j)
		if len(list) == 1 {
			colon := tokenOffset(data, mv.Start) + 1
			body = spliceBytes(body, colon, colon, " []")
		}
	}
	if err := Validate(body, r.path); err != nil {
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: %s failed schema validation: %w", KeyMCPServers, err)
	}
	return r.publish(body)
}

type mcpServerRename struct{ id, name string }

func MCPServerRename(id, name string) any { return mcpServerRename{id: id, name: name} }

func renameMCPServer(r *settingsRewrite, v mcpServerRename) (fsutil.AtomicWriteStep, fserrors.Category, error) {
	data, _, step, cat, err := r.read()
	if err != nil {
		return step, cat, err
	}
	var raw map[string]any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: re-decode for %s: %w", KeyMCPServers, err)
	}
	list, _ := raw[KeyMCPServers].([]any)
	j := slices.IndexFunc(list, func(item any) bool {
		m, _ := item.(map[string]any)
		return m["id"] == v.id
	})
	if j < 0 {
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: no %s entry has id %q", KeyMCPServers, v.id)
	}
	doc, err := parser.ParseBytes(data, parser.ParseComments)
	if err != nil {
		return fsutil.LoadStep, fserrors.IOError, err
	}
	vals, err := rootValues(doc)
	if err != nil {
		return fsutil.LoadStep, "", err
	}
	var seq *ast.SequenceNode
	if mv := findMV(vals, KeyMCPServers); mv != nil {
		seq, _ = mv.Value.(*ast.SequenceNode)
	}
	if seq == nil || len(seq.Values) != len(list) {
		return fsutil.LoadStep, "", errors.New("config.RewriteKey: mcp_servers is not a plain list; rename the entry by hand")
	}
	entry, ok := asYAMLMapping(seq.Values[j])
	if !ok {
		return fsutil.LoadStep, "", errors.New("config.RewriteKey: mcp_servers entry is not a mapping; rename the entry by hand")
	}
	rendered, err := flowYAML(v.name, KeyMCPServers)
	if err != nil {
		return fsutil.LoadStep, "", err
	}
	body, err := setMCPCredentialField(data, entry, "name", rendered)
	if err != nil {
		return fsutil.LoadStep, "", err
	}
	var after map[string]any
	if err := yaml.Unmarshal(body, &after); err != nil {
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: re-decode renamed %s: %w", KeyMCPServers, err)
	}
	list[j].(map[string]any)["name"] = v.name
	if !reflect.DeepEqual(after, raw) {
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: renaming %s entry %q would change more than its name; rename the entry by hand", KeyMCPServers, v.id)
	}
	validate := ValidateProjectSettingsBytes
	if filepath.Base(r.path) == localSettingsName {
		validate = ValidateLocalSettingsBytes
	}
	if _, loaded, err := validate(body, r.path); loaded != LoadOK {
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: mcp_servers edit failed validation: %w", err)
	}
	return r.publish(body)
}

func setMCPCredential(r *settingsRewrite, c MCPCredential) (fsutil.AtomicWriteStep, fserrors.Category, error) {
	if err := ValidateMCPCredential(c); err != nil {
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: %s %w", KeyMCPCredentials, err)
	}
	c.Origin, _ = MCPOrigin(c.Origin)
	fields := yaml.MapSlice{{Key: "origin", Value: c.Origin}, {Key: "token", Value: c.Token}}
	if c.Token == "" {
		fields[1] = yaml.MapItem{Key: "token_env", Value: c.TokenEnv}
	}
	var lines []string
	rendered := map[string]string{}
	for _, f := range fields {
		v, err := flowYAML(f.Value, KeyMCPCredentials)
		if err != nil {
			return fsutil.LoadStep, "", err
		}
		rendered[f.Key.(string)] = v
		lines = append(lines, f.Key.(string)+": "+v)
	}
	flow := "{" + strings.Join(lines, ", ") + "}"

	data, exists, step, cat, err := r.read()
	if err != nil {
		return step, cat, err
	}
	var body []byte
	if !exists || len(bytes.TrimSpace(data)) == 0 {
		var b strings.Builder
		b.WriteString(KeyMCPCredentials + ":\n")
		writeSequenceEntry(&b, lines, 2)
		body = []byte(b.String())
	} else if body, err = spliceMCPCredential(data, c, rendered, lines, flow); err != nil {
		return fsutil.LoadStep, "", err
	}
	raw, loaded, _ := ValidateGlobalSettingsBytes(body, r.path)
	if loaded != LoadOK {
		return fsutil.LoadStep, "", errors.New("config.RewriteKey: mcp_credentials edit failed validation")
	}
	list, _ := raw[KeyMCPCredentials].([]any)
	var matches []MCPCredential
	for _, item := range list {
		m, _ := item.(map[string]any)
		if got := mcpCredentialFrom(m); got.Origin == c.Origin {
			matches = append(matches, got)
		}
	}
	if len(matches) != 1 || matches[0] != c {
		return fsutil.LoadStep, "", errors.New("config.RewriteKey: mcp_credentials edit did not produce the expected entry")
	}
	return r.publish(body)
}

func spliceMCPCredential(data []byte, c MCPCredential, rendered map[string]string, lines []string, flow string) ([]byte, error) {
	entry, found, err := mcpCredentialEntry(data, c.Origin)
	if err != nil {
		return nil, err
	}
	if !found {
		return spliceListEntry(data, KeyMCPCredentials, lines, flow)
	}
	if raw, _ := mcpCredentialFieldValue(entry, "origin"); raw != c.Origin {
		if data, err = setMCPCredentialField(data, entry, "origin", rendered["origin"]); err != nil {
			return nil, err
		}
	}
	key, other := "token", "token_env"
	if c.Token == "" {
		key, other = other, key
	}
	if entry, _, err = mcpCredentialEntry(data, c.Origin); err != nil {
		return nil, err
	}
	if findMV(entry.values, key) == nil {
		if mv := findMV(entry.values, other); mv != nil {
			at := tokenOffset(data, mv.Key.GetToken())
			if at < len(data) && (data[at] == '"' || data[at] == '\'') && bytes.HasPrefix(data[at+1:], []byte(other+string(data[at]))) {
				at++
			}
			if !bytes.HasPrefix(data[at:], []byte(other)) {
				return nil, errors.New("config.RewriteKey: mcp_credentials entry key is not plain or quoted text; change the entry by hand")
			}
			data = spliceBytes(data, at, at+len(other), key)
			if entry, _, err = mcpCredentialEntry(data, c.Origin); err != nil {
				return nil, err
			}
		}
	}
	return setMCPCredentialField(data, entry, key, rendered[key])
}

func setMCPCredentialField(data []byte, m yamlMapping, key, rendered string) ([]byte, error) {
	mv := findMV(m.values, key)
	if mv == nil || m.flow != nil {
		return setMappingScalar(data, m, key, rendered)
	}
	if yamlNodeValue(mv.Value).Type() == ast.LiteralType {
		return replaceBlockScalar(data, mv, rendered), nil
	}
	tok := yamlNodeValue(mv.Value).GetToken()
	if tok == nil || !strings.Contains(strings.TrimSpace(tok.Origin), "\n") {
		return setMappingScalar(data, m, key, rendered)
	}
	raw := strings.TrimSpace(tok.Origin)
	start := tokenOffset(data, tok)
	if !bytes.HasPrefix(data[start:], []byte(raw)) {
		return nil, fmt.Errorf("config.RewriteKey: mcp_credentials %s value could not be located; change the entry by hand", key)
	}
	return spliceBytes(data, start, start+len(raw), rendered), nil
}

func mcpCredentialFieldValue(m yamlMapping, key string) (string, bool) {
	mv := findMV(m.values, key)
	if mv == nil {
		return "", false
	}
	switch v := yamlNodeValue(mv.Value).(type) {
	case *ast.StringNode:
		return v.Value, true
	case *ast.LiteralNode:
		if v.Value != nil {
			return v.Value.Value, true
		}
	}
	return "", false
}

func mcpCredentialEntry(data []byte, origin string) (yamlMapping, bool, error) {
	var raw map[string]any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return yamlMapping{}, false, errors.New("config.RewriteKey: re-decode for mcp_credentials failed")
	}
	list, _ := raw[KeyMCPCredentials].([]any)
	j := slices.IndexFunc(list, func(item any) bool {
		m, _ := item.(map[string]any)
		got, err := MCPOrigin(mcpCredentialFrom(m).Origin)
		return err == nil && got == origin
	})
	if j < 0 {
		return yamlMapping{}, false, nil
	}
	doc, err := parser.ParseBytes(data, parser.ParseComments)
	if err != nil {
		return yamlMapping{}, false, errors.New("config.RewriteKey: parse for mcp_credentials failed")
	}
	vals, err := rootValues(doc)
	if err != nil {
		return yamlMapping{}, false, err
	}
	var seq *ast.SequenceNode
	if mv := findMV(vals, KeyMCPCredentials); mv != nil {
		seq, _ = mv.Value.(*ast.SequenceNode)
	}
	if seq == nil || len(seq.Values) != len(list) {
		return yamlMapping{}, false, errors.New("config.RewriteKey: mcp_credentials is not a plain list; change the entry by hand")
	}
	m, ok := asYAMLMapping(seq.Values[j])
	if !ok || len(m.values) == 0 {
		return yamlMapping{}, false, errors.New("config.RewriteKey: mcp_credentials entry is not a mapping; change the entry by hand")
	}
	return m, true, nil
}

func decodeDomainGrants(data []byte) ([]string, error) {
	var raw map[string]any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("config.RewriteKey: re-decode for domain_grants: %w", err)
	}
	if raw[KeyDomainGrants] == nil {
		return nil, nil
	}
	return parseDomainGrants(raw)
}

func publishDomainGrants(r *settingsRewrite, body []byte, want []string) (fsutil.AtomicWriteStep, fserrors.Category, error) {
	got, err := decodeDomainGrants(body)
	if err != nil {
		return fsutil.LoadStep, "", err
	}
	if !slices.Equal(got, want) {
		return fsutil.LoadStep, "", errors.New("config.RewriteKey: domain_grants edit did not produce the expected list")
	}
	if err := Validate(body, r.path); err != nil {
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: domain_grants edit failed schema validation: %w", err)
	}
	return r.publish(body)
}

func spliceListEntry(data []byte, key string, lines []string, flow string) ([]byte, error) {
	for _, tk := range lexer.Tokenize(string(data)) {
		switch tk.Type {
		case token.AnchorType, token.TagType:
			return nil, fmt.Errorf("config.RewriteKey: %s is not written to a settings file that uses anchors, aliases or tags", key)
		}
	}
	doc, err := parser.ParseBytes(data, parser.ParseComments)
	if err != nil {
		return nil, err
	}
	for _, d := range doc.Docs[min(1, len(doc.Docs)):] {
		if _, comment := d.Body.(*ast.CommentGroupNode); d.Body != nil && !comment {
			return nil, fmt.Errorf("config.RewriteKey: %s is not written to a multi-document settings file", key)
		}
	}
	if len(doc.Docs) > 0 {
		if _, ok := doc.Docs[0].Body.(*ast.CommentGroupNode); ok {
			doc.Docs = nil
		}
	}
	vals, err := rootValues(doc)
	if err != nil {
		return nil, err
	}
	mv := findMV(vals, key)
	if mv == nil {
		var b strings.Builder
		b.WriteString(key + ":\n")
		writeSequenceEntry(&b, lines, 2)
		return insertTopLevelEntry(data, doc, b.String(), key+": ["+flow+"]")
	}
	if mv.Start == nil || mv.Start.Position == nil {
		return nil, fmt.Errorf("config.RewriteKey: %s key has no ':' position", key)
	}
	seq, ok := mv.Value.(*ast.SequenceNode)
	if !ok {
		colon := tokenOffset(data, mv.Start)
		p := colon + 1
		for p < len(data) && (data[p] == ' ' || data[p] == '\t') {
			p++
		}
		q := p
		for q < len(data) && !isFlowSpace(data[q]) && strings.IndexByte(",}#", data[q]) < 0 {
			q++
		}
		if q == p {
			return spliceBytes(data, colon+1, colon+1, " ["+flow+"]"), nil
		}
		return spliceBytes(data, p, q, "["+flow+"]"), nil
	}
	if !seq.IsFlowStyle {
		dashCol := dashColumnFromSource(data, seq)
		if dashCol < 0 {
			return nil, fmt.Errorf("config.RewriteKey: %s block list has no '-' position", key)
		}
		at, needNL := appendInsertionPoint(data, blockEnd(data, vals, indexInValues(vals, mv)))
		var b strings.Builder
		if needNL {
			b.WriteString("\n")
		}
		writeSequenceEntry(&b, lines, dashCol)
		return spliceBytes(data, at, at, b.String()), nil
	}
	if seq.Start == nil || seq.Start.Position == nil || seq.End == nil || seq.End.Position == nil {
		return nil, fmt.Errorf("config.RewriteKey: %s flow list has no '[' or ']' position", key)
	}
	open, closing := tokenOffset(data, seq.Start), tokenOffset(data, seq.End)
	if bytes.ContainsAny(data[open:closing], "\r\n") {
		for _, tk := range lexer.Tokenize(string(data)) {
			if at := tokenOffset(data, tk); tk.Type == token.CommentType && at > open && at < closing {
				return nil, fmt.Errorf("config.RewriteKey: %s is a multi-line flow list with comments inside it", key)
			}
		}
	}
	if len(seq.Values) == 0 {
		return spliceBytes(data, open+1, open+1, flow), nil
	}
	last := seq.Values[len(seq.Values)-1].GetToken()
	if last == nil || last.Position == nil {
		return nil, fmt.Errorf("config.RewriteKey: %s flow entry has no position", key)
	}
	end := flowValueEnd(data, tokenOffset(data, last), closing)
	return spliceBytes(data, end, end, ", "+flow), nil
}

func rewriteMCPOAuth(r *settingsRewrite, serverURL string, set *MCPOAuthSet) (fsutil.AtomicWriteStep, fserrors.Category, error) {
	data, exists, step, cat, err := r.read()
	if err != nil {
		return step, cat, err
	}
	empty := !exists || len(bytes.TrimSpace(data)) == 0
	var old []MCPOAuthSet
	if !empty {
		var raw map[string]any
		if err := yaml.Unmarshal(data, &raw); err != nil {
			return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: re-decode for %s failed", KeyAuthMCPOAuth)
		}
		old = mcpOAuthEntries(raw)
	}
	next := slices.DeleteFunc(slices.Clone(old), func(e MCPOAuthSet) bool { return e.ServerURL == serverURL })
	if set == nil {
		if len(next) == len(old) {
			return "", "", nil
		}
	} else {
		at := slices.IndexFunc(old, func(e MCPOAuthSet) bool { return e.ServerURL == serverURL })
		if at < 0 {
			at = len(next)
		}
		next = slices.Insert(next, at, *set)
	}
	lines, flow, err := mcpOAuthValue(next)
	if err != nil {
		return fsutil.LoadStep, "", err
	}
	var body []byte
	if empty {
		body = []byte(authKey + ":\n  " + authMCPOAuthSub + ":\n" + indentLines(lines, 4))
	} else if body, err = spliceMCPOAuth(data, next, lines, flow); err != nil {
		return fsutil.LoadStep, "", err
	}
	raw, loaded, _ := ValidateGlobalSettingsBytes(body, r.path)
	if loaded != LoadOK {
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: %s edit failed validation", KeyAuthMCPOAuth)
	}
	if !slices.Equal(mcpOAuthEntries(raw), next) {
		return fsutil.LoadStep, "", fmt.Errorf("config.RewriteKey: %s edit did not produce the expected entries", KeyAuthMCPOAuth)
	}
	return r.publish(body)
}

func spliceMCPOAuth(data []byte, next []MCPOAuthSet, lines []string, flow string) ([]byte, error) {
	doc, err := parser.ParseBytes(data, parser.ParseComments)
	if err != nil {
		return nil, errors.New("config.RewriteKey: parse for auth.mcp_oauth failed")
	}
	vals, err := rootValues(doc)
	if err != nil {
		return nil, err
	}
	authMV := findMV(vals, authKey)
	if authMV == nil {
		block := authKey + ":\n  " + authMCPOAuthSub + ":\n" + indentLines(lines, 4)
		return insertTopLevelEntry(data, doc, block, authKey+": {"+authMCPOAuthSub+": "+flow+"}")
	}
	auth, ok := asYAMLMapping(authMV.Value)
	if !ok {
		return nil, fmt.Errorf("config.RewriteKey: auth: value has unsupported shape %T", authMV.Value)
	}
	subMV := findMV(auth.values, authMCPOAuthSub)
	switch {
	case subMV == nil:
		return insertMappingEntry(data, auth, strings.Split(authMCPOAuthSub+":\n"+strings.TrimSuffix(indentLines(lines, 2), "\n"), "\n"), authMCPOAuthSub+": "+flow)
	case len(next) == 0 && len(auth.values) == 1:
		if rootMapping(doc).flow != nil || indexInValues(vals, authMV) < len(vals)-1 {
			return removeTopLevelBlock(data, doc, authMV, vals)
		}
		end := lineEndAfter(data, subtreeEnd(data, authMV))
		out := spliceBytes(data, startOfLine(data, tokenOffset(data, authMV.Key.GetToken())), end, "")
		if len(bytes.TrimSpace(data[end:])) == 0 {
			out = trimToSingleTrailingNewline(out)
		}
		return out, nil
	case len(next) == 0:
		return removeMappingEntry(data, auth, subMV)
	case auth.flow != nil:
		return setMappingScalar(data, auth, authMCPOAuthSub, flow)
	}
	start, _ := blockSubkeyValueRange(data, subMV, auth.values, vals, indexInValues(vals, authMV))
	end := max(start, trimBackToContent(data, lineEndAfter(data, subtreeEnd(data, subMV))))
	subCol := subMV.Key.GetToken().Position.Column - 1
	return spliceBytes(data, start, end, "\n"+strings.TrimSuffix(indentLines(lines, subCol+2), "\n")), nil
}

func mcpOAuthEntries(raw map[string]any) []MCPOAuthSet {
	auth, _ := raw[authKey].(map[string]any)
	list, _ := auth[authMCPOAuthSub].([]any)
	var out []MCPOAuthSet
	for _, item := range list {
		m, _ := item.(map[string]any)
		field := func(k string) string { s, _ := m[k].(string); return s }
		out = append(out, MCPOAuthSet{
			ServerURL: field("server_url"), Issuer: field("issuer"), ClientID: field("client_id"), ClientSecret: field("client_secret"),
			AccessToken: field("access_token"), RefreshToken: field("refresh_token"), ExpiresAt: field("expires_at"), TokenEndpoint: field("token_endpoint"),
		})
	}
	return out
}

func mcpOAuthValue(entries []MCPOAuthSet) (lines []string, flow string, err error) {
	var flows []string
	for _, e := range entries {
		fields := yaml.MapSlice{{Key: "server_url", Value: e.ServerURL}, {Key: "issuer", Value: e.Issuer}, {Key: "client_id", Value: e.ClientID}}
		if e.ClientSecret != "" {
			fields = append(fields, yaml.MapItem{Key: "client_secret", Value: e.ClientSecret})
		}
		fields = append(fields, yaml.MapSlice{{Key: "access_token", Value: e.AccessToken}, {Key: "refresh_token", Value: e.RefreshToken},
			{Key: "expires_at", Value: e.ExpiresAt}, {Key: "token_endpoint", Value: e.TokenEndpoint}}...)
		var entry []string
		for i, f := range fields {
			v, err := flowYAML(f.Value, KeyAuthMCPOAuth)
			if err != nil {
				return nil, "", err
			}
			entry = append(entry, f.Key.(string)+": "+v)
			prefix := "  "
			if i == 0 {
				prefix = "- "
			}
			lines = append(lines, prefix+entry[i])
		}
		flows = append(flows, "{"+strings.Join(entry, ", ")+"}")
	}
	return lines, "[" + strings.Join(flows, ", ") + "]", nil
}

func indentLines(lines []string, n int) string {
	var b strings.Builder
	for _, ln := range lines {
		b.WriteString(strings.Repeat(" ", n))
		b.WriteString(ln)
		b.WriteString("\n")
	}
	return b.String()
}
