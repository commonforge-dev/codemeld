package tui

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"codemeld.dev/codemeld/internal/permissions"
)

// filePickerPage is the Pages name the file-reference picker overlay is mounted under while
// open, removed when it dismisses.
const filePickerPage = "file-picker"

// fileRefLabel is the picker query field's label and the literal token prefix. It mirrors
// the '@' the user typed so the field reads as a continuation of the token being built and
// the inserted/left-literal token begins with it.
const fileRefLabel = "@"

const (
	fileRefIdleGuidance = "type to search project files"
	fileRefSearchingRow = "searching..."
	fileRefFailedRow    = "search failed"
	fileRefNoMatchRow   = "no matches"
	fileRefServerSuffix = "  (MCP server)"
)

type fileRefSearchFunc func(ctx context.Context, query string, emit func(path string)) error

type filePickerSession struct {
	atByte           int
	projectRoot      string
	realRoot         string
	home             string
	query            string
	allServers       []string
	servers          []string
	shown            []string
	list             *wrapList
	searchGeneration uint64
	searchCancel     context.CancelFunc
	search           fileRefSearchFunc
	body             *tview.Flex
	note             *tview.TextView
	noteShown        bool
}

// SetHome installs the bootstrap-resolved home directory the file-reference picker uses to
// locate the global ~/.codemeld/global/codemeldignore file. Production wiring
// (StartTUI) passes BootstrapResult.Home; with none installed the '@' trigger stays inert, so
// App can be constructed in unit tests without bootstrap state. Set once before Run.
func (a *App) SetHome(home string) { a.home = home }

func (a *App) SetMCPServerNames(names func() []string) { a.mcpServerNames = names }

func (a *App) SetMCPRegisteredServerNames(names func() []string) { a.mcpRegistered = names }

func (a *App) openFilePicker(atByte int) {
	if a.anyOverlayOpen() {
		return
	}
	projectRoot := ""
	if a.statusLineState != nil {
		projectRoot = a.statusLineState.ProjectRoot()
	}
	if projectRoot == "" || a.home == "" {
		return // no production sources installed: the trigger is inert
	}
	realRoot, err := filepath.EvalSymlinks(projectRoot)
	if err != nil {
		realRoot = projectRoot
	}
	sess := &filePickerSession{atByte: atByte, projectRoot: projectRoot, realRoot: realRoot, home: a.home}
	if a.mcpServerNames != nil {
		sess.allServers = a.mcpServerNames()
		sess.servers = sess.allServers
	}
	sess.search = a.fileRefSearch(sess)
	overlay, field := a.buildFilePicker(sess)
	a.filePicker = sess
	a.filePickerOpen = true
	a.filePickerPrev = a.app.GetFocus()
	a.pages.AddPage(filePickerPage, wrapOverlayPage(fileRefModal(overlay)), true, true)
	a.app.SetFocus(field)
}

// FilePickerOpen reports whether the file-reference picker overlay is currently mounted. It
// mirrors EffortPickerOpen/ModelPickerOpen as the observable a simulation test reads to prove
// a typed '@' opened (or a paste did not open) the picker; production drives it through the
// change hook and key paths and never polls this.
func (a *App) FilePickerOpen() bool { return a.filePickerOpen }

func (a *App) buildFilePicker(sess *filePickerSession) (tview.Primitive, *tview.InputField) {
	list := newWrapList()
	sess.list = list
	a.renderFileRefPlaceholder(sess, fileRefIdleGuidance)

	field := tview.NewInputField()
	field.SetLabel(fileRefLabel)
	// No accent on the '@' label — inherit the terminal default instead of tview's built-in
	// yellow, consistent with the terminal-default theme.
	field.SetLabelStyle(tcell.StyleDefault.Foreground(tcell.ColorDefault).Background(tcell.ColorDefault))
	field.SetChangedFunc(func(text string) { a.onFileRefQueryChanged(sess, text) })
	field.SetInputCapture(a.filePickerFieldKeys)

	note := tview.NewTextView().SetDynamicColors(true).SetWordWrap(true).SetText(fileRefLinkNote)
	note.SetTextColor(tcell.ColorDefault).SetBackgroundColor(tcell.ColorDefault)
	note.SetMouseCapture(func(action tview.MouseAction, _ *tcell.EventMouse) (tview.MouseAction, *tcell.EventMouse) {
		return action, nil
	})
	body := tview.NewFlex().
		SetDirection(tview.FlexRow).
		AddItem(field, 1, 0, true).
		AddItem(list, 0, 1, false).
		AddItem(note, 0, 0, false)
	body.SetBorder(true)
	body.SetTitle(" reference ")
	body.SetDrawFunc(func(_ tcell.Screen, x, y, width, height int) (int, int, int, int) {
		sess.fitLinkNote(width - 2)
		return x + 1, y + 1, width - 2, height - 2
	})
	sess.body, sess.note = body, note
	return body, field
}

// filePickerFieldKeys is the query field's key handler: ESC dismisses leaving the literal,
// Enter confirms the highlighted candidate, ↑/↓ move the list selection (the field keeps
// focus so typing continues to narrow). Every other key falls through to the field so the
// user can edit the query.
func (a *App) filePickerFieldKeys(ev *tcell.EventKey) *tcell.EventKey {
	switch ev.Key() {
	case tcell.KeyEscape:
		a.dismissFilePicker(true)
		return nil
	case tcell.KeyEnter:
		a.confirmFileRef()
		return nil
	case tcell.KeyUp:
		a.moveFilePickerSelection(-1)
		return nil
	case tcell.KeyDown:
		a.moveFilePickerSelection(1)
		return nil
	}
	return ev
}

// moveFilePickerSelection moves the list cursor by delta, clamped to the current shown range
// (no wraparound), so ↑/↓ in the query field drive the list without moving the field caret.
// It is a no-op when the list is empty.
func (a *App) moveFilePickerSelection(delta int) {
	sess := a.filePicker
	if sess == nil || sess.list == nil || sess.rows() == 0 {
		return
	}
	i := sess.list.GetCurrentItem() + delta
	if i < 0 {
		i = 0
	}
	if i >= sess.rows() {
		i = sess.rows() - 1
	}
	sess.list.SetCurrentItem(i)
}

func (sess *filePickerSession) rows() int { return len(sess.servers) + len(sess.shown) }

func (a *App) onFileRefQueryChanged(sess *filePickerSession, query string) {
	sess.query = query
	q := strings.ToLower(query)
	sess.servers = nil
	for _, name := range sess.allServers {
		if strings.Contains(strings.ToLower(name), q) {
			sess.servers = append(sess.servers, name)
		}
	}
	if query == "" {
		a.invalidateFileRefSearch(sess)
		a.renderFileRefPlaceholder(sess, fileRefIdleGuidance)
		return
	}
	a.renderFileRefPlaceholder(sess, fileRefSearchingRow)
	a.scheduleFileRefSearch(sess, query, func(gen uint64) {
		a.startFileRefSearch(sess, gen, query)
	})
}

func (a *App) renderFileRefPlaceholder(sess *filePickerSession, text string) {
	a.resetFileRefList(sess)
	if text != fileRefNoMatchRow || len(sess.servers) == 0 {
		sess.list.AddItem(text, "", 0, nil)
	}
}

func (a *App) resetFileRefList(sess *filePickerSession) {
	sess.shown = nil
	sess.showLinkNote(false)
	sess.list.Clear()
	for _, name := range sess.servers {
		sess.list.AddItem(name+fileRefServerSuffix, "", 0, nil)
	}
}

func (a *App) startFileRefSearch(sess *filePickerSession, gen uint64, query string) {
	ctx, cancel := context.WithCancel(context.Background())
	sess.searchCancel = cancel
	search := sess.search
	go func() {
		defer cancel()
		err := search(ctx, query, func(path string) {
			a.streamUpdate(func() { a.applyFileRefSearchRow(sess, gen, path) })
		})
		a.streamUpdate(func() { a.applyFileRefSearchFinal(sess, gen, err) })
	}()
}

func (a *App) applyFileRefSearchRow(sess *filePickerSession, gen uint64, path string) {
	if !a.ownsFileRefSearch(sess, gen) {
		return
	}
	if len(sess.shown) >= fileRefSearchLimit {
		return
	}
	if len(sess.shown) == 0 {
		a.resetFileRefList(sess)
	}
	sess.shown = append(sess.shown, path)
	label := fileRefRowLabel(path)
	if sess.isFileRefLink(path) {
		sess.list.AddItem("[teal]"+label+"[-]", "", 0, nil)
		sess.showLinkNote(true)
		return
	}
	sess.list.AddItem(label, "", 0, nil)
}

// Shows every character forcedBreaks would delete, so the list cannot join a name into live markup.
var visibleBreaks = strings.NewReplacer("\n", `\n`, "\v", `\v`, "\f", `\f`, "\r", `\r`, "\u0085", `\u0085`, "\u2028", `\u2028`, "\u2029", `\u2029`)

func fileRefRowLabel(path string) string { return escapeTags(visibleBreaks.Replace(path)) }

func (a *App) applyFileRefSearchFinal(sess *filePickerSession, gen uint64, err error) {
	if !a.ownsFileRefSearch(sess, gen) {
		return
	}
	sess.searchCancel = nil
	switch {
	case errors.Is(err, context.Canceled):
		return
	case err != nil:
		a.Notice(err.Error())
		if len(sess.shown) == 0 {
			a.renderFileRefPlaceholder(sess, fileRefFailedRow)
		}
	case len(sess.shown) == 0:
		a.renderFileRefPlaceholder(sess, fileRefNoMatchRow)
	}
}

// confirmFileRef handles Enter: a non-image candidate is inserted as the plain
// '@'+path token (a directory keeps its trailing '/') exactly as before (Step 4) — the
// agent resolves it with its read-only tools, nothing is attached. A candidate that is
// a supported image instead becomes a pending image attachment: its '@'-token
// is removed from the buffer (its bytes are never inlined as text) and the resolved
// data-URI attachment is added, with a one-line notice naming the attached file. A
// candidate whose extension looks like an image but whose bytes are not one falls back
// to the plain-text insertion; any other resolution failure (oversize, excluded,
// unreadable) drops the token and shows a friendly notice without attaching. With no
// candidate (an empty or no-match list) it dismisses leaving the typed '@'+query literal.
func (a *App) confirmFileRef() {
	sess := a.filePicker
	if sess == nil {
		return
	}
	idx := sess.list.GetCurrentItem()
	if idx < 0 || idx >= sess.rows() {
		a.dismissFilePicker(true)
		return
	}
	server := idx < len(sess.servers)
	var path, abs string
	blockedImage := false
	if server {
		path = sess.servers[idx]
	} else {
		row := sess.shown[idx-len(sess.servers)]
		path = sess.fileRefToken(row)
		abs = sess.fileRefAbs(row)
		_, blockedImage = a.fileRefBlocked.Current().Blocking(abs)
		if real, err := filepath.EvalSymlinks(abs); err == nil {
			abs = real
		}
		blockedImage = blockedImage && isImageExtension(path)
	}
	atByte := sess.atByte
	projectRoot := a.refProjectRoot()
	a.dismissFilePicker(false)
	text := a.input.GetText()
	if atByte < 0 || atByte >= len(text) {
		return
	}
	end := fileRefTokenEnd(text, atByte)
	if blockedImage {
		a.input.Replace(atByte, end, "")
		a.Notice(imageAttachErrorNotice(path, errors.New("path is blocked")))
		return
	}
	if !server && isImageExtension(path) && projectRoot != "" && a.home != "" {
		// Read the file the blocked check saw; the token is user syntax ("~" expands to home).
		att, err := resolveImageAttachment(projectRoot, a.home, abs)
		att.path = path
		switch {
		case err == nil:
			// Replace the '@token' with a removable "[<basename>]" image token (its image bytes
			// are never inlined): drop the '@token' first, then addAttachment inserts the token at
			// that caret and pins the attachment to it, so backspacing the token drops the image.
			a.input.Replace(atByte, end, "")
			a.input.addAttachment(att, filepath.Base(att.path))
			a.Notice(attachedImageNotice(att))
			return
		case errors.Is(err, errNotAnImage):
			// Looked like an image by extension but the bytes are not: inline as plain text.
		default:
			a.input.Replace(atByte, end, "") // drop the token; nothing is attached
			a.Notice(imageAttachErrorNotice(path, err))
			return
		}
	}
	a.input.Replace(atByte, end, fileRefLabel+path)
}

// attachedImageNotice is the one-line confirmation shown when a referenced image is
// added as a pending attachment, so the attachment is visible before submit.
func attachedImageNotice(att imageAttachment) string {
	return fmt.Sprintf("attached image: %s (%s)", att.displayName(), humanBytes(att.sizeBytes))
}

// dismissFilePicker closes the picker overlay and restores focus to whatever held it when the
// picker opened (the input area in production). When leaveLiteral is true (ESC, or Enter with
// no selectable candidate) it splices the typed query into the prompt buffer right after the
// triggering '@', so the '@'+query text is left literal (Step 4) — the '@' itself is never
// consumed. When false the caller (confirmFileRef) performs the token replacement. It is
// idempotent.
func (a *App) dismissFilePicker(leaveLiteral bool) {
	if !a.filePickerOpen {
		return
	}
	sess := a.filePicker
	a.invalidateFileRefSearch(sess)
	a.filePickerOpen = false
	a.closeOverlayPage(filePickerPage, &a.filePickerPrev)
	a.filePicker = nil
	if leaveLiteral && sess != nil && sess.query != "" {
		text := a.input.GetText()
		insertAt := sess.atByte + len(fileRefLabel) // right after the '@'
		if insertAt <= len(text) {
			a.input.Replace(insertAt, insertAt, sess.query)
		}
	}
}

const fileRefSearchLimit = 50

func searchFileRefs(ctx context.Context, projectRoot, home string, blocked *permissions.BlockedPaths, query string, emit func(path string)) error {
	q := strings.ToLower(query)
	var matches []string
	err := walkFileRefPaths(ctx, projectRoot, home, blocked, func(path string) error {
		if matchesFileRefQuery(path, q) {
			matches = append(matches, path)
		}
		return nil
	})
	if errors.Is(err, context.Canceled) {
		return err
	}
	rankFileRefMatches(matches, q)
	for _, path := range matches[:min(len(matches), fileRefSearchLimit)] {
		emit(path)
	}
	return err
}

func rankFileRefMatches(paths []string, loweredQuery string) {
	type ranked struct {
		path        string
		rank, depth int
	}
	rs := make([]ranked, len(paths))
	for i, path := range paths {
		p := strings.ToLower(path)
		trimmed := strings.TrimSuffix(p, "/")
		r := ranked{path: path, rank: 3, depth: strings.Count(trimmed, "/")}
		switch {
		case p == loweredQuery || p == loweredQuery+"/":
			r.rank = 0
		case strings.HasPrefix(p, loweredQuery):
			r.rank = 1
		case strings.HasPrefix(p[strings.LastIndex(trimmed, "/")+1:], loweredQuery):
			r.rank = 2
		}
		rs[i] = r
	}
	slices.SortStableFunc(rs, func(a, b ranked) int {
		return cmp.Or(cmp.Compare(a.rank, b.rank), cmp.Compare(a.depth, b.depth))
	})
	for i, r := range rs {
		paths[i] = r.path
	}
}

const (
	fileRefDebounceFirstRune = 400 * time.Millisecond
	fileRefDebounceMoreRunes = 250 * time.Millisecond
)

func fileRefDebounceDelay(query string) (time.Duration, bool) {
	switch utf8.RuneCountInString(query) {
	case 0:
		return 0, false
	case 1:
		return fileRefDebounceFirstRune, true
	default:
		return fileRefDebounceMoreRunes, true
	}
}

func (a *App) invalidateFileRefSearch(sess *filePickerSession) {
	if sess == nil {
		return
	}
	sess.searchGeneration++
	cancel := sess.searchCancel
	sess.searchCancel = nil
	if cancel != nil {
		cancel()
	}
}

func (a *App) ownsFileRefSearch(sess *filePickerSession, gen uint64) bool {
	return sess != nil && a.filePicker == sess && sess.searchGeneration == gen
}

func (a *App) scheduleFileRefSearch(sess *filePickerSession, query string, start func(gen uint64)) bool {
	if sess == nil {
		return false
	}
	delay, ok := fileRefDebounceDelay(query)
	if !ok {
		return false
	}
	a.invalidateFileRefSearch(sess)
	gen := sess.searchGeneration
	a.afterFunc(delay, func() {
		a.streamUpdate(func() {
			if !a.ownsFileRefSearch(sess, gen) {
				return
			}
			if start != nil {
				start(gen)
			}
		})
	})
	return true
}

func matchesFileRefQuery(path, loweredQuery string) bool {
	if loweredQuery == "" {
		return true
	}
	return strings.Contains(strings.ToLower(path), loweredQuery)
}
