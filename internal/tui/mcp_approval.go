package tui

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"codemeld.dev/codemeld/internal/permissions"
)

const mcpApprovalPage = "mcp-approval"

const (
	mcpPlanWarning  = "its tools can run in Plan mode; Plan mode cannot check what they do"
	mcpLastModeHint = "at least one mode must stay ticked"
)

const (
	mcpChoiceApprove = "approve"
	mcpChoiceNotNow  = "not_now"
	mcpChoiceNever   = "never"
)

var mcpModes = [...]struct{ value, label string }{
	{"plan", "Plan"},
	{"build", "Build"},
	{"auto_edits", "Auto edits"},
}

var (
	ErrMCPApprovalBusy    = errors.New("another overlay is already open")
	errMCPApprovalStopped = errors.New("the app is shutting down")
	errTurnDraining       = errors.New("the screen is held while the turn drains")
)

type MCPApprovalRequest struct {
	ProjectRoot  string
	Name         string
	URL          string
	Command      string
	ResolvedPath string
	ResolveErr   string
	Args         []string
	Env          map[string]string
	Modes        []string
	GrantsNote   string
}

type MCPApprovalAnswer struct {
	Choice string
	Modes  []string
}

type mcpModesField struct {
	*tview.Box
	ticked   [len(mcpModes)]bool
	cursor   int
	refused  bool
	onChange func()
}

func newMCPModesField(initial []string, onChange func()) *mcpModesField {
	f := &mcpModesField{Box: tview.NewBox(), onChange: onChange}
	for i, m := range mcpModes {
		f.ticked[i] = slices.Contains(initial, m.value)
	}
	if f.count() == 0 {
		for i, m := range mcpModes {
			f.ticked[i] = m.value == "build"
		}
	}
	return f
}

func (f *mcpModesField) count() int {
	n := 0
	for _, on := range f.ticked {
		if on {
			n++
		}
	}
	return n
}

func (f *mcpModesField) Modes() []string {
	var modes []string
	for i, m := range mcpModes {
		if f.ticked[i] {
			modes = append(modes, m.value)
		}
	}
	return modes
}

func (f *mcpModesField) toggle(row int) {
	f.refused = f.ticked[row] && f.count() == 1
	if !f.refused {
		f.ticked[row] = !f.ticked[row]
	}
	if f.onChange != nil {
		f.onChange()
	}
}

func (f *mcpModesField) setModes(modes []string) {
	for i, m := range mcpModes {
		if slices.Contains(modes, m.value) && !f.ticked[i] {
			f.toggle(i)
		}
	}
	for i, m := range mcpModes {
		if !slices.Contains(modes, m.value) && f.ticked[i] {
			f.toggle(i)
		}
	}
}

func (f *mcpModesField) lines(width int) []string {
	lines := make([]string, 0, len(mcpModes)+2)
	for i, m := range mcpModes {
		mark := multiOpenMark
		if f.ticked[i] {
			mark = multiChosenMark
		}
		lines = append(lines, mark+" "+m.label)
	}
	if f.ticked[0] {
		lines = append(lines, tview.WordWrap(mcpPlanWarning, width)...)
	}
	if f.refused {
		lines = append(lines, tview.WordWrap(mcpLastModeHint, width)...)
	}
	return lines
}

func (f *mcpModesField) height(width int) int { return len(f.lines(width)) }

// Every line is ASCII, so a byte index is a terminal column.
func (f *mcpModesField) Draw(screen tcell.Screen) {
	f.DrawForSubclass(screen, f)
	x, y, width, height := f.GetInnerRect()
	for row, line := range f.lines(width) {
		if row >= height {
			break
		}
		style := tcell.StyleDefault
		if row == f.cursor && f.HasFocus() {
			style = style.Reverse(true)
		}
		for col, r := range line {
			if col >= width {
				break
			}
			screen.SetContent(x+col, y+row, r, nil, style)
		}
	}
}

func (f *mcpModesField) InputHandler() func(*tcell.EventKey, func(tview.Primitive)) {
	return f.WrapInputHandler(func(ev *tcell.EventKey, _ func(tview.Primitive)) {
		switch ev.Key() {
		case tcell.KeyUp:
			f.cursor = max(f.cursor-1, 0)
		case tcell.KeyDown:
			f.cursor = min(f.cursor+1, len(mcpModes)-1)
		case tcell.KeyEnter:
			f.toggle(f.cursor)
		case tcell.KeyRune:
			if ev.Rune() == ' ' {
				f.toggle(f.cursor)
			}
		}
	})
}

func (f *mcpModesField) MouseHandler() func(tview.MouseAction, *tcell.EventMouse, func(tview.Primitive)) (bool, tview.Primitive) {
	return f.WrapMouseHandler(func(action tview.MouseAction, event *tcell.EventMouse, setFocus func(tview.Primitive)) (bool, tview.Primitive) {
		x, y := event.Position()
		if action != tview.MouseLeftClick || !f.InRect(x, y) {
			return false, nil
		}
		_, top, _, _ := f.GetInnerRect()
		if row := y - top; row >= 0 && row < len(mcpModes) {
			f.cursor = row
			f.toggle(row)
		}
		setFocus(f)
		return true, nil
	})
}

type mcpApprovalForm struct {
	app     *App
	text    string
	info    *tview.TextView
	field   *mcpModesField
	approve *tview.Button
	notNow  *tview.Button
	never   *tview.Button
	done    func(MCPApprovalAnswer)
}

type mcpApprovalOverlay struct {
	*tview.Flex
	form *mcpApprovalForm
}

func (o *mcpApprovalOverlay) Draw(screen tcell.Screen) {
	_, _, width, _ := o.GetInnerRect()
	o.ResizeItem(o.form.field, o.form.field.height(width), 0)
	o.Flex.Draw(screen)
}

// Consuming every event inside the rect keeps a click from reaching the panes underneath.
func (o *mcpApprovalOverlay) MouseHandler() func(tview.MouseAction, *tcell.EventMouse, func(tview.Primitive)) (bool, tview.Primitive) {
	return func(action tview.MouseAction, event *tcell.EventMouse, setFocus func(tview.Primitive)) (bool, tview.Primitive) {
		if action == tview.MouseLeftDoubleClick {
			action = tview.MouseLeftClick
		}
		if consumed, capture := o.Flex.MouseHandler()(action, event, setFocus); consumed {
			return consumed, capture
		}
		return o.InRect(event.Position()), nil
	}
}

func mcpShown(value string) string {
	var b strings.Builder
	for _, r := range permissions.SingleLineControlEscape(value) {
		if r == 0x061C || r == 0x200E || r == 0x200F || (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) {
			fmt.Fprintf(&b, "\\u%04X", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func mcpApprovalText(req MCPApprovalRequest) string {
	lines := []string{"Project: " + mcpShown(req.ProjectRoot), "Server: " + mcpShown(req.Name)}
	if req.URL != "" {
		lines = append(lines, "URL: "+mcpShown(req.URL))
	}
	if req.URL == "" || req.Command != "" {
		lines = append(lines, "Command: "+mcpShown(req.Command))
		if req.ResolveErr != "" {
			lines = append(lines, "Resolves to: not found ("+mcpShown(req.ResolveErr)+")")
		} else {
			lines = append(lines, "Resolves to: "+mcpShown(req.ResolvedPath))
		}
		if len(req.Args) == 0 {
			lines = append(lines, "Arguments: none")
		} else {
			lines = append(lines, "Arguments:")
			for _, arg := range req.Args {
				lines = append(lines, "  "+mcpShown(arg))
			}
		}
		if len(req.Env) == 0 {
			lines = append(lines, "Environment: none")
		} else {
			lines = append(lines, "Environment:")
			for _, name := range slices.Sorted(maps.Keys(req.Env)) {
				lines = append(lines, "  "+mcpShown(name)+"="+mcpShown(req.Env[name]))
			}
		}
	}
	if req.GrantsNote != "" {
		lines = append(lines, mcpShown(req.GrantsNote))
	}
	return strings.Join(lines, "\n")
}

func (f *mcpApprovalForm) build(req MCPApprovalRequest) tview.Primitive {
	f.text = mcpApprovalText(req)
	f.info = tview.NewTextView()
	f.info.SetDynamicColors(true)
	f.info.SetWrap(true)
	f.info.SetWordWrap(false)
	f.info.SetScrollable(true)
	f.info.SetText(tview.Escape(f.text))
	f.info.SetInputCapture(f.keys(f.info))

	f.field = newMCPModesField(req.Modes, nil)
	f.field.SetInputCapture(f.keys(f.field))
	f.approve = f.button("Approve", func() {
		f.app.finishMCPApproval(MCPApprovalAnswer{Choice: mcpChoiceApprove, Modes: f.field.Modes()})
	})
	f.notNow = f.button("Not now", func() { f.app.finishMCPApproval(MCPApprovalAnswer{Choice: mcpChoiceNotNow}) })
	f.never = f.button("Never for this project", func() {
		f.app.finishMCPApproval(MCPApprovalAnswer{Choice: mcpChoiceNever})
	})

	body := tview.NewFlex().SetDirection(tview.FlexRow)
	body.AddItem(f.info, 0, 1, false)
	body.AddItem(f.field, len(mcpModes), 0, false)
	for _, b := range []*tview.Button{f.approve, f.notNow, f.never} {
		body.AddItem(tview.NewFlex().AddItem(b, tview.TaggedStringWidth(b.GetLabel())+2, 0, false).AddItem(nil, 0, 1, false), 1, 0, false)
	}
	body.SetBorder(true)
	body.SetTitle(" MCP server approval ")
	return &mcpApprovalOverlay{Flex: body, form: f}
}

func (f *mcpApprovalForm) button(label string, activate func()) *tview.Button {
	b := tview.NewButton(label)
	b.SetActivatedStyle(tcell.StyleDefault.Reverse(true))
	b.SetSelectedFunc(activate)
	b.SetInputCapture(f.keys(b))
	return b
}

func (f *mcpApprovalForm) keys(from tview.Primitive) func(*tcell.EventKey) *tcell.EventKey {
	return func(ev *tcell.EventKey) *tcell.EventKey {
		switch ev.Key() {
		case tcell.KeyTab:
			f.step(from, 1)
		case tcell.KeyBacktab:
			f.step(from, -1)
		case tcell.KeyPgUp, tcell.KeyPgDn:
			if from == tview.Primitive(f.info) {
				return ev
			}
			f.info.InputHandler()(ev, func(tview.Primitive) {})
		default:
			return ev
		}
		return nil
	}
}

func (f *mcpApprovalForm) step(from tview.Primitive, delta int) {
	ring := []tview.Primitive{f.field, f.approve, f.notNow, f.never}
	next := 0
	if i := slices.Index(ring, from); i >= 0 {
		next = (i + delta + len(ring)) % len(ring)
	}
	f.app.app.SetFocus(ring[next])
}

// Must not be called from a tview event-loop callback.
func (a *App) AskMCPApproval(ctx context.Context, req MCPApprovalRequest) (MCPApprovalAnswer, error) {
	if err := ctx.Err(); err != nil {
		return MCPApprovalAnswer{}, err
	}
	resultCh := make(chan MCPApprovalAnswer, 1)
	var form *mcpApprovalForm
	busy := false
	err := a.onEventLoop(ctx, func() {
		switch {
		case ctx.Err() != nil:
		case a.anyOverlayOpen():
			busy = true
		default:
			form = a.openMCPApprovalForm(req, func(ans MCPApprovalAnswer) { resultCh <- ans })
		}
	})
	// Queued behind a mount that may still run; the mount's ctx check and the form identity
	// check together make it remove only the form this call mounted.
	abandon := func() (MCPApprovalAnswer, error) {
		go a.app.QueueUpdateDraw(func() {
			if form != nil && a.mcpApproval == form {
				a.closeMCPApproval()
			}
		})
		return MCPApprovalAnswer{}, ctx.Err()
	}
	switch {
	case errors.Is(err, errMCPApprovalStopped):
		return MCPApprovalAnswer{}, err
	case errors.Is(err, errTurnDraining):
		return MCPApprovalAnswer{}, ErrMCPApprovalBusy
	case err != nil:
		return abandon()
	case busy:
		return MCPApprovalAnswer{}, ErrMCPApprovalBusy
	case form == nil:
		return MCPApprovalAnswer{}, ctx.Err()
	}
	select {
	case ans := <-resultCh:
		return ans, nil
	case <-ctx.Done():
		return abandon()
	case <-a.Done():
		return MCPApprovalAnswer{}, errMCPApprovalStopped
	}
}

// MCPApprovalNotice is NoticeFromBackground for the approval worker: it never mutates the UI
// off the event loop, and it returns once the app shuts down.
func (a *App) MCPApprovalNotice(text string) {
	_ = a.onEventLoop(context.Background(), func() { a.Notice(text) })
}

// onEventLoop always goes through the tview queue, even before Run, so f never races the
// loop starting. tview's QueueUpdate cannot be withdrawn: if the loop ends with f still
// queued, the submitting goroutine stays blocked until the process exits.
func (a *App) onEventLoop(ctx context.Context, f func()) error {
	d := a.currentDrain()
	if d.holdsLoop() {
		return errTurnDraining
	}
	begun := d.begun
	var claimed atomic.Bool
	ran := make(chan struct{})
	go a.app.QueueUpdateDraw(func() {
		if a.stopping.Load() || !claimed.CompareAndSwap(false, true) {
			return
		}
		f()
		close(ran)
	})
	for {
		select {
		case <-ran:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		case <-a.Done():
			return errMCPApprovalStopped
		case <-begun:
			if !d.holdsLoop() {
				begun = nil
				continue
			}
			if claimed.CompareAndSwap(false, true) {
				return errTurnDraining
			}
			<-ran
			return nil
		}
	}
}

// openMCPApprovalForm mounts over any open overlay; callers that must not stack check
// anyOverlayOpen first.
func (a *App) openMCPApprovalForm(req MCPApprovalRequest, done func(MCPApprovalAnswer)) *mcpApprovalForm {
	a.discardActiveDrags()
	form := &mcpApprovalForm{app: a, done: done}
	overlay := form.build(req)
	a.mcpApproval = form
	a.mcpApprovalPrev = a.app.GetFocus()
	a.pages.AddPage(mcpApprovalPage, wrapOverlayPage(overlay), true, true)
	a.mcpApprovalOpen = true
	a.app.SetFocus(form.approve)
	a.mcpApprovalShown.Store(true)
	return form
}

func (a *App) finishMCPApproval(ans MCPApprovalAnswer) {
	if form := a.closeMCPApproval(); form != nil {
		form.done(ans)
	}
}

func (a *App) closeMCPApproval() *mcpApprovalForm {
	form := a.mcpApproval
	if form == nil {
		return nil
	}
	a.mcpApprovalShown.Store(false)
	a.mcpApprovalOpen = false
	a.mcpApproval = nil
	a.closeOverlayPage(mcpApprovalPage, &a.mcpApprovalPrev)
	return form
}

func (a *App) AwaitMCPApprovalForTest(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for !a.mcpApprovalShown.Load() {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(5 * time.Millisecond)
	}
	return true
}

func (a *App) MCPApprovalTextForTest() string {
	var text string
	a.app.QueueUpdate(func() {
		if a.mcpApproval != nil {
			text = a.mcpApproval.text
		}
	})
	return text
}

func (a *App) AnswerMCPApprovalForTest(choice string, modes []string) bool {
	answered := false
	a.app.QueueUpdateDraw(func() {
		form := a.mcpApproval
		if form == nil {
			return
		}
		buttons := map[string]*tview.Button{mcpChoiceApprove: form.approve, mcpChoiceNotNow: form.notNow, mcpChoiceNever: form.never}
		b, ok := buttons[choice]
		if !ok {
			return
		}
		if modes != nil {
			form.field.setModes(modes)
		}
		b.InputHandler()(tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone), func(tview.Primitive) {})
		answered = true
	})
	return answered
}
