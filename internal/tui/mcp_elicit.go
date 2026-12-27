package tui

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"codemeld.dev/codemeld/internal/fserrors"
)

const mcpElicitPage = "mcp-elicit"

const (
	mcpElicitAccept  = "accept"
	mcpElicitDecline = "decline"
	mcpElicitCancel  = "cancel"
)

var ErrMCPElicitBusy = errors.New("another overlay is already open")

type MCPElicitRequest struct {
	Server  string
	Message string
	Mode    string
	URL     string
	Fields  []MCPElicitField
}

type MCPElicitField struct {
	Name        string
	Title       string
	Description string
	Kind        string
	Format      string
	Options     []MCPElicitOption
	Default     any
	Min         *float64
	Max         *float64
	MinLength   *int
	MaxLength   *int
	MinItems    *int
	MaxItems    *int
	Required    bool
}

type MCPElicitOption struct {
	Value string
	Title string
}

type MCPElicitAnswer struct {
	Action string
	Values map[string]any
}

type mcpElicitText struct {
	view *tview.TextView
	text string
}

type mcpElicitForm struct {
	app     *App
	text    string
	url     string
	header  *tview.TextView
	form    *tview.Form
	errLine *tview.TextView
	fields  []MCPElicitField
	widgets []tview.FormItem
	texts   []mcpElicitText
	buttons []*mcpElicitButton
	done    func(MCPElicitAnswer)
}

// tview.Form lays its own buttons on one row that never wraps, so each button is a one-row form item instead.
type mcpElicitButton struct{ *tview.Button }

func (b *mcpElicitButton) GetLabel() string { return "" }
func (b *mcpElicitButton) SetFormAttributes(int, tcell.Color, tcell.Color, tcell.Color, tcell.Color) tview.FormItem {
	return b
}
func (b *mcpElicitButton) GetFieldWidth() int  { return 0 }
func (b *mcpElicitButton) GetFieldHeight() int { return 1 }
func (b *mcpElicitButton) SetFinishedFunc(handler func(tcell.Key)) tview.FormItem {
	b.SetExitFunc(handler)
	return b
}
func (b *mcpElicitButton) SetDisabled(disabled bool) tview.FormItem {
	b.Button.SetDisabled(disabled)
	return b
}
func (b *mcpElicitButton) SetRect(x, y, width, height int) {
	b.Button.SetRect(x, y, min(width, tview.TaggedStringWidth(b.Button.GetLabel())+4), height)
}

type mcpElicitOverlay struct {
	*tview.Flex
	f *mcpElicitForm
}

func (o *mcpElicitOverlay) Draw(screen tcell.Screen) {
	_, _, width, height := o.GetInnerRect()
	avail := max(height-1, 0)
	header := len(tview.WordWrap(o.f.header.GetText(false), width))
	limit := avail - min(header, avail/2)
	rows := o.f.form.GetFormItemCount() - len(o.f.texts)
	for _, d := range o.f.texts {
		h := max(len(tview.WordWrap(d.text, width-1)), 1)
		d.view.SetSize(h, 0)
		rows += h
	}
	for _, w := range o.f.widgets {
		switch w := w.(type) {
		case *mcpElicitMulti:
			rows += w.GetFieldHeight() - 1
		case *mcpElicitEditor:
			w.layout(width-1, min(mcpElicitEditorRows, limit))
			rows += w.GetFieldHeight() - 1
		}
	}
	o.ResizeItem(mcpAddClippedForm{o.f.form}, min(rows, limit), 0)
	o.Flex.Draw(screen)
}

// Consuming every event inside the rect keeps a click from reaching the panes underneath.
func (o *mcpElicitOverlay) MouseHandler() func(tview.MouseAction, *tcell.EventMouse, func(tview.Primitive)) (bool, tview.Primitive) {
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

func mcpElicitShown(s string) string { return escapeTags(fserrors.CollapseControls(s)) }

func mcpElicitLabel(f MCPElicitField) string {
	if f.Title != "" {
		return f.Title
	}
	return f.Name
}

func mcpElicitDefault(f MCPElicitField) string {
	switch d := f.Default.(type) {
	case nil:
		return ""
	case float64:
		if f.Kind == "integer" {
			return strconv.FormatFloat(d, 'f', -1, 64)
		}
	}
	return fmt.Sprint(f.Default)
}

func (f *mcpElicitForm) build(req MCPElicitRequest) tview.Primitive {
	f.fields = req.Fields
	f.text = "Server " + fserrors.CollapseControls(req.Server) + " asks:\n" + fserrors.CollapseControls(req.Message)
	header := "Server " + mcpElicitShown(req.Server) + " asks:\n" + mcpElicitShown(req.Message)
	if req.Mode == "url" {
		f.url = req.URL
		host := ""
		if u, err := url.Parse(req.URL); err == nil {
			host = u.Host
		}
		hint := "Click the link (Ctrl+click or Ctrl+Shift+click in most terminals) or press c to copy it, then open it in a browser and choose Done when you have finished."
		f.text = "Server " + fserrors.CollapseControls(req.Server) + " asks you to open a link:\n" + fserrors.CollapseControls(req.Message) +
			"\nSite: " + fserrors.CollapseControls(host) + "\n\n" + fserrors.CollapseControls(req.URL) + "\n\n" + hint
		// The link tag ends its own line so every wrapped URL row starts from tview's cached parser state and shares one link id.
		header = "Server " + mcpElicitShown(req.Server) + " asks you to open a link:\n" + mcpElicitShown(req.Message) +
			"\nSite: " + mcpElicitShown(host) +
			"\n[:::" + strings.ReplaceAll(fserrors.CollapseControls(req.URL), "]", "%5D") + "]\n" + mcpElicitShown(req.URL) + "[:::-]\n\n" + hint
	}
	f.header = tview.NewTextView().SetDynamicColors(true).SetWordWrap(true).SetText(header)

	f.form = tview.NewForm()
	f.form.SetBorderPadding(0, 0, 0, 0)
	f.form.SetItemPadding(0)
	f.form.SetLabelColor(tcell.ColorDefault)
	f.form.SetFieldTextColor(tcell.ColorDefault)
	f.form.SetFieldBackgroundColor(tcell.ColorDefault)
	for _, field := range req.Fields {
		label := mcpElicitShown(mcpElicitLabel(field))
		if field.Required {
			label += " *"
		}
		f.addText(label)
		w := f.widget(field)
		f.widgets = append(f.widgets, w)
		f.form.AddFormItem(w)
		if field.Description != "" {
			f.addText(mcpElicitShown(field.Description))
		}
	}
	if req.Mode == "url" {
		f.addButton("Done", func() { f.app.finishMCPElicit(MCPElicitAnswer{Action: mcpElicitAccept}) })
	} else {
		f.addButton("Accept", f.accept)
	}
	f.addButton("Decline", func() { f.app.finishMCPElicit(MCPElicitAnswer{Action: mcpElicitDecline}) })
	f.addButton("Cancel", func() { f.app.finishMCPElicit(MCPElicitAnswer{Action: mcpElicitCancel}) })
	f.errLine = tview.NewTextView().SetDynamicColors(true)
	f.form.SetInputCapture(f.handleKey)
	f.form.SetMouseCapture(func(action tview.MouseAction, ev *tcell.EventMouse) (tview.MouseAction, *tcell.EventMouse) {
		if !f.form.InRect(ev.Position()) {
			return action, nil
		}
		return action, ev
	})

	body := tview.NewFlex().SetDirection(tview.FlexRow)
	body.AddItem(f.header, 0, 1, false)
	body.AddItem(mcpAddClippedForm{f.form}, 0, 0, true)
	body.AddItem(f.errLine, 1, 0, false)
	body.SetBorder(true)
	body.SetTitle(" " + mcpElicitShown(req.Server) + " ")
	return &mcpElicitOverlay{Flex: body, f: f}
}

func (f *mcpElicitForm) addText(text string) {
	view := tview.NewTextView().SetDynamicColors(true).SetWordWrap(true).SetScrollable(false).SetText(text)
	f.texts = append(f.texts, mcpElicitText{view: view, text: text})
	f.form.AddFormItem(view)
}

func (f *mcpElicitForm) addButton(label string, selected func()) {
	b := &mcpElicitButton{tview.NewButton(label).SetSelectedFunc(selected).
		SetStyle(tcell.StyleDefault.Foreground(tcell.ColorDefault).Background(tcell.ColorDefault)).
		SetActivatedStyle(tcell.StyleDefault.Reverse(true))}
	f.buttons = append(f.buttons, b)
	f.form.AddFormItem(b)
}

func (f *mcpElicitForm) handleKey(ev *tcell.EventKey) *tcell.EventKey {
	if f.url == "" || ev.Key() != tcell.KeyRune || ev.Rune() != 'c' {
		return f.scrollHeader(ev)
	}
	if err := f.app.input.copyToClipboard(f.url); err != nil {
		f.app.Notice(copyFailedNoticePrefix + err.Error())
	} else {
		f.app.copyNotice("Link copied")
	}
	return nil
}

func (f *mcpElicitForm) scrollHeader(ev *tcell.EventKey) *tcell.EventKey {
	if ev.Key() != tcell.KeyPgUp && ev.Key() != tcell.KeyPgDn {
		return ev
	}
	f.header.InputHandler()(ev, func(tview.Primitive) {})
	return nil
}

func (f *mcpElicitForm) restoreFocus() {
	if !f.form.HasFocus() {
		f.app.app.SetFocus(f.form)
	}
}

func (f *mcpElicitForm) widget(field MCPElicitField) tview.FormItem {
	switch field.Kind {
	case "boolean":
		checked, _ := field.Default.(bool)
		return tview.NewCheckbox().SetChecked(checked).
			SetUncheckedString(escapeTags(multiOpenMark)).SetCheckedString(escapeTags(multiChosenMark)).
			SetActivatedStyle(tcell.StyleDefault.Reverse(true))
	case "enum":
		titles := make([]string, len(field.Options))
		current := -1
		for i, opt := range field.Options {
			titles[i] = mcpElicitShown(opt.Value)
			if opt.Title != "" {
				titles[i] = mcpElicitShown(opt.Title)
			}
			if field.Default != nil && opt.Value == mcpElicitDefault(field) {
				current = i
			}
		}
		return newDropDown(f.app.app, "", titles, current, nil)
	case "multiselect":
		return newMCPElicitMulti(field)
	case "string":
		return newMCPElicitEditor(mcpElicitDefault(field))
	default:
		return tview.NewInputField().SetText(mcpElicitDefault(field))
	}
}

func (f *mcpElicitForm) accept() {
	values := map[string]any{}
	for i, field := range f.fields {
		v, problem := mcpElicitValue(field, f.widgets[i])
		if problem != "" {
			f.errLine.SetText(mcpElicitShown(mcpElicitLabel(field) + " " + problem))
			return
		}
		if v != nil {
			values[field.Name] = v
		}
	}
	f.app.finishMCPElicit(MCPElicitAnswer{Action: mcpElicitAccept, Values: values})
}

func mcpElicitValue(field MCPElicitField, w tview.FormItem) (any, string) {
	var text string
	chosen := false
	switch w := w.(type) {
	case *tview.Checkbox:
		return w.IsChecked(), ""
	case *tview.DropDown:
		if i, _ := w.GetCurrentOption(); i >= 0 {
			text, chosen = field.Options[i].Value, true
		}
	case *mcpElicitMulti:
		if values := w.values(); len(values) > 0 {
			return mcpElicitItems(field, values)
		}
	case interface{ GetText() string }:
		text = w.GetText()
		chosen = text != ""
	}
	if !chosen {
		if field.Required {
			return nil, "is required"
		}
		return nil, ""
	}
	switch field.Kind {
	case "integer":
		n, err := strconv.ParseInt(text, 10, 64)
		if err != nil {
			return nil, "must be a whole number"
		}
		return n, mcpElicitRange(field, new(big.Float).SetInt64(n))
	case "number":
		n, err := strconv.ParseFloat(text, 64)
		if err != nil || math.IsNaN(n) || math.IsInf(n, 0) {
			return nil, "must be a number"
		}
		return n, mcpElicitRange(field, big.NewFloat(n))
	}
	if n := utf8.RuneCountInString(text); field.MinLength != nil && n < *field.MinLength {
		return nil, fmt.Sprintf("must be at least %d characters", *field.MinLength)
	} else if field.MaxLength != nil && n > *field.MaxLength {
		return nil, fmt.Sprintf("must be at most %d characters", *field.MaxLength)
	}
	return text, mcpElicitFormat(field.Format, text)
}

func mcpElicitRange(field MCPElicitField, n *big.Float) string {
	if field.Min != nil && n.Cmp(big.NewFloat(*field.Min)) < 0 {
		return "must be at least " + strconv.FormatFloat(*field.Min, 'g', -1, 64)
	}
	if field.Max != nil && n.Cmp(big.NewFloat(*field.Max)) > 0 {
		return "must be at most " + strconv.FormatFloat(*field.Max, 'g', -1, 64)
	}
	return ""
}

func mcpElicitFormat(format, text string) string {
	switch format {
	case "email":
		local, domain, ok := strings.Cut(text, "@")
		if !ok || local == "" || domain == "" || strings.Contains(domain, "@") {
			return "must be an email address"
		}
	case "uri":
		if u, err := url.Parse(text); err != nil || u.Scheme == "" {
			return "must be a URI with a scheme"
		}
	case "date":
		if _, err := time.Parse(time.DateOnly, text); err != nil {
			return "must be a date (YYYY-MM-DD)"
		}
	case "date-time":
		if _, err := time.Parse(time.RFC3339, text); err != nil {
			return "must be a date and time (RFC 3339)"
		}
	}
	return ""
}

// Must not be called from a tview event-loop callback.
func (a *App) AskMCPElicitation(ctx context.Context, req MCPElicitRequest) (MCPElicitAnswer, error) {
	if err := ctx.Err(); err != nil {
		return MCPElicitAnswer{}, err
	}
	resultCh := make(chan MCPElicitAnswer, 1)
	var form *mcpElicitForm
	busy := false
	err := a.onEventLoop(ctx, func() {
		switch {
		case ctx.Err() != nil:
		case a.anyOverlayOpen():
			busy = true
		default:
			form = a.openMCPElicitForm(req, func(ans MCPElicitAnswer) { resultCh <- ans })
		}
	})
	abandon := func() (MCPElicitAnswer, error) {
		go a.app.QueueUpdateDraw(func() {
			if form != nil && a.mcpElicit == form {
				a.closeMCPElicit()
			}
		})
		return MCPElicitAnswer{}, ctx.Err()
	}
	switch {
	case errors.Is(err, errMCPApprovalStopped):
		return MCPElicitAnswer{}, err
	case errors.Is(err, errTurnDraining):
		return MCPElicitAnswer{}, ErrMCPElicitBusy
	case err != nil:
		return abandon()
	case busy:
		return MCPElicitAnswer{}, ErrMCPElicitBusy
	case form == nil:
		return MCPElicitAnswer{}, ctx.Err()
	}
	select {
	case ans := <-resultCh:
		return ans, nil
	case <-ctx.Done():
		return abandon()
	case <-a.Done():
		return MCPElicitAnswer{}, errMCPApprovalStopped
	}
}

func (a *App) openMCPElicitForm(req MCPElicitRequest, done func(MCPElicitAnswer)) *mcpElicitForm {
	a.discardActiveDrags()
	form := &mcpElicitForm{app: a, done: done}
	overlay := form.build(req)
	a.mcpElicit = form
	a.mcpElicitPrev = a.app.GetFocus()
	a.pages.AddPage(mcpElicitPage, wrapOverlayPage(overlay), true, true)
	a.mcpElicitOpen = true
	a.app.SetFocus(form.form)
	a.mcpElicitShown.Store(true)
	return form
}

func (a *App) finishMCPElicit(ans MCPElicitAnswer) {
	if form := a.closeMCPElicit(); form != nil {
		form.done(ans)
	}
}

func (a *App) closeMCPElicit() *mcpElicitForm {
	form := a.mcpElicit
	if form == nil {
		return nil
	}
	a.mcpElicitShown.Store(false)
	a.mcpElicitOpen = false
	a.mcpElicit = nil
	a.closeOverlayPage(mcpElicitPage, &a.mcpElicitPrev)
	return form
}

func (a *App) AwaitMCPElicitForTest(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for !a.mcpElicitShown.Load() {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(5 * time.Millisecond)
	}
	return true
}

func (a *App) MCPElicitTextForTest() string {
	var text string
	a.app.QueueUpdate(func() {
		if f := a.mcpElicit; f != nil {
			text = f.text
			if e := f.errLine.GetText(true); e != "" {
				text += "\n" + e
			}
		}
	})
	return text
}

func (a *App) SetMCPElicitFieldForTest(name, value string) bool {
	set := false
	a.app.QueueUpdateDraw(func() {
		f := a.mcpElicit
		if f == nil {
			return
		}
		for i, field := range f.fields {
			if field.Name != name {
				continue
			}
			switch w := f.widgets[i].(type) {
			case *tview.Checkbox:
				w.SetChecked(value == "true")
			case *tview.DropDown:
				for j, opt := range field.Options {
					if opt.Value == value {
						w.SetCurrentOption(j)
					}
				}
			case *mcpElicitEditor:
				w.Replace(0, w.GetTextLength(), value)
				w.move(len(value), len(value), -1)
			case *tview.InputField:
				w.SetText(value)
			}
			set = true
		}
	})
	return set
}

func (a *App) PressMCPElicitButtonForTest(label string) bool {
	pressed := false
	a.app.QueueUpdateDraw(func() {
		f := a.mcpElicit
		if f == nil {
			return
		}
		for _, b := range f.buttons {
			if b.Button.GetLabel() == label {
				b.InputHandler()(tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone), func(tview.Primitive) {})
				pressed = true
			}
		}
	})
	return pressed
}
