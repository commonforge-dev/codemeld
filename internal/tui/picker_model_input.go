package tui

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/gdamore/tcell/v2"
)

// onModelFilterChanged re-ranks and rebuilds the visible table from the new filter
// query, narrowing the provider×model rows live as the user types. Focus stays
// on the filter field throughout.
func (a *App) onModelFilterChanged(query string) {
	sess := a.modelPicker
	if sess == nil {
		return
	}
	sess.query = query
	firstModelRow := sess.repopulateTable()
	if firstModelRow < 0 {
		firstModelRow = sess.firstVisibleRow()
	}
	if firstModelRow >= 0 {
		sess.table.Select(firstModelRow, 0)
		// Recompute explicitly rather than relying on the selection-changed func: when
		// the new first row reuses the prior selection's coordinates tview may not fire
		// it, which would leave stale supported/effort from the old highlighted model.
		a.refreshHighlightedModel(sess.dataIndex(firstModelRow))
		return
	}
	// Empty filtered set: no headers/model rows, no stale effort, and the inline
	// control shows the empty-set dash. Enter/←/→ become no-ops (they all guard on a
	// selectable highlight / a >1 supported set), and normal state returns as soon as
	// the query matches again and a model row is selected above.
	sess.supported = nil
	sess.effort = ""
	a.renderModelEffort()
}

func filterModelRows(rows []ProviderModel, query string) []int {
	if query == "" {
		return sortedRowOrder(rows)
	}
	terms := strings.Fields(query)
	if len(terms) == 0 {
		return sortedRowOrder(rows)
	}
	type group struct{ prefix, other []int }
	groups := map[string]*group{}
	var providerOrder []string
	for _, i := range sortedRowOrder(rows) {
		r := rows[i]
		if !modelRowMatchesTerms(terms, r) {
			continue
		}
		g, ok := groups[r.Provider]
		if !ok {
			g = &group{}
			groups[r.Provider] = g
			providerOrder = append(providerOrder, r.Provider)
		}
		if strings.HasPrefix(strings.ToLower(r.ModelID), strings.ToLower(terms[0])) {
			g.prefix = append(g.prefix, i)
		} else {
			g.other = append(g.other, i)
		}
	}
	out := make([]int, 0, len(rows))
	for _, p := range providerOrder {
		g := groups[p]
		out = append(out, g.prefix...)
		out = append(out, g.other...)
	}
	return out
}

// modelRowMatchesTerms reports whether every term occurs contiguously
// (case-insensitive) in at least one of the row's searchable fields: model ID,
// stable provider ID, or provider display label. Different terms may match
// different fields. Callers pass strings.Fields output, so terms are non-empty;
// an empty list vacuously matches and is filtered out before this is reached.
func modelRowMatchesTerms(terms []string, r ProviderModel) bool {
	fields := []string{
		strings.ToLower(r.ModelID),
		strings.ToLower(r.Provider),
		strings.ToLower(providerHeaderLabel(r)),
	}
	for _, t := range terms {
		matched := false
		for _, f := range fields {
			if strings.Contains(f, strings.ToLower(t)) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func favoriteAliasLabel(r ProviderModel) string {
	return providerHeaderLabel(r) + " · " + r.ModelID
}

func favoriteAliasOrder(rows []ProviderModel, favorites []ModelFavorite, query string) []int {
	if len(favorites) == 0 {
		return nil
	}
	terms := strings.Fields(query)
	seen := map[int]bool{}
	var out []int
	for _, f := range favorites {
		i := modelRowIndex(rows, f.Provider, f.ModelID)
		if i < 0 || seen[i] {
			continue
		}
		if len(terms) > 0 && !modelRowMatchesTerms(terms, rows[i]) {
			continue
		}
		seen[i] = true
		out = append(out, i)
	}
	slices.SortFunc(out, func(x, y int) int { return compareFavoriteRows(rows[x], rows[y]) })
	return out
}

func compareProviderRows(a, b ProviderModel) int {
	la, lb := providerHeaderLabel(a), providerHeaderLabel(b)
	return cmp.Or(
		strings.Compare(strings.ToLower(la), strings.ToLower(lb)),
		strings.Compare(la, lb),
		strings.Compare(a.Provider, b.Provider),
	)
}

func compareFavoriteRows(a, b ProviderModel) int {
	return cmp.Or(
		compareProviderRows(a, b),
		strings.Compare(strings.ToLower(a.ModelID), strings.ToLower(b.ModelID)),
		strings.Compare(a.ModelID, b.ModelID),
	)
}

func (a *App) currentFavorites() []ModelFavorite {
	if a.modelPickerDeps.Favorites == nil {
		return nil
	}
	return a.modelPickerDeps.Favorites()
}

func (a *App) toggleHighlightedFavorite() {
	sess := a.modelPicker
	if sess == nil || sess.table == nil || a.modelPickerDeps.ToggleFavorite == nil {
		return
	}
	row, _ := sess.table.GetSelection()
	di := sess.dataIndex(row)
	if di < 0 {
		return
	}
	r := sess.rows[di]
	prefer := []modelRowKey{sess.keyAt(row)}
	if sess.aliasRows[row] {
		for _, adj := range []int{row - 1, row + 1} {
			if sess.dataIndex(adj) >= 0 && sess.aliasRows[adj] {
				prefer = append(prefer, sess.keyAt(adj))
			}
		}
	}
	favorites, err := a.modelPickerDeps.ToggleFavorite(r.Provider, r.ModelID)
	if err != nil {
		a.Notice(err.Error())
		return
	}
	sess.favorites = favorites
	sess.rows = sess.cat.ProviderModels()
	a.showModelRows(prefer...)
}

// Up/Down/Enter remain route-specific: the field handles them, while the table passes them to tview.
func (a *App) modelPickerSharedKeys(ev *tcell.EventKey) *tcell.EventKey {
	switch ev.Key() {
	case tcell.KeyHome:
		a.selectModelBoundary(-1)
	case tcell.KeyEnd:
		a.selectModelBoundary(1)
	case tcell.KeyPgUp:
		a.pageModelPickerSelection(-1)
	case tcell.KeyPgDn:
		a.pageModelPickerSelection(1)
	case tcell.KeyLeft:
		a.stepModelEffort(-1)
	case tcell.KeyRight:
		a.stepModelEffort(1)
	case tcell.KeyCtrlR:
		a.forceRefreshHighlightedProvider()
	case tcell.KeyCtrlF:
		a.toggleHighlightedFavorite()
	case tcell.KeyCtrlP:
		a.openModelViewChooser()
	default:
		return ev
	}
	return nil
}

func (a *App) modelPickerFieldKeys(ev *tcell.EventKey) *tcell.EventKey {
	switch ev.Key() {
	case tcell.KeyUp:
		a.moveModelPickerSelection(-1)
		return nil
	case tcell.KeyDown:
		a.moveModelPickerSelection(1)
		return nil
	case tcell.KeyEnter:
		a.confirmHighlightedModel()
		return nil
	}
	return a.modelPickerSharedKeys(ev)
}

func (a *App) selectSelectableRow(row, dir, steps int) {
	sess := a.modelPicker
	if sess == nil || sess.table == nil || dir == 0 || steps < 1 {
		return
	}
	target := -1
	for i := row + dir; i >= 0 && i < len(sess.dataByRow) && steps > 0; i += dir {
		if sess.dataIndex(i) >= 0 {
			target = i
			steps--
		}
	}
	if target >= 0 {
		sess.table.Select(target, 0)
	}
}

func (a *App) moveModelPickerSelection(delta int) {
	sess := a.modelPicker
	if sess == nil || sess.table == nil {
		return
	}
	row, _ := sess.table.GetSelection()
	a.selectSelectableRow(row, delta, 1)
}

func (a *App) selectModelBoundary(dir int) {
	sess := a.modelPicker
	if sess == nil || sess.table == nil {
		return
	}
	if dir < 0 {
		a.selectSelectableRow(-1, 1, 1)
		return
	}
	a.selectSelectableRow(len(sess.dataByRow), -1, 1)
}

func (a *App) pageModelPickerSelection(dir int) {
	sess := a.modelPicker
	if sess == nil || sess.table == nil {
		return
	}
	_, _, _, height := sess.table.GetInnerRect()
	if height < 1 {
		height = 1
	}
	row, _ := sess.table.GetSelection()
	a.selectSelectableRow(row, dir, height)
}

func (a *App) keepModelHeaderVisible(row int) {
	sess := a.modelPicker
	if sess == nil || sess.table == nil || sess.dataIndex(row) < 0 || row == 0 {
		return
	}
	header := sess.table.GetCell(row-1, 0)
	if header == nil || !header.NotSelectable || header.Text == "" {
		return
	}
	sess.table.SetOffset(row-1, 0)
}

// confirmHighlightedModel confirms the currently highlighted visible model through the
// shared apply path. It is a no-op when no model row is highlighted (an empty filtered
// set or a header), so Enter never applies a model on an empty filter.
func (a *App) confirmHighlightedModel() {
	sess := a.modelPicker
	if sess == nil || sess.table == nil {
		return
	}
	row, _ := sess.table.GetSelection()
	di := sess.dataIndex(row)
	if di < 0 {
		return
	}
	a.confirmModelSelection(sess.rows[di], sess.effort)
}

// dataIndex returns the flat rows index for a table row, or -1 when the row is a
// provider header or out of range.
func (s *modelPickerSession) dataIndex(row int) int {
	if row < 0 || row >= len(s.dataByRow) {
		return -1
	}
	return s.dataByRow[row]
}

func (a *App) modelPickerKeys() func(*tcell.EventKey) *tcell.EventKey {
	return a.modelPickerSharedKeys
}

// stepModelEffort moves the inline effort selection by delta within the highlighted
// model's supported set, clamped at both ends (no wraparound). It is a no-op when
// the set has one or zero entries — the {default}-only case of the per-model supported-effort set, which
// renders a single inert value with no arrows.
func (a *App) stepModelEffort(delta int) {
	mp := a.modelPicker
	if mp == nil || len(mp.supported) <= 1 {
		return
	}
	order := effortsHighToLow(mp.supported)
	slices.Reverse(order)
	i := slices.Index(order, mp.effort)
	if i < 0 {
		i = 0
	}
	i += delta
	if i < 0 {
		i = 0
	}
	if i >= len(order) {
		i = len(order) - 1
	}
	mp.effort = order[i]
	a.renderModelEffort()
}

// renderModelEffort re-renders the inline effort control from the session's current
// supported set and selected effort.
func (a *App) renderModelEffort() {
	mp := a.modelPicker
	if mp == nil || mp.effortView == nil {
		return
	}
	mp.effortView.SetText(renderInlineEffort(mp.supported, mp.effort))
}

// renderInlineEffort renders the one-row inline effort control as a stepper: only
// the selected effort is shown, in reverse video, flanked by a ◂ when a lower effort
// is available and a ▸ when a higher one is (no wraparound, mirroring stepModelEffort
// clamping). Showing just the selected value — rather than the whole set on one
// line — keeps it visible even in a narrow picker box, where the full set would
// overflow past the right edge and clip the selection out of view. A {default}-only
// model (one entry) renders its single value inert with no arrows; an empty
// set (the guarded len(rows)==0 case) renders a dash.
func renderInlineEffort(supported []string, selected string) string {
	if len(supported) == 0 {
		return "effort: —"
	}
	if len(supported) == 1 {
		return "effort: " + supported[0]
	}
	supported = effortsHighToLow(supported)
	slices.Reverse(supported)
	i := slices.Index(supported, selected)
	if i < 0 {
		i = 0
	}
	var b strings.Builder
	b.WriteString("effort: ")
	if i > 0 {
		b.WriteString("◂ ")
	}
	// Reverse video (the tview [::r] attribute) inverts the terminal's own fg/bg so
	// the active effort stays visible under any theme, with no fixed color.
	fmt.Fprintf(&b, "[::r] %s [::-]", supported[i])
	if i < len(supported)-1 {
		b.WriteString(" ▸")
	}
	return b.String()
}

func modelPickerEffortFor(supported []string, prev string) string {
	if len(supported) == 0 {
		return ""
	}
	if slices.Contains(supported, prev) {
		return prev
	}
	if prev == "" {
		prev = "medium"
	}
	target := effortRank(prev)
	dist := func(e string) int {
		d := effortRank(e) - target
		if d < 0 {
			return -d
		}
		return d
	}
	best := supported[0]
	for _, e := range supported[1:] {
		if d, bd := dist(e), dist(best); d < bd || d == bd && effortRank(e) < effortRank(best) {
			best = e
		}
	}
	return best
}
