package tui

import (
	"fmt"

	"codemeld.dev/codemeld/internal/events"
	"codemeld.dev/codemeld/internal/sessions"
)

const builtinChatGPTProviderID = "openai-chatgpt"

func refreshableProvider(providerID string, force bool) bool {
	return providerID != "" && (force || providerID != builtinChatGPTProviderID)
}

func (a *App) requestProviderRefresh(providerID string, force bool) {
	sess := a.modelPicker
	if sess == nil || a.modelPickerDeps.RefreshCatalog == nil {
		return
	}
	if !refreshableProvider(providerID, force) {
		return
	}
	if !force && sess.requested[providerID] {
		return
	}
	sess.requested[providerID] = true
	sess.refreshToken++
	token := sess.refreshToken
	sess.refreshOwner = token
	a.setModelPickerStatus(modelRefreshingStatus(providerID))
	target := sess
	origin := a.ActiveStore()
	a.modelPickerDeps.RefreshCatalog(providerID, force, func(res ModelRefreshResult) {
		a.streamUpdate(func() { a.applyModelRefreshResult(target, token, force, origin, res) })
	})
}

func (a *App) applyModelRefreshResult(target *modelPickerSession, token int, forced bool, origin *sessions.Store, res ModelRefreshResult) {
	if forced {
		if a.ActiveStore() != origin {
			return
		}
		a.recordForcedRefresh(origin, res)
	}
	sess := a.modelPicker
	if sess != target {
		return
	}
	ownsStatus := sess.refreshOwner == token
	switch res.Outcome {
	case ModelRefreshUpdated:
		a.rebuildModelPickerFromCatalog()
		if ownsStatus {
			a.setModelPickerStatus(modelRefreshedStatus(res.Provider))
			sess.refreshOwner = 0
		}
	case ModelRefreshFailed:
		if ownsStatus {
			a.setModelPickerStatus(modelRefreshFailedStatus(res.Provider))
			sess.refreshOwner = 0
		}
	case ModelRefreshCredentialUnavailable:
		if ownsStatus {
			a.setModelPickerStatus(modelRefreshLoginStatus(res.Provider))
			sess.refreshOwner = 0
		}
	case ModelRefreshNoChange:
		if ownsStatus {
			a.setModelPickerStatus(modelRefreshUpToDateStatus(res.Provider))
			sess.refreshOwner = 0
		}
	}
}

// The normal command flush deliberately absorbs a handled atomic-write failure so
// commands can continue with their records queued for retry. A forced-refresh
// completion line instead promises that its model_catalog_refreshed event is durable,
// so production injects FlushRefresh to preserve that failure after reporting it.
func (a *App) recordForcedRefresh(store *sessions.Store, res ModelRefreshResult) {
	_, err := events.Append(store, events.ModelCatalogRefreshed{
		Provider: res.Provider,
		Outcome:  modelRefreshOutcomeName(res.Outcome),
	})
	if err == nil {
		if flush := a.modelPickerDeps.FlushRefresh; flush != nil {
			err = flush(store)
		} else {
			err = a.FlushActive()
		}
	}
	if err != nil {
		a.Notice(fmt.Sprintf("could not record the model refresh: %v", err))
		return
	}
	a.Append("• " + modelRefreshOutcomeStatus(res))
}

func modelRefreshOutcomeName(outcome ModelRefreshOutcome) string {
	switch outcome {
	case ModelRefreshUpdated:
		return "updated"
	case ModelRefreshFailed, ModelRefreshCredentialUnavailable:
		return "failed"
	default:
		return "no_change"
	}
}

func modelRefreshOutcomeStatus(res ModelRefreshResult) string {
	switch res.Outcome {
	case ModelRefreshUpdated:
		return modelRefreshedStatus(res.Provider)
	case ModelRefreshFailed:
		return modelRefreshFailedStatus(res.Provider)
	case ModelRefreshCredentialUnavailable:
		return modelRefreshLoginStatus(res.Provider)
	default:
		return modelRefreshUpToDateStatus(res.Provider)
	}
}

func (a *App) setModelPickerStatus(text string) {
	sess := a.modelPicker
	if sess == nil || sess.status == nil {
		return
	}
	sess.status.SetText(text)
}

func (s *modelPickerSession) statusText() string {
	if s == nil || s.status == nil {
		return ""
	}
	return s.status.GetText(true)
}

func (a *App) rebuildModelPickerFromCatalog() {
	sess := a.modelPicker
	if sess == nil || sess.table == nil {
		return
	}
	prevProvider, prevModel := "", ""
	row, _ := sess.table.GetSelection()
	if di := sess.dataIndex(row); di >= 0 {
		prevProvider = sess.rows[di].Provider
		prevModel = sess.rows[di].ModelID
	}
	sess.rows = sess.cat.ProviderModels()
	firstModelRow, wantTableRow := sess.repopulateTable(modelRowIndex(sess.rows, prevProvider, prevModel))
	if wantTableRow < 0 {
		wantTableRow = firstModelRow
	}
	if wantTableRow < 0 {
		sess.supported = nil
		sess.effort = ""
		a.renderModelEffort()
		return
	}
	sess.table.Select(wantTableRow, 0)
	a.keepModelHeaderVisible(wantTableRow)
	a.refreshHighlightedModel(sess.dataIndex(wantTableRow))
}

// The only CTRL-R entry point, so it owns the no-op message: reporting it from
// requestProviderRefresh instead would make merely highlighting the built-in
// provider say "nothing to refresh" with no key pressed.
func (a *App) forceRefreshHighlightedProvider() {
	sess := a.modelPicker
	if sess == nil || sess.table == nil {
		return
	}
	row, _ := sess.table.GetSelection()
	di := sess.dataIndex(row)
	if di < 0 || !refreshableProvider(sess.rows[di].Provider, true) || a.modelPickerDeps.RefreshCatalog == nil {
		a.setModelPickerStatus(modelNothingToRefreshStatus)
		return
	}
	a.requestProviderRefresh(sess.rows[di].Provider, true)
}

// The picker box is ~40% of the terminal width, so these stay short enough not to wrap.
const modelNothingToRefreshStatus = "nothing to refresh"

func modelRefreshingStatus(provider string) string { return "refreshing " + provider + " models…" }
func modelRefreshedStatus(provider string) string  { return "refreshed " + provider + " models" }
func modelRefreshFailedStatus(provider string) string {
	return "could not refresh " + provider + " models"
}
func modelRefreshUpToDateStatus(provider string) string {
	return provider + " models already up to date"
}
func modelRefreshLoginStatus(_ string) string { return "run codemeld auth login openai-chatgpt" }
