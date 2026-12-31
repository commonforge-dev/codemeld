package tui

type overlay struct {
	name    string
	isOpen  func() bool
	dismiss func()
}

// overlays is the single registration point for modal overlays, in ESC priority order: a
// new overlay adds an entry here rather than an open flag plus a dismissal branch.
func (a *App) overlays() []overlay {
	return []overlay{
		{
			name:   "status",
			isOpen: func() bool { return a.statusOpen },
			dismiss: func() {
				a.dismissStatus()
				if a.streamInFlight() {
					a.escDisarmed = true
				}
			},
		},
		{
			name:    "secretPrompt",
			isOpen:  func() bool { return a.secretPromptOpen },
			dismiss: func() { a.cancelSecretPrompt() },
		},
		{
			name:    "questionForm",
			isOpen:  func() bool { return a.questionFormOpen },
			dismiss: func() { a.cancelQuestionForm() },
		},
		{
			name:    "mcpApproval",
			isOpen:  func() bool { return a.mcpApprovalOpen },
			dismiss: func() { a.finishMCPApproval(MCPApprovalAnswer{Choice: mcpChoiceNotNow}) },
		},
		{
			name:    "mcpElicit",
			isOpen:  func() bool { return a.mcpElicitOpen },
			dismiss: func() { a.finishMCPElicit(MCPElicitAnswer{Action: mcpElicitCancel}) },
		},
		{
			name:   "panel",
			isOpen: func() bool { return a.panelOpen },
			dismiss: func() {
				if a.dismissSkillsPicker() {
					return
				}
				a.dismissPanel()
			},
		},
		{
			name:    "effortPicker",
			isOpen:  func() bool { return a.effortPickerOpen },
			dismiss: func() { a.dismissEffortPicker() },
		},
		{
			name:    "systemOnePicker",
			isOpen:  func() bool { return a.systemOnePickerOpen },
			dismiss: func() { a.dismissSystemOnePicker() },
		},
		{
			name:   "modelPicker",
			isOpen: func() bool { return a.modelPickerOpen },
			dismiss: func() {
				if a.closeModelViewChooser() {
					return
				}
				a.dismissModelPicker()
			},
		},
		{
			name:    "reverseSearch",
			isOpen:  func() bool { return a.reverseSearchOpen },
			dismiss: func() { a.dismissReverseSearch() },
		},
		{
			name:   "settingsPicker",
			isOpen: func() bool { return a.settingsPickerOpen },
			dismiss: func() {
				if a.dismissHiddenEnvPage() {
					return
				}
				if a.dismissOpenRouterModelsLayer() {
					return
				}
				if a.pages.HasPage(settingsDeletePage) {
					a.cancelSettingsDelete()
					return
				}
				if a.dismissMCPLayer() {
					return
				}
				if a.dismissWritableFoldersPage() {
					return
				}
				if a.dismissIgnoredProjectsPage() {
					return
				}
				if a.dismissSkillModelsPage() {
					return
				}
				if a.closePermissionsArea() {
					return
				}
				if a.clearSettingsSearch() {
					return
				}
				a.dismissSettingsPicker()
			},
		},
		{
			name:   "blockedPicker",
			isOpen: func() bool { return a.blockedPickerOpen },
			dismiss: func() {
				if a.pages.HasPage(blockedConfirmPage) {
					a.answerBlockedConfirm(false)
					return
				}
				a.dismissBlockedPicker()
			},
		},
		{
			name:    "blockedDestination",
			isOpen:  func() bool { return a.blockedDestinationOpen },
			dismiss: func() { a.answerBlockedDestination(-1) },
		},
		{
			name:    "filePicker",
			isOpen:  func() bool { return a.filePickerOpen },
			dismiss: func() { a.dismissFilePicker(true) },
		},
		{
			name:    "slashPicker",
			isOpen:  func() bool { return a.slashPickerOpen },
			dismiss: func() { a.dismissSlashPicker(true) },
		},
		{
			name:    "connectPicker",
			isOpen:  func() bool { return a.connectPickerOpen },
			dismiss: func() { a.dismissConnectPicker() },
		},
		{
			name:    "prompt",
			isOpen:  func() bool { return a.promptOpen },
			dismiss: func() { a.dismissPrompt() },
		},
		{
			name:    "childModel",
			isOpen:  func() bool { return a.child.open },
			dismiss: a.closeChildModelConfirm,
		},
		{
			// handleGlobalKey returns ESC to the focused resume list instead of calling
			// HandleEsc, so the resume picker dismisses itself with the continuation
			// result it owes its caller; it registers here for open state only.
			name:    "resumePicker",
			isOpen:  func() bool { return a.resumePickerOpen },
			dismiss: nil,
		},
	}
}
