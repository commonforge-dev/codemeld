package tui

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"codemeld.dev/codemeld/internal/filetools"
	"codemeld.dev/codemeld/internal/permissions"
	"codemeld.dev/codemeld/internal/sessions"
)

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("Symlink(%q, %q): %v", target, link, err)
	}
}

func realDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func pressPickerKey(field *tview.InputField, key tcell.Key) {
	field.InputHandler()(tcell.NewEventKey(key, 0, tcell.ModNone), func(tview.Primitive) {})
}

func TestFileRefSearch_LinkedFoldersSearchLikeFolders(t *testing.T) {
	base := realDir(t)
	root := filepath.Join(base, "project")
	outside := realDir(t)
	nested := realDir(t)
	keys := realDir(t)
	locked := realDir(t)
	writeFile(t, filepath.Join(root, "main.go"), "x")
	writeFile(t, filepath.Join(outside, "notes.md"), "x")
	writeFile(t, filepath.Join(outside, "secret.md"), "x")
	writeFile(t, filepath.Join(outside, "blocked.txt"), "x")
	writeFile(t, filepath.Join(nested, "deep.md"), "x")
	writeFile(t, filepath.Join(keys, "id_rsa"), "x")
	writeFile(t, filepath.Join(locked, "hidden.md"), "x")
	writeFile(t, filepath.Join(root, "docs", "a.md"), "x")
	writeFile(t, filepath.Join(root, ".hidden", "h.md"), "x")
	symlink(t, filepath.Join(root, "docs"), filepath.Join(root, "docs", "self"))
	symlink(t, filepath.Join(root, ".hidden"), filepath.Join(root, "alias"))
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	symlink(t, outside, filepath.Join(root, "shared"))
	symlink(t, filepath.Join(root, "main.go"), filepath.Join(root, "main-link.go"))
	symlink(t, filepath.Join(root, "gone"), filepath.Join(root, "dangling"))
	symlink(t, base, filepath.Join(root, "up"))
	symlink(t, keys, filepath.Join(root, "keys"))
	symlink(t, locked, filepath.Join(root, "locked"))
	symlink(t, nested, filepath.Join(outside, "inner"))
	symlink(t, outside, filepath.Join(outside, "again"))
	writeFile(t, filetools.ProjectCodemeldignorePath(root), "shared/secret.md\n")
	home := t.TempDir()
	blocked := permissions.NewBlockedPaths(home, []permissions.BlockedEntry{
		{Path: filepath.Join(outside, "blocked.txt"), Source: "test"},
		{Path: keys, Source: "test"},
	})

	var got []string
	if err := searchFileRefs(context.Background(), root, home, blocked, "", func(p string) { got = append(got, p) }); err != nil {
		t.Fatalf("searchFileRefs: %v", err)
	}
	slices.Sort(got)
	want := []string{
		"alias/", "alias/h.md", "dangling", "docs/", "docs/a.md", "docs/self/",
		"keys/", "locked/", "main-link.go", "main.go",
		"shared/", "shared/again/", "shared/inner/", "shared/inner/deep.md", "shared/notes.md",
		"up/",
	}
	if !slices.Equal(got, want) {
		t.Errorf("search = %v\nwant     %v\n(linked folders searched like folders; ignored, blocked, looping, broken and unreadable targets not walked)", got, want)
	}
}

func TestFilePicker_LinkRowsAndNote(t *testing.T) {
	a := New(nil)
	root := withFileRefSources(t, a, "main.go")
	outside := realDir(t)
	writeFile(t, filepath.Join(outside, "notes.md"), "x")
	symlink(t, outside, filepath.Join(root, "shared"))

	field, sess := openFilePickerWithRows(t, a, "s", "main.go", "shared/", "shared/notes.md")
	if got, _ := sess.list.GetItemText(1); got != "[teal]shared/[-]" {
		t.Errorf("link row text = %q, want it in teal", got)
	}
	if got, _ := sess.list.GetItemText(2); got != "[teal]shared/notes.md[-]" {
		t.Errorf("row through a link = %q, want it in teal", got)
	}
	if got, _ := sess.list.GetItemText(0); got != "main.go" {
		t.Errorf("plain row text = %q, want it unstyled", got)
	}
	for _, size := range [][2]int{{80, 24}, {20, 24}, {80, 24}} {
		screen := drawPicker(t, a, size[0], size[1])
		if !strings.Contains(screen, "teal: symbolic link or a path through one") {
			t.Errorf("%dx%d: the full link note is not shown while a link row is listed:\n%s", size[0], size[1], screen)
		}
		if !strings.Contains(screen, "@s main.go") {
			t.Errorf("%dx%d: the query and the selected first row are not both visible:\n%s", size[0], size[1], screen)
		}
	}
	if a.app.GetFocus() != field {
		t.Errorf("focus = %T, want the query field", a.app.GetFocus())
	}

	b := New(nil)
	withFileRefSources(t, b, "main.go")
	openFilePickerWithRows(t, b, "m", "main.go")
	if strings.Contains(drawPicker(t, b, 80, 24), "symbolic link") {
		t.Error("the link note is shown with no link row listed")
	}
}

// drawPicker draws the mounted page and returns its words in screen order, box lines removed.
func drawPicker(t *testing.T, a *App, w, h int) string {
	t.Helper()
	text := strings.Join(screenRows(drawPrimitive(t, a.pages, w, h)), "\n")
	text = strings.Map(func(r rune) rune {
		if r >= 0x2500 && r <= 0x257f {
			return ' '
		}
		return r
	}, text)
	return strings.Join(strings.Fields(text), " ")
}

func TestFilePicker_LinkTokens(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, root string)
		row   string
		want  func(root string) string
	}{
		{
			name: "file under an in-project folder link inserts its real relative path",
			setup: func(t *testing.T, root string) {
				writeFile(t, filepath.Join(root, ".hidden", "h.md"), "x")
				symlink(t, filepath.Join(root, ".hidden"), filepath.Join(root, "alias"))
			},
			row:  "alias/h.md",
			want: func(string) string { return "@.hidden/h.md" },
		},
		{
			name: "file under an outside folder link inserts its absolute real path",
			setup: func(t *testing.T, root string) {
				writeFile(t, filepath.Join(filepath.Dir(root), "elsewhere", "notes.md"), "x")
				symlink(t, filepath.Join(filepath.Dir(root), "elsewhere"), filepath.Join(root, "ext"))
			},
			row:  "ext/notes.md",
			want: func(root string) string { return "@" + filepath.ToSlash(filepath.Join(filepath.Dir(root), "elsewhere", "notes.md")) },
		},
		{
			name: "outside folder link row inserts the absolute folder",
			setup: func(t *testing.T, root string) {
				writeFile(t, filepath.Join(filepath.Dir(root), "elsewhere", "notes.md"), "x")
				symlink(t, filepath.Join(filepath.Dir(root), "elsewhere"), filepath.Join(root, "ext"))
			},
			row:  "ext/",
			want: func(root string) string { return "@" + filepath.ToSlash(filepath.Join(filepath.Dir(root), "elsewhere")) + "/" },
		},
		{
			name:  "plain path is unchanged",
			setup: func(*testing.T, string) {},
			row:   "main.go",
			want:  func(string) string { return "@main.go" },
		},
		{
			name: "broken link keeps its own path",
			setup: func(t *testing.T, root string) {
				symlink(t, filepath.Join(root, "gone"), filepath.Join(root, "dangling"))
			},
			row:  "dangling",
			want: func(string) string { return "@dangling" },
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := New(nil)
			root := filepath.Join(realDir(t), "project")
			writeFile(t, filepath.Join(root, "main.go"), "x")
			a.statusLineState = &statusStateFake{projectRoot: root}
			a.SetHome(t.TempDir())
			tc.setup(t, root)
			field, _ := openFilePickerWithRows(t, a, "", tc.row)
			pressPickerKey(field, tcell.KeyEnter)
			if got, want := a.input.GetText(), tc.want(root); got != want {
				t.Errorf("token = %q, want %q", got, want)
			}
		})
	}
}

func TestFilePicker_ClickOnLinkNoteKeepsFocusOnQuery(t *testing.T) {
	a := New(nil)
	root := withFileRefSources(t, a, "main.go")
	symlink(t, realDir(t), filepath.Join(root, "shared"))
	field, sess := openFilePickerWithRows(t, a, "s", "shared/")
	drawPicker(t, a, 80, 24)
	x, y, _, _ := sess.note.GetRect()
	var focused tview.Primitive
	sess.body.MouseHandler()(tview.MouseLeftDown, tcell.NewEventMouse(x, y, tcell.Button1, tcell.ModNone), func(p tview.Primitive) { focused = p })
	if focused != nil {
		t.Errorf("a click on the note moved focus to %T; the query field %p must keep it", focused, field)
	}
}

func TestFilePicker_LinkedImageHonorsBlockedPaths(t *testing.T) {
	cases := []struct {
		name, query, row string
		wantAttach        bool
		wantNotice        string
	}{
		{name: "link to a blocked image is refused", query: "preview", row: "preview", wantNotice: "blocked"},
		{name: "blocked image row is refused", query: "private", row: "private.png", wantNotice: "blocked"},
		{name: "link to a permitted image attaches", query: "allowed", row: "allowed", wantAttach: true},
		{name: "link to an outside image keeps the outside refusal", query: "ext", row: "ext", wantNotice: "outside the project root"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := New(nil)
			base := realDir(t)
			root := filepath.Join(base, "project")
			writeFile(t, filepath.Join(root, "private.png"), pngMagic+"data")
			writeFile(t, filepath.Join(root, "public.png"), pngMagic+"data")
			writeFile(t, filepath.Join(base, "outside.png"), pngMagic+"data")
			symlink(t, filepath.Join(root, "private.png"), filepath.Join(root, "preview"))
			symlink(t, filepath.Join(root, "public.png"), filepath.Join(root, "allowed"))
			symlink(t, filepath.Join(base, "outside.png"), filepath.Join(root, "ext"))
			a.statusLineState = &statusStateFake{projectRoot: root}
			a.SetHome(t.TempDir())
			blocked := permissions.NewBlockedPaths(a.home, []permissions.BlockedEntry{{Path: filepath.Join(root, "private.png"), Source: "test"}})
			a.SetFileRefBlocked(blocked)

			var rows []string
			if err := searchFileRefs(context.Background(), root, a.home, blocked, tc.query, func(p string) { rows = append(rows, p) }); err != nil {
				t.Fatalf("searchFileRefs: %v", err)
			}
			if !slices.Contains(rows, tc.row) {
				t.Fatalf("search %q = %v, want the row %q", tc.query, rows, tc.row)
			}
			field, _ := openFilePickerWithRows(t, a, "", tc.row)
			pressPickerKey(field, tcell.KeyEnter)

			atts := a.input.imageAttachments()
			if tc.wantAttach {
				if len(atts) != 1 || atts[0].mime != "image/png" {
					t.Fatalf("attachments = %v, want one image/png", atts)
				}
				return
			}
			if got := a.input.GetText(); got != "" || len(atts) != 0 {
				t.Errorf("input = %q, attachments = %d; want both empty so submit has nothing to promote", got, len(atts))
			}
			if !strings.Contains(a.transcript.notice, tc.wantNotice) {
				t.Errorf("notice = %q, want it to mention %q", a.transcript.notice, tc.wantNotice)
			}
		})
	}
}

func TestFilePicker_LinkedImageReadsTheCheckedFile(t *testing.T) {
	cases := []struct {
		name, blocked string
		wantData      string
	}{
		{name: "a literal ~ folder is not read as home", blocked: "photo.png", wantData: "tilde"},
		{name: "blocking the real target refuses it", blocked: filepath.Join("~", "photo.png")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := New(nil)
			root := filepath.Join(realDir(t), "project")
			writeFile(t, filepath.Join(root, "~", "photo.png"), pngMagic+"tilde")
			writeFile(t, filepath.Join(root, "photo.png"), pngMagic+"home")
			symlink(t, filepath.Join(root, "~", "photo.png"), filepath.Join(root, "preview"))
			a.statusLineState = &statusStateFake{projectRoot: root}
			a.SetHome(root)
			a.SetFileRefBlocked(permissions.NewBlockedPaths(root, []permissions.BlockedEntry{{Path: filepath.Join(root, tc.blocked), Source: "test"}}))

			field, _ := openFilePickerWithRows(t, a, "", "preview")
			pressPickerKey(field, tcell.KeyEnter)

			atts := a.input.imageAttachments()
			if tc.wantData == "" {
				if got := a.input.GetText(); got != "" || len(atts) != 0 {
					t.Errorf("input = %q, attachments = %d; want both empty", got, len(atts))
				}
				return
			}
			want := "data:image/png;base64," + base64.StdEncoding.EncodeToString([]byte(pngMagic+tc.wantData))
			if len(atts) != 1 || atts[0].dataURI != want {
				t.Fatalf("attachments = %v, want only the ~/photo.png bytes", atts)
			}
		})
	}
}

func TestFileRefSearch_LinkUnderBlockedFolderIsNotWalked(t *testing.T) {
	cases := []struct {
		name    string
		aliases []string
		want    []string
	}{
		{name: "blocked alias does not hide a permitted one", aliases: []string{"restricted", "restricted2"}, want: []string{"restricted2/shared/notes.md"}},
		{name: "blocked alias alone lists nothing", aliases: []string{"restricted"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := filepath.Join(realDir(t), "project")
			outside := realDir(t)
			writeFile(t, filepath.Join(outside, "notes.md"), "x")
			for _, dir := range tc.aliases {
				if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
					t.Fatal(err)
				}
				symlink(t, outside, filepath.Join(root, dir, "shared"))
			}
			home := t.TempDir()
			blocked := permissions.NewBlockedPaths(home, []permissions.BlockedEntry{{Path: filepath.Join(root, "restricted"), Source: "test"}})

			var got []string
			if err := searchFileRefs(context.Background(), root, home, blocked, "notes.md", func(p string) { got = append(got, p) }); err != nil {
				t.Fatalf("searchFileRefs: %v", err)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("search = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestFilePicker_PlainRowNamesAreLiteral(t *testing.T) {
	rows := []string{"[teal]notes.md", "[te\nal]notes.md", "[yel\nlow]notes.md", "notes.md"}
	labels := []string{"[teal]notes.md", `[te\nal]notes.md`, `[yel\nlow]notes.md`, "notes.md"}
	colours := []tcell.Color{tcell.ColorDefault, tcell.ColorDefault, tcell.ColorTeal, tcell.ColorTeal}
	targets := []string{"", "", "other.md", "notes.md"}
	setup := func(t *testing.T) (*App, string) {
		a := New(nil)
		root := withFileRefSources(t, a, rows[0], rows[1])
		outside := realDir(t)
		for i, target := range targets {
			if target != "" {
				writeFile(t, filepath.Join(outside, target), "x")
				symlink(t, filepath.Join(outside, target), filepath.Join(root, rows[i]))
			}
		}
		return a, outside
	}

	a, _ := setup(t)
	openFilePickerWithRows(t, a, "notes", rows...)
	screen := drawPrimitive(t, a.pages, 80, 24)
	cells, width, _ := screen.GetContents()
	lines := screenRows(screen)
	colour := func(label string) (tcell.Color, bool) {
		for y, line := range lines {
			x := strings.Index(line, "║"+label+" ")
			if x < 0 {
				continue
			}
			fg, _, _ := cells[y*width+len([]rune(line[:x]))+1].Style.Decompose()
			return fg, true
		}
		return 0, false
	}
	for i, label := range labels {
		if fg, ok := colour(label); !ok {
			t.Errorf("no row shows %q:\n%s", label, strings.Join(lines, "\n"))
		} else if fg != colours[i] {
			t.Errorf("row %q colour = %v, want %v", label, fg, colours[i])
		}
	}

	for i, row := range rows {
		a, outside := setup(t)
		field, sess := openFilePickerWithRows(t, a, "notes", rows...)
		sess.list.SetCurrentItem(i)
		pressPickerKey(field, tcell.KeyEnter)
		want := "@" + row
		if targets[i] != "" {
			want = "@" + filepath.ToSlash(filepath.Join(outside, targets[i]))
		}
		if got := a.input.GetText(); got != want {
			t.Errorf("Enter on %q inserted %q, want %q", row, got, want)
		}
	}
}

func TestFilePicker_ImagesUnderBlockedFolder(t *testing.T) {
	cases := []struct {
		name, row  string
		wantAttach bool
	}{
		{name: "row inside a blocked folder is refused", row: "vault/secret.png"},
		{name: "row through a linked folder into a blocked folder is refused", row: "alias/secret.png"},
		{name: "link to an image in a blocked folder is refused", row: "peek"},
		{name: "image beside a blocked folder attaches", row: "vault.png", wantAttach: true},
		{name: "image through a permitted linked folder attaches", row: "pics/ok.png", wantAttach: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := New(nil)
			root := filepath.Join(realDir(t), "project")
			writeFile(t, filepath.Join(root, "vault", "secret.png"), pngMagic+"data")
			writeFile(t, filepath.Join(root, "vault.png"), pngMagic+"data")
			writeFile(t, filepath.Join(root, "open", "ok.png"), pngMagic+"data")
			symlink(t, filepath.Join(root, "vault"), filepath.Join(root, "alias"))
			symlink(t, filepath.Join(root, "open"), filepath.Join(root, "pics"))
			symlink(t, filepath.Join(root, "vault", "secret.png"), filepath.Join(root, "peek"))
			a.statusLineState = &statusStateFake{projectRoot: root}
			a.SetHome(t.TempDir())
			a.SetFileRefBlocked(permissions.NewBlockedPaths(a.home, []permissions.BlockedEntry{{Path: filepath.Join(root, "vault"), Source: "test"}}))

			field, _ := openFilePickerWithRows(t, a, "", tc.row)
			pressPickerKey(field, tcell.KeyEnter)

			atts := a.input.imageAttachments()
			if tc.wantAttach {
				if len(atts) != 1 || atts[0].mime != "image/png" {
					t.Fatalf("attachments = %v, want one image/png", atts)
				}
				return
			}
			if got := a.input.GetText(); got != "" || len(atts) != 0 {
				t.Errorf("input = %q, attachments = %d; want both empty", got, len(atts))
			}
			if want := "cannot attach secret.png: path is blocked"; a.transcript.notice != want {
				t.Errorf("notice = %q, want %q", a.transcript.notice, want)
			}
		})
	}
}

func TestSubmit_PickedImageHonorsBlockedListReload(t *testing.T) {
	var gotText []string
	var gotParts [][]sessions.ContentPart
	a := New(recordingPartsHook(true, &gotText, &gotParts))
	root := filepath.Join(realDir(t), "project")
	writeFile(t, filepath.Join(root, "shots", "pic.png"), pngMagic+"data")
	a.statusLineState = &statusStateFake{projectRoot: root}
	a.SetHome(t.TempDir())
	var entries []permissions.BlockedEntry
	a.SetFileRefBlocked(permissions.NewLiveBlockedPaths(a.home, root, nil, func() permissions.BlockedReload {
		return permissions.BlockedReload{Changed: true, Entries: entries}
	}))

	field, _ := openFilePickerWithRows(t, a, "", "shots/pic.png")
	pressPickerKey(field, tcell.KeyEnter)
	if n := len(a.input.imageAttachments()); n != 1 {
		t.Fatalf("attachments after pick = %d, want 1", n)
	}
	clip, err := newClipboardAttachment([]byte(pngMagic + "clip"))
	if err != nil {
		t.Fatal(err)
	}
	a.input.addAttachment(clip, "Image 1")
	buf := a.input.GetText()
	a.input.Replace(len(buf), len(buf), " look here")
	entries = []permissions.BlockedEntry{{Path: filepath.Join(root, "shots"), Source: "test"}}

	if !a.submitCurrent() {
		t.Fatal("submitCurrent = false, want the text and clipboard image sent")
	}
	if len(gotText) != 1 || gotText[0] != "look here" {
		t.Errorf("submitted text = %q, want [look here]", gotText)
	}
	wantClip := "data:image/png;base64," + base64.StdEncoding.EncodeToString([]byte(pngMagic+"clip"))
	if len(gotParts) != 1 || len(gotParts[0]) != 1 || !strings.Contains(string(gotParts[0][0].Raw), wantClip) {
		t.Errorf("image parts = %v, want only the clipboard image", gotParts)
	}
	if want := "cannot attach pic.png: path is blocked"; a.transcript.notice != want {
		t.Errorf("notice = %q, want %q", a.transcript.notice, want)
	}

	field, _ = openFilePickerWithRows(t, a, "", "shots/pic.png")
	entries = nil
	pressPickerKey(field, tcell.KeyEnter)
	entries = []permissions.BlockedEntry{{Path: filepath.Join(root, "shots"), Source: "test"}}
	if a.submitCurrent() {
		t.Error("submitCurrent = true for a prompt whose only image is now blocked")
	}
	if want := "cannot attach pic.png: path is blocked"; a.transcript.notice != want {
		t.Errorf("image-only notice = %q, want %q", a.transcript.notice, want)
	}
}

func appendInput(a *App, s string) {
	n := len(a.input.GetText())
	a.input.Replace(n, n, s)
}

func pickFileRef(t *testing.T, a *App, row string) {
	t.Helper()
	collectFileRefTimers(a)
	appendInput(a, "@")
	field, ok := a.app.GetFocus().(*tview.InputField)
	if a.filePicker == nil || !ok {
		t.Fatalf("picker did not open to pick %q", row)
	}
	showFileRefRows(a, a.filePicker, row)
	pressPickerKey(field, tcell.KeyEnter)
}

func TestSubmit_PickedFileRefsStayOneLiteralPath(t *testing.T) {
	const spaced = "report private.png draft.md"
	pick := func(row string) func(*testing.T, *App) {
		return func(t *testing.T, a *App) { pickFileRef(t, a, row) }
	}
	steps := func(fs ...func(*testing.T, *App)) func(*testing.T, *App) {
		return func(t *testing.T, a *App) {
			for _, f := range fs {
				f(t, a)
			}
		}
	}
	typed := func(s string) func(*testing.T, *App) {
		return func(_ *testing.T, a *App) { appendInput(a, s) }
	}
	cases := []struct {
		name      string
		image     string
		input     func(*testing.T, *App)
		want      func(root string) string
		wantParts int
		wantKind  SlashParseKind
	}{
		{name: "spaced path with a permitted image word", image: "permitted", input: pick(spaced), want: func(string) string { return spaced }},
		{name: "spaced path with a missing image word", input: pick(spaced), want: func(string) string { return spaced }},
		{name: "spaced path with a blocked image word", image: "blocked", input: pick(spaced), want: func(string) string { return spaced }},
		{name: "spaced folder", input: pick("a b/"), want: func(string) string { return "a b/" }},
		{
			name:  "several picked references",
			image: "permitted",
			input: steps(typed("compare "), pick("a b/c d.md"), typed(" with "), pick(spaced)),
			want:  func(string) string { return "compare a b/c d.md with " + spaced },
		},
		{
			name:  "picked reference after a picked image",
			input: steps(pick("pic.png"), typed(" "), pick("a b/c d.md")),
			want:  func(string) string { return "a b/c d.md" }, wantParts: 1,
		},
		{
			name:  "edited picked reference is typed text",
			image: "permitted",
			input: steps(pick(spaced), func(_ *testing.T, a *App) {
				i := strings.Index(a.input.GetText(), "draft")
				a.input.Replace(i, i+len("draft"), "final")
			}),
			want: func(string) string { return "report final.md" }, wantParts: 1,
		},
		{
			name:  "text typed before a picked reference",
			image: "permitted",
			input: steps(pick(spaced), func(_ *testing.T, a *App) { a.input.Replace(0, 0, "look at ") }),
			want:  func(string) string { return "look at " + spaced },
		},
		{name: "sole picked exit", input: pick("exit"), want: func(string) string { return "@exit" }},
		{name: "sole picked QUIT", input: pick("QUIT"), want: func(string) string { return "@QUIT" }},
		{name: "sole picked Exit", input: pick("Exit"), want: func(string) string { return "@Exit" }},
		{
			name:  "picked absolute path as the first word",
			input: steps(pick("ext/notes.md"), typed(" please")),
			want: func(root string) string {
				return "@" + filepath.ToSlash(filepath.Join(filepath.Dir(root), "elsewhere", "notes.md")) + " please"
			},
		},
		{name: "picked literal tilde folder", input: pick("~/x.md"), want: func(string) string { return "./~/x.md" }},
		{name: "picked name ending in a space", input: pick("report.md "), want: func(string) string { return "report.md " }},
		{name: "picked name starting with a space", input: pick(" lead.md"), want: func(string) string { return " lead.md" }},
		{name: "picked name of only spaces", input: pick("   "), want: func(string) string { return "   " }},
		{
			name:  "typed margins around a picked name ending in a space",
			input: steps(typed("  "), pick("report.md "), typed("  ")),
			want:  func(string) string { return "report.md " },
		},
		{
			name:  "typed permitted image still attaches",
			input: steps(typed("see pic.png and "), pick("a b/c d.md")),
			want:  func(string) string { return "see and a b/c d.md" }, wantParts: 1,
		},
		{name: "typed exit dispatches", input: typed("exit"), want: func(string) string { return "exit" }, wantKind: KindBareExit},
		{name: "typed command dispatches", input: typed("/help"), want: func(string) string { return "/help" }, wantKind: KindSlashInvocation},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotText []string
			var gotParts [][]sessions.ContentPart
			a := New(recordingPartsHook(true, &gotText, &gotParts))
			root := filepath.Join(realDir(t), "project")
			for _, f := range []string{spaced, "a b/c d.md", "exit", "QUIT", "Exit", "~/x.md", "report.md ", " lead.md", "   "} {
				writeFile(t, filepath.Join(root, f), "x")
			}
			writeFile(t, filepath.Join(root, "pic.png"), pngMagic+"data")
			writeFile(t, filepath.Join(filepath.Dir(root), "elsewhere", "notes.md"), "x")
			symlink(t, filepath.Join(filepath.Dir(root), "elsewhere"), filepath.Join(root, "ext"))
			a.statusLineState = &statusStateFake{projectRoot: root}
			a.SetHome(t.TempDir())
			if tc.image != "" {
				writeFile(t, filepath.Join(root, "private.png"), pngMagic+"data")
			}
			if tc.image == "blocked" {
				a.SetFileRefBlocked(permissions.NewBlockedPaths(a.home, []permissions.BlockedEntry{{Path: filepath.Join(root, "private.png"), Source: "test"}}))
			}

			tc.input(t, a)
			if !a.submitCurrent() {
				t.Fatal("submitCurrent = false")
			}
			if want := tc.want(root); len(gotText) != 1 || gotText[0] != want {
				t.Fatalf("submitted = %q, want [%q]", gotText, want)
			}
			if n := len(gotParts[0]); n != tc.wantParts {
				t.Errorf("image parts = %d, want %d", n, tc.wantParts)
			}
			if got := ParseSlashInput(gotText[0]).Kind; got != tc.wantKind {
				t.Errorf("ParseSlashInput kind = %v, want %v", got, tc.wantKind)
			}
			if a.transcript.notice != "" {
				t.Errorf("notice = %q, want none", a.transcript.notice)
			}
		})
	}
}

func TestHistory_PickedFileRefsSurviveNavigation(t *testing.T) {
	const spaced = "report private.png draft.md"
	cases := []struct {
		name    string
		earlier string
		row     string
		keys    []tcell.Key
		want    string
	}{
		{name: "up with no history keeps a picked exit", row: "exit", keys: []tcell.Key{tcell.KeyUp}, want: "@exit"},
		{name: "up with no history keeps a picked mixed-case quit", row: "qUiT", keys: []tcell.Key{tcell.KeyUp}, want: "@qUiT"},
		{name: "up then down restores a picked exit", earlier: "hello", row: "exit", keys: []tcell.Key{tcell.KeyUp, tcell.KeyDown}, want: "@exit"},
		{name: "up then down restores a spaced picked path", earlier: "hello", row: spaced, keys: []tcell.Key{tcell.KeyUp, tcell.KeyDown}, want: spaced},
		{name: "up with no history keeps a spaced picked path", row: spaced, keys: []tcell.Key{tcell.KeyUp}, want: spaced},
	}
	key := func(k tcell.Key) *tcell.EventKey { return tcell.NewEventKey(k, 0, tcell.ModNone) }
	setup := func(t *testing.T, gotText *[]string, gotParts *[][]sessions.ContentPart) *App {
		a := New(recordingPartsHook(true, gotText, gotParts))
		root := filepath.Join(realDir(t), "project")
		for _, f := range []string{spaced, "exit", "qUiT"} {
			writeFile(t, filepath.Join(root, f), "x")
		}
		writeFile(t, filepath.Join(root, "private.png"), pngMagic+"data")
		a.statusLineState = &statusStateFake{projectRoot: root}
		a.SetHome(t.TempDir())
		return a
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotText []string
			var gotParts [][]sessions.ContentPart
			a := setup(t, &gotText, &gotParts)
			if tc.earlier != "" {
				appendInput(a, tc.earlier)
				a.handleInputKey(key(tcell.KeyEnter))
			}
			pickFileRef(t, a, tc.row)
			for _, k := range tc.keys {
				a.handleInputKey(key(k))
			}
			a.handleInputKey(key(tcell.KeyEnter))
			if n := len(gotText); n == 0 || gotText[n-1] != tc.want {
				t.Fatalf("submitted = %q, want last %q", gotText, tc.want)
			}
			if n := len(gotParts[len(gotParts)-1]); n != 0 {
				t.Errorf("image parts = %d, want 0", n)
			}
			if got := ParseSlashInput(gotText[len(gotText)-1]).Kind; got != KindNotASlashCommand {
				t.Errorf("ParseSlashInput kind = %v, want KindNotASlashCommand", got)
			}
		})
	}

	t.Run("recalled picked exit stays prompt text", func(t *testing.T) {
		var gotText []string
		var gotParts [][]sessions.ContentPart
		a := setup(t, &gotText, &gotParts)
		pickFileRef(t, a, "exit")
		a.handleInputKey(key(tcell.KeyEnter))
		a.handleInputKey(key(tcell.KeyUp))
		a.handleInputKey(key(tcell.KeyEnter))
		if len(gotText) != 2 || gotText[0] != "@exit" || gotText[1] != "@exit" {
			t.Fatalf("submitted = %q, want [@exit @exit]", gotText)
		}
		if got := ParseSlashInput(gotText[1]).Kind; got != KindNotASlashCommand {
			t.Errorf("ParseSlashInput kind = %v, want KindNotASlashCommand", got)
		}
	})
}

func TestHistory_SubmittedPickedPathRecallsWhole(t *testing.T) {
	const spaced = "report private.png draft.md"
	key := func(k tcell.Key) *tcell.EventKey { return tcell.NewEventKey(k, 0, tcell.ModNone) }
	recalls := map[string]func(*App){
		"up": func(a *App) { a.handleInputKey(key(tcell.KeyUp)) },
		"reverse search": func(a *App) {
			a.openReverseSearch()
			a.acceptReverseSearch()
		},
	}
	for _, image := range []string{"permitted", "missing", "blocked"} {
		for name, recall := range recalls {
			t.Run(image+" "+name, func(t *testing.T) {
				var gotText []string
				var gotParts [][]sessions.ContentPart
				a := New(recordingPartsHook(true, &gotText, &gotParts))
				root := filepath.Join(realDir(t), "project")
				writeFile(t, filepath.Join(root, spaced), "x")
				a.statusLineState = &statusStateFake{projectRoot: root}
				a.SetHome(t.TempDir())
				if image != "missing" {
					writeFile(t, filepath.Join(root, "private.png"), pngMagic+"data")
				}
				if image == "blocked" {
					a.SetFileRefBlocked(permissions.NewBlockedPaths(a.home, []permissions.BlockedEntry{{Path: filepath.Join(root, "private.png"), Source: "test"}}))
				}
				pickFileRef(t, a, spaced)
				a.handleInputKey(key(tcell.KeyEnter))
				recall(a)
				if got := a.input.GetText(); got != "@"+spaced {
					t.Fatalf("recalled buffer = %q, want %q", got, "@"+spaced)
				}
				a.handleInputKey(key(tcell.KeyEnter))
				if len(gotText) != 2 || gotText[0] != spaced || gotText[1] != spaced {
					t.Fatalf("submitted = %q, want [%q %q]", gotText, spaced, spaced)
				}
				for i, parts := range gotParts {
					if len(parts) != 0 {
						t.Errorf("submission %d image parts = %d, want 0", i, len(parts))
					}
				}
				if a.transcript.notice != "" {
					t.Errorf("notice = %q, want none", a.transcript.notice)
				}
			})
		}
	}
}

func TestSubmit_TypedImageBeforePickedCommandNameStaysPrompt(t *testing.T) {
	cases := []struct {
		name string
		row  string
		want func(root string) string
	}{
		{name: "picked exit", row: "exit", want: func(string) string { return "@exit" }},
		{name: "picked mixed-case quit", row: "qUiT", want: func(string) string { return "@qUiT" }},
		{
			name: "picked outside-link absolute path",
			row:  "ext/notes.md",
			want: func(root string) string {
				return "@" + filepath.ToSlash(filepath.Join(filepath.Dir(root), "elsewhere", "notes.md"))
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var prompts []string
			var parts [][]sessions.ContentPart
			a := New(nil)
			a.SetSubmit(NewSubmitFunc(BuildRegistry(nil), a, func(text string, p ...sessions.ContentPart) bool {
				prompts = append(prompts, text)
				parts = append(parts, p)
				return true
			}))
			root := filepath.Join(realDir(t), "project")
			for _, f := range []string{"exit", "qUiT"} {
				writeFile(t, filepath.Join(root, f), "x")
			}
			writeFile(t, filepath.Join(root, "pic.png"), pngMagic+"data")
			writeFile(t, filepath.Join(filepath.Dir(root), "elsewhere", "notes.md"), "x")
			symlink(t, filepath.Join(filepath.Dir(root), "elsewhere"), filepath.Join(root, "ext"))
			a.statusLineState = &statusStateFake{projectRoot: root}
			a.SetHome(t.TempDir())

			appendInput(a, "pic.png ")
			pickFileRef(t, a, tc.row)
			if !a.submitCurrent() {
				t.Fatal("submitCurrent = false")
			}
			want := tc.want(root)
			if len(prompts) != 1 || prompts[0] != want {
				t.Fatalf("prompt = %q, want [%q]", prompts, want)
			}
			if len(parts[0]) != 1 {
				t.Errorf("image parts = %d, want 1", len(parts[0]))
			}
			if got := ParseSlashInput(prompts[0]).Kind; got != KindNotASlashCommand {
				t.Errorf("ParseSlashInput kind = %v, want KindNotASlashCommand", got)
			}
		})
	}
}
