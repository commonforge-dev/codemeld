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
