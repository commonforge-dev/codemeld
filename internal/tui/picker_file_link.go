package tui

import (
	"cmp"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"codemeld.dev/codemeld/internal/filetools"
	"codemeld.dev/codemeld/internal/permissions"
)

const fileRefLinkNote = "[teal]teal[-]: symbolic link or a path through one"

type prefixedIgnore struct {
	prefix  string
	matcher filetools.IgnoreMatcher
}

func (p prefixedIgnore) ShouldSkip(relPath string, kind filetools.EntryKind) bool {
	return p.matcher.ShouldSkip(p.prefix+relPath, kind)
}

func (a *App) SetFileRefBlocked(blocked *permissions.BlockedPaths) { a.fileRefBlocked = blocked }

func (a *App) fileRefSearch(sess *filePickerSession) fileRefSearchFunc {
	projectRoot, home, blocked := sess.projectRoot, sess.home, a.fileRefBlocked
	return func(ctx context.Context, query string, emit func(path string)) error {
		return searchFileRefs(ctx, projectRoot, home, blocked, query, emit)
	}
}

func walkFileRefPaths(ctx context.Context, projectRoot, home string, blocked *permissions.BlockedPaths, visit func(path string) error) error {
	matcher, err := filetools.LoadCodemeldignoreMatcher(projectRoot, home)
	if err != nil {
		return err
	}
	realRoot, err := filepath.EvalSymlinks(projectRoot)
	if err != nil {
		realRoot = projectRoot
	}
	type linked struct{ prefix, root string }
	var queue []linked
	roots := []string{realRoot}
	traversed := map[string]bool{realRoot: true}
	walk := func(root, realBase, prefix string, blocked *permissions.BlockedPaths) error {
		var ignore []filetools.IgnoreMatcher
		if matcher != nil {
			ignore = []filetools.IgnoreMatcher{prefixedIgnore{prefix: prefix, matcher: matcher}}
		}
		return filetools.WalkContext(ctx, filetools.WalkOptions{
			Root:        root,
			ProjectRoot: root,
			Ignore:      ignore,
			Blocked:     blocked,
		}, func(e filetools.WalkEntry) error {
			path := prefix + e.RelPath
			switch e.Kind {
			case filetools.EntryDir:
				path += "/"
				traversed[filepath.Join(realBase, filepath.FromSlash(e.RelPath))] = true
			case filetools.EntrySymlink:
				if real, ok := linkedFolder(e.AbsPath); ok {
					path += "/"
					queue = append(queue, linked{prefix: path, root: real})
				}
			}
			return visit(path)
		})
	}
	if err := walk(projectRoot, realRoot, "", nil); err != nil {
		return err
	}
	for len(queue) > 0 {
		next := queue[0]
		queue = queue[1:]
		link := filepath.Join(projectRoot, filepath.FromSlash(next.prefix))
		if traversed[next.root] || !followLinkedFolder(link, next.root, roots, blocked) {
			continue
		}
		roots = append(roots, next.root)
		traversed[next.root] = true
		if err := walk(next.root, next.root, next.prefix, blocked); err != nil && (ctx.Err() != nil || errors.Is(err, context.Canceled)) {
			return err
		}
	}
	return nil
}

func linkedFolder(abs string) (string, bool) {
	if fi, err := os.Stat(abs); err != nil || !fi.IsDir() {
		return "", false
	}
	real, err := filepath.EvalSymlinks(abs)
	return real, err == nil
}

// A target that holds a walk root is skipped, so links never loop.
func followLinkedFolder(link, real string, roots []string, blocked *permissions.BlockedPaths) bool {
	if blocked != nil {
		blocked = blocked.Current()
		for _, p := range []string{link, real} {
			if _, ok := blocked.Blocking(p); ok {
				return false
			}
		}
	}
	for _, w := range roots {
		if _, ok := permissions.RelWithin(real, w, false); ok {
			return false
		}
	}
	return true
}

func (sess *filePickerSession) fileRefAbs(path string) string {
	return filepath.Join(sess.projectRoot, filepath.FromSlash(strings.TrimSuffix(path, "/")))
}

func (sess *filePickerSession) isFileRefLink(path string) bool {
	abs := sess.fileRefAbs(path)
	if fi, err := os.Lstat(abs); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return true
	}
	real, err := filepath.EvalSymlinks(abs)
	return err == nil && real != filepath.Join(sess.realRoot, filepath.FromSlash(strings.TrimSuffix(path, "/")))
}

func (sess *filePickerSession) fileRefToken(path string) string {
	rel := filepath.FromSlash(strings.TrimSuffix(path, "/"))
	real, err := filepath.EvalSymlinks(sess.fileRefAbs(path))
	if err != nil || real == filepath.Join(sess.realRoot, rel) {
		return path
	}
	token := filepath.ToSlash(real)
	if inside, ok := permissions.RelWithin(sess.realRoot, real, false); ok {
		token = cmp.Or(inside, ".")
	}
	if strings.HasSuffix(path, "/") {
		token += "/"
	}
	return token
}

func (sess *filePickerSession) showLinkNote(show bool) { sess.noteShown = show }

func (sess *filePickerSession) fitLinkNote(width int) {
	height := 0
	if sess.noteShown {
		height = len(tview.WordWrap(fileRefLinkNote, width))
	}
	sess.body.ResizeItem(sess.note, height, 0)
}

// fileRefModal is centeredModal widened, when the terminal allows, so the link note fits on one line.
func fileRefModal(inner tview.Primitive) tview.Primitive {
	column := tview.NewFlex().
		SetDirection(tview.FlexRow).
		AddItem(nil, 0, 1, false).
		AddItem(inner, 0, 3, true).
		AddItem(nil, 0, 1, false)
	modal := tview.NewFlex().
		AddItem(nil, 0, 3, false).
		AddItem(column, 0, 4, true).
		AddItem(nil, 0, 3, false)
	minWidth := tview.TaggedStringWidth(fileRefLinkNote) + 2
	modal.SetDrawFunc(func(_ tcell.Screen, x, y, width, height int) (int, int, int, int) {
		if width*4/10 < minWidth {
			modal.ResizeItem(column, min(width, minWidth), 0)
		} else {
			modal.ResizeItem(column, 0, 4)
		}
		return x, y, width, height
	})
	return modal
}
