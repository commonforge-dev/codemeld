// Tests for the image-attachment producer: extension+content-sniff acceptance
// of png/jpeg/gif/webp, root-confinement and codemeldignore rejection, the size cap,
// the data-URI encoding, and the persisted image_url part + placeholder rendering.
package tui

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"

	"codemeld.dev/codemeld/internal/filetools"
	"codemeld.dev/codemeld/internal/permissions"
	"codemeld.dev/codemeld/internal/sessions"
)

// Minimal magic-byte prefixes the explicit sniffer recognizes for each supported type.
const (
	pngMagic  = "\x89PNG\r\n\x1a\n"
	jpegMagic = "\xFF\xD8\xFF"
	gifMagic  = "GIF89a"
	webpMagic = "RIFF\x00\x00\x00\x00WEBP"
)

func TestResolveImageAttachment_AcceptsSupportedTypes(t *testing.T) {
	cases := []struct {
		name     string
		file     string
		content  string
		wantMime string
	}{
		{"png", "a.png", pngMagic + "rest", "image/png"},
		{"jpeg via .jpg", "a.jpg", jpegMagic + "rest", "image/jpeg"},
		{"jpeg via .jpeg", "a.jpeg", jpegMagic + "rest", "image/jpeg"},
		{"gif", "a.gif", gifMagic + "rest", "image/gif"},
		{"webp", "a.webp", webpMagic + "rest", "image/webp"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			home := t.TempDir()
			writeFile(t, filepath.Join(root, tc.file), tc.content)

			att, err := resolveImageAttachment(root, home, nil, tc.file)
			if err != nil {
				t.Fatalf("resolveImageAttachment(%q) error = %v", tc.file, err)
			}
			if att.mime != tc.wantMime {
				t.Errorf("mime = %q, want %q", att.mime, tc.wantMime)
			}
			if att.sizeBytes != int64(len(tc.content)) {
				t.Errorf("sizeBytes = %d, want %d", att.sizeBytes, len(tc.content))
			}
			wantPrefix := "data:" + tc.wantMime + ";base64,"
			if !strings.HasPrefix(att.dataURI, wantPrefix) {
				t.Fatalf("dataURI = %q, want prefix %q", att.dataURI, wantPrefix)
			}
			// The data URI round-trips back to the exact file bytes.
			decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(att.dataURI, wantPrefix))
			if err != nil {
				t.Fatalf("data URI payload is not valid base64: %v", err)
			}
			if string(decoded) != tc.content {
				t.Errorf("decoded payload = %q, want the original file bytes %q", decoded, tc.content)
			}
		})
	}
}

func TestResolveImageAttachment_ExtensionAndSniffMustAgree(t *testing.T) {
	root := t.TempDir()
	home := t.TempDir()
	// Image extension but the bytes are plain text: not a supported image.
	writeFile(t, filepath.Join(root, "fake.png"), "this is not a png")
	// Real PNG bytes but a non-image extension: the extension gate rejects it first.
	writeFile(t, filepath.Join(root, "real.txt"), pngMagic+"data")

	if _, err := resolveImageAttachment(root, home, nil, "fake.png"); !errors.Is(err, errNotAnImage) {
		t.Errorf("png extension with non-image bytes: err = %v, want errNotAnImage", err)
	}
	if _, err := resolveImageAttachment(root, home, nil, "real.txt"); !errors.Is(err, errNotAnImage) {
		t.Errorf("png bytes with .txt extension: err = %v, want errNotAnImage", err)
	}
}

func TestResolveImageAttachment_RejectsOversize(t *testing.T) {
	root := t.TempDir()
	home := t.TempDir()
	// One byte past the cap, still a valid PNG by magic bytes, so only the size check fires.
	oversize := pngMagic + strings.Repeat("\x00", maxImageBytes+1-len(pngMagic))
	writeFile(t, filepath.Join(root, "big.png"), oversize)

	if _, err := resolveImageAttachment(root, home, nil, "big.png"); !errors.Is(err, errImageTooLarge) {
		t.Fatalf("oversize image: err = %v, want errImageTooLarge", err)
	}
}

func TestResolveImageAttachment_RejectsOutOfRoot(t *testing.T) {
	root := t.TempDir()
	home := t.TempDir()
	outside := t.TempDir()
	writeFile(t, filepath.Join(outside, "secret.png"), pngMagic+"data")

	// An absolute path outside the project root must be refused fail-closed.
	if _, err := resolveImageAttachment(root, home, nil, filepath.Join(outside, "secret.png")); err == nil {
		t.Fatal("out-of-root image path resolved without error; the root-confinement boundary did not fire")
	}
}

// TestResolveImageAttachment_OutOfRootIsConcreteRejection proves the root-confinement
// and symlink-escape failures are classified as concrete rejections — not
// missing references — so an explicit out-of-root image token is reported in a notice,
// while a genuinely missing in-root name still stays prose.
func TestResolveImageAttachment_OutOfRootIsConcreteRejection(t *testing.T) {
	root := t.TempDir()
	home := t.TempDir()
	outside := t.TempDir()
	writeFile(t, filepath.Join(outside, "secret.png"), pngMagic+"data")

	// Absolute path outside the root: a concrete rejection.
	_, absErr := resolveImageAttachment(root, home, nil, filepath.Join(outside, "secret.png"))
	if !errors.Is(absErr, errImageOutsideRoot) {
		t.Errorf("absolute out-of-root: err = %v, want errImageOutsideRoot", absErr)
	}
	if !isConcreteImageRejection(absErr) {
		t.Errorf("absolute out-of-root: isConcreteImageRejection = false, want true (must be reported, not silently become prose)")
	}

	// In-root symlink whose target escapes the root: also a concrete rejection. The bytes
	// are never read through the link out of the project.
	if err := os.Symlink(filepath.Join(outside, "secret.png"), filepath.Join(root, "link.png")); err != nil {
		t.Fatalf("symlink setup: %v", err)
	}
	_, linkErr := resolveImageAttachment(root, home, nil, "link.png")
	if !errors.Is(linkErr, errImageOutsideRoot) {
		t.Errorf("in-root symlink to outside: err = %v, want errImageOutsideRoot", linkErr)
	}
	if !isConcreteImageRejection(linkErr) {
		t.Errorf("in-root symlink to outside: isConcreteImageRejection = false, want true")
	}

	// A genuinely missing in-root name is not a concrete rejection: it stays prose.
	_, missErr := resolveImageAttachment(root, home, nil, "missing.png")
	if missErr == nil {
		t.Fatal("missing.png resolved without error, want a non-concrete error")
	}
	if isConcreteImageRejection(missErr) {
		t.Errorf("missing in-root name: isConcreteImageRejection = true, want false (must stay prose)")
	}
}

func TestResolveImageAttachment_RejectsCodemeldignored(t *testing.T) {
	root := t.TempDir()
	home := t.TempDir()
	writeFile(t, filepath.Join(root, "secrets", "key.png"), pngMagic+"data")
	writeFile(t, filetools.ProjectCodemeldignorePath(root), "secrets\n")

	if _, err := resolveImageAttachment(root, home, nil, "secrets/key.png"); !errors.Is(err, errImageIgnored) {
		t.Fatalf("codemeldignored image: err = %v, want errImageIgnored", err)
	}
}

func TestImagePlaceholder_NameAndSize(t *testing.T) {
	root := t.TempDir()
	home := t.TempDir()
	// 2048 bytes total → 2 KB in the placeholder (1024-based).
	content := pngMagic + strings.Repeat("\x00", 2048-len(pngMagic))
	writeFile(t, filepath.Join(root, "docs", "diagram.png"), content)

	att, err := resolveImageAttachment(root, home, nil, "docs/diagram.png")
	if err != nil {
		t.Fatalf("resolveImageAttachment error = %v", err)
	}
	// The placeholder uses the basename (not the full project-relative path) and a size
	// derived from the data URI alone, the same path /resume replay takes.
	if got, want := imagePlaceholder(att.imagePart()), "[image: diagram.png (2 KB)]"; got != want {
		t.Errorf("imagePlaceholder = %q, want %q", got, want)
	}
}

func TestHumanBytes(t *testing.T) {
	cases := []struct {
		n    int64
		want string
	}{
		{0, "0 B"},
		{823, "823 B"},
		{1024, "1 KB"},
		{1536, "1.5 KB"},
		{1024 * 1024, "1 MB"},
		{1024*1024 + 512*1024, "1.5 MB"},
	}
	for _, tc := range cases {
		if got := humanBytes(tc.n); got != tc.want {
			t.Errorf("humanBytes(%d) = %q, want %q", tc.n, got, tc.want)
		}
	}
}

func TestResolveImageAttachment_RefusesBlockedPath(t *testing.T) {
	root := realDir(t)
	home := t.TempDir()
	writeFile(t, filepath.Join(root, "private.png"), pngMagic+"data")
	writeFile(t, filepath.Join(root, "public.png"), pngMagic+"data")
	blocked := permissions.NewBlockedPaths(home, []permissions.BlockedEntry{{Path: filepath.Join(root, "private.png"), Source: "test"}})

	if _, err := resolveImageAttachment(root, home, blocked, "private.png"); !errors.Is(err, errImageBlocked) {
		t.Fatalf("blocked image: err = %v, want errImageBlocked", err)
	}
	att, err := resolveImageAttachment(root, home, blocked, "public.png")
	if err != nil {
		t.Fatalf("unblocked sibling: err = %v, want it attached", err)
	}
	if att.mime != "image/png" {
		t.Errorf("unblocked sibling mime = %q, want image/png", att.mime)
	}
}

func TestResolveImageAttachment_BlockedFolderAndPermittedSiblings(t *testing.T) {
	root := realDir(t)
	home := t.TempDir()
	writeFile(t, filepath.Join(root, "vault", "secret.png"), pngMagic+"data")
	writeFile(t, filepath.Join(root, "vault.png"), pngMagic+"data")
	writeFile(t, filepath.Join(root, "photos", "private.png"), pngMagic+"data")
	writeFile(t, filepath.Join(root, "photos", "public.png"), pngMagic+"data")
	if err := os.Chmod(filepath.Join(root, "vault", "secret.png"), 0); err != nil {
		t.Fatal(err)
	}
	blocked := permissions.NewBlockedPaths(home, []permissions.BlockedEntry{
		{Path: filepath.Join(root, "vault"), Source: "test"},
		{Path: filepath.Join(root, "photos", "private.png"), Source: "test"},
	})

	if _, err := resolveImageAttachment(root, home, blocked, "vault/secret.png"); !errors.Is(err, errImageBlocked) {
		t.Fatalf("image in a blocked folder: err = %v, want errImageBlocked before any read", err)
	}
	for _, rel := range []string{"vault.png", "photos/public.png"} {
		att, err := resolveImageAttachment(root, home, blocked, rel)
		if err != nil || att.mime != "image/png" {
			t.Errorf("permitted sibling %s: att = %+v, err = %v; want it attached", rel, att, err)
		}
	}
}

func swapBeforeImageOpen(t *testing.T, swap func() error) {
	t.Helper()
	orig := beforeImageOpen
	t.Cleanup(func() { beforeImageOpen = orig })
	var once sync.Once
	beforeImageOpen = func() {
		once.Do(func() {
			if err := swap(); err != nil {
				t.Errorf("swap: %v", err)
			}
		})
	}
}

func replaceWithSymlink(path, dest string) func() error {
	return func() error {
		if err := os.RemoveAll(path); err != nil {
			return err
		}
		return os.Symlink(dest, path)
	}
}

func pngDataURI(body string) string {
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString([]byte(pngMagic+body))
}

func TestResolveImageAttachment_RefusesSwapAfterChecks(t *testing.T) {
	cases := []struct {
		name string
		swap func(root, outside string) func() error
	}{
		{"final component to a blocked in-project image", func(root, _ string) func() error {
			return replaceWithSymlink(filepath.Join(root, "dir", "photo.png"), filepath.Join(root, "private.png"))
		}},
		{"final component to an out-of-project image", func(root, outside string) func() error {
			return replaceWithSymlink(filepath.Join(root, "dir", "photo.png"), filepath.Join(outside, "photo.png"))
		}},
		{"ancestor folder to an out-of-project folder", func(root, outside string) func() error {
			return replaceWithSymlink(filepath.Join(root, "dir"), outside)
		}},
		{"file to a directory", func(root, _ string) func() error {
			return func() error {
				p := filepath.Join(root, "dir", "photo.png")
				if err := os.Remove(p); err != nil {
					return err
				}
				return os.Mkdir(p, 0o755)
			}
		}},
		{"file to a FIFO", func(root, _ string) func() error {
			return func() error {
				p := filepath.Join(root, "dir", "photo.png")
				if err := os.Remove(p); err != nil {
					return err
				}
				return syscall.Mkfifo(p, 0o600)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := realDir(t)
			outside := realDir(t)
			home := t.TempDir()
			writeFile(t, filepath.Join(root, "dir", "photo.png"), pngMagic+"checked")
			writeFile(t, filepath.Join(root, "private.png"), pngMagic+"private")
			writeFile(t, filepath.Join(outside, "photo.png"), pngMagic+"outside")
			blocked := permissions.NewBlockedPaths(home, []permissions.BlockedEntry{{Path: filepath.Join(root, "private.png"), Source: "test"}})
			swapBeforeImageOpen(t, tc.swap(root, outside))

			type result struct {
				att imageAttachment
				err error
			}
			done := make(chan result, 1)
			go func() {
				att, err := resolveImageAttachment(root, home, blocked, "dir/photo.png")
				done <- result{att, err}
			}()
			select {
			case r := <-done:
				if r.err == nil || r.att.dataURI != "" {
					t.Fatalf("att = %+v, err = %v; want an error and no attachment", r.att, r.err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("resolveImageAttachment blocked on the swapped file")
			}
		})
	}
}

func TestResolveImageAttachment_BlockedCheckCoversRealPath(t *testing.T) {
	root := realDir(t)
	home := t.TempDir()
	writeFile(t, filepath.Join(root, "vault", "secret.png"), pngMagic+"secret")
	photo := filepath.Join(root, "photo.png")
	writeFile(t, photo, pngMagic+"public")
	blocked := permissions.NewBlockedPaths(home, []permissions.BlockedEntry{{Path: filepath.Join(root, "vault"), Source: "test"}})

	orig := resolveImageReal
	t.Cleanup(func() { resolveImageReal = orig })
	swapped := false
	resolveImageReal = func(target, projectRoot string) (string, bool, string) {
		if err := replaceWithSymlink(photo, filepath.Join(root, "vault", "secret.png"))(); err != nil {
			t.Fatal(err)
		}
		real, ok, reason := filetools.ResolveReadFile(target, projectRoot)
		if err := os.Remove(photo); err != nil {
			t.Fatal(err)
		}
		writeFile(t, photo, pngMagic+"public")
		if _, blockedNow := blocked.Current().Blocking(target); blockedNow {
			t.Fatal("target is blocked after the swap back; the target check would refuse it")
		}
		swapped = true
		return real, ok, reason
	}

	att, err := resolveImageAttachment(root, home, blocked, "photo.png")
	if !swapped {
		t.Fatalf("real path never resolved: err = %v", err)
	}
	if !errors.Is(err, errImageBlocked) || att.dataURI != "" {
		t.Fatalf("att = %+v, err = %v; want errImageBlocked and no attachment for a real path under vault", att, err)
	}
}

func TestImageAttachRoutes_AttachNothingFromSwappedFile(t *testing.T) {
	secret := pngDataURI("outside")
	cases := []struct {
		name   string
		attach func(t *testing.T, a *App) []string
	}{
		{"typed path at submit", func(t *testing.T, a *App) []string {
			var gotText []string
			var gotParts [][]sessions.ContentPart
			a.submit = recordingPartsHook(true, &gotText, &gotParts)
			a.input.SetText("see photo.png")
			if !a.submitCurrent() {
				t.Fatal("submitCurrent rejected the prompt")
			}
			if len(gotText) != 1 {
				t.Fatalf("submit hook ran %d times, want 1", len(gotText))
			}
			var got []string
			for _, parts := range gotParts {
				for _, p := range parts {
					got = append(got, string(p.Raw))
				}
			}
			return got
		}},
		{"pasted path", func(t *testing.T, a *App) []string {
			pasteInto(a.input, "photo.png")
			return attachmentURIs(a)
		}},
		{"'@' picker", func(t *testing.T, a *App) []string {
			field, _ := openFilePickerWithRows(t, a, "", "photo.png")
			pressPickerKey(field, tcell.KeyEnter)
			return attachmentURIs(a)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := New(nil)
			root := realDir(t)
			outside := realDir(t)
			a.statusLineState = &statusStateFake{projectRoot: root}
			a.SetHome(t.TempDir())
			writeFile(t, filepath.Join(root, "photo.png"), pngMagic+"checked")
			writeFile(t, filepath.Join(outside, "photo.png"), pngMagic+"outside")
			swap := replaceWithSymlink(filepath.Join(root, "photo.png"), filepath.Join(outside, "photo.png"))
			swapped := false
			swapBeforeImageOpen(t, func() error { swapped = true; return swap() })

			got := tc.attach(t, a)
			if !swapped {
				t.Fatal("the route never reached the image open")
			}
			for _, uri := range got {
				if strings.Contains(uri, secret) {
					t.Fatalf("attachment carries the swapped-in bytes: %s", uri)
				}
			}
			if len(got) != 0 {
				t.Fatalf("attached %d images, want none: %v", len(got), got)
			}
		})
	}
}

func TestSubmitCurrent_ImagePartStoresFilePath(t *testing.T) {
	cases := []struct {
		name     string
		attach   func(t *testing.T, a *App)
		wantFile bool
	}{
		{"typed path", func(_ *testing.T, a *App) { a.input.SetText("see docs/photo.png") }, true},
		{"pasted path", func(_ *testing.T, a *App) { pasteInto(a.input, "docs/photo.png") }, true},
		{"'@' picker", func(t *testing.T, a *App) {
			field, _ := openFilePickerWithRows(t, a, "", "docs/photo.png")
			pressPickerKey(field, tcell.KeyEnter)
		}, true},
		{"clipboard image", func(t *testing.T, a *App) {
			att, err := newClipboardAttachment([]byte(pngMagic + "data"))
			if err != nil {
				t.Fatal(err)
			}
			a.input.addAttachment(att, "Image 1")
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotText []string
			var gotParts [][]sessions.ContentPart
			a := New(recordingPartsHook(true, &gotText, &gotParts))
			root := realDir(t)
			a.statusLineState = &statusStateFake{projectRoot: root}
			a.SetHome(t.TempDir())
			writeFile(t, filepath.Join(root, "docs", "photo.png"), pngMagic+"data")

			tc.attach(t, a)
			if !a.submitCurrent() {
				t.Fatal("submitCurrent rejected the prompt")
			}
			if len(gotParts) != 1 || len(gotParts[0]) != 1 {
				t.Fatalf("submitted parts = %v, want one image part", gotParts)
			}
			var stored map[string]any
			if err := json.Unmarshal(gotParts[0][0].Raw, &stored); err != nil {
				t.Fatal(err)
			}
			got, hasPath := stored["path"]
			if hasPath != tc.wantFile {
				t.Fatalf("stored path = %v (present %v), want present %v", got, hasPath, tc.wantFile)
			}
			if want := filepath.Join(root, "docs", "photo.png"); tc.wantFile && got != want {
				t.Fatalf("stored path = %v, want %q", got, want)
			}
		})
	}
}

func TestImageAttachSwapOnEventLoop_ReturnsAndWarns(t *testing.T) {
	cases := []struct {
		name string
		swap func(root, outside string) func() error
	}{
		{"final component", func(root, outside string) func() error {
			return replaceWithSymlink(filepath.Join(root, "dir", "photo.png"), filepath.Join(outside, "photo.png"))
		}},
		{"ancestor folder", func(root, outside string) func() error {
			return replaceWithSymlink(filepath.Join(root, "dir"), outside)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, stop := newRunningApp(t)
			defer stop()
			root := realDir(t)
			outside := realDir(t)
			a.statusLineState = &statusStateFake{projectRoot: root}
			a.SetHome(t.TempDir())
			writeFile(t, filepath.Join(root, "dir", "photo.png"), pngMagic+"checked")
			writeFile(t, filepath.Join(outside, "photo.png"), pngMagic+"outside")
			swapBeforeImageOpen(t, tc.swap(root, outside))
			filetools.SetSwapReporter(a.ReportSwap)
			t.Cleanup(func() { filetools.SetSwapReporter(nil) })

			var uris []string
			done := make(chan struct{})
			go a.app.QueueUpdate(func() {
				pasteInto(a.input, "dir/photo.png")
				uris = attachmentURIs(a)
				close(done)
			})
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				a.Stop()
				t.Fatal("paste handler did not return after the swap")
			}
			if len(uris) != 0 {
				t.Fatalf("attached %d images, want none", len(uris))
			}
			for deadline := time.Now().Add(5 * time.Second); !strings.Contains(transcriptText(t, a), "was replaced by a symlink"); {
				if time.Now().After(deadline) {
					t.Fatalf("no swap warning in the transcript: %q", transcriptText(t, a))
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}

func attachmentURIs(a *App) []string {
	var uris []string
	for _, att := range a.input.imageAttachments() {
		uris = append(uris, att.dataURI)
	}
	return uris
}
