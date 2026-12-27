package provider

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/openai/openai-go/v3"
	"github.com/openai/openai-go/v3/option"
	"github.com/openai/openai-go/v3/packages/ssestream"
	"github.com/tidwall/gjson"
)

// regexp panics on a program of a few million instructions, and a pattern has at most about one per
// byte. Only a credential of many kilobytes gets here; all text is hidden then.
const maxCredentialPattern = 1 << 20

func newCredentialRedactor(authValue, apiKey string) func(string) string {
	// net/http trims header values, so an echoed credential lacks the outer whitespace.
	authValue, apiKey = strings.Trim(authValue, " \t\r\n"), strings.Trim(apiKey, " \t\r\n")
	// The default header of a provider without a key is a bare scheme, not a credential.
	if apiKey == "" && authValue == "Bearer" {
		authValue = ""
	}
	var kept, patterns []string
	for _, secret := range []string{authValue, apiKey} {
		if secret != "" {
			kept = append(kept, secret)
		}
	}
	if len(kept) == 0 {
		return func(s string) string { return s }
	}
	slices.SortStableFunc(kept, func(a, b string) int { return cmp.Compare(len(b), len(a)) })
	for _, secret := range kept {
		patterns = append(patterns, credentialPattern(secret))
	}
	pattern := strings.Join(patterns, "|")
	if len(pattern) > maxCredentialPattern {
		return func(string) string { return redactedPlaceholder }
	}
	re := regexp.MustCompile(pattern)
	return func(s string) string {
		return runesToBytes(re.ReplaceAllLiteralString(bytesToRunes(s), redactedPlaceholder))
	}
}

// regexp reads every invalid UTF-8 byte as U+FFFD, so matching runs on text with one rune per byte.
func bytesToRunes(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := range len(s) {
		b.WriteRune(rune(s[i]))
	}
	return b.String()
}

func runesToBytes(s string) string {
	b := make([]byte, 0, len(s))
	for _, r := range s {
		b = append(b, byte(r))
	}
	return string(b)
}

func credentialPattern(secret string) string {
	var b strings.Builder
	afterStart := false
	for secret != "" {
		if run := len(secret) - len(strings.TrimLeft(secret, `\`)); run > 0 {
			secret = secret[run:]
			pair := `(?:\\\\)+`
			if !afterStart || secret == "" {
				// More pairs next to the start or end of the secret belong to the surrounding text.
				pair = `\\\\`
			}
			unit := `(?:\\+u005[cC]|` + pair + `|\\)`
			// Repeated text instead of {n}, which regexp limits to 1000.
			each := strings.Repeat(unit, run)
			if secret == "" {
				// Whole JSON escapes, then whole pairs, come first so that a backslash escaping the
				// character after the secret stays in place and the surrounding JSON remains valid.
				each = `(?:` + strings.Join([]string{
					strings.Repeat(`(?:(?:\\\\)+u005[cC]|\\(?:\\|u005[cC]))`, run),
					strings.Repeat(unit, run-1) + `\\+u005[cC]`,
					strings.Repeat(`\\\\`, (run+1)/2) + strings.Repeat(`(?:\\\\)?`, run/2),
					each,
				}, `|`) + `)`
			}
			b.WriteString(each)
			continue
		}
		r, size := utf8.DecodeRuneInString(secret)
		first := secret[0]
		literal := regexp.QuoteMeta(bytesToRunes(secret[:size]))
		secret = secret[size:]
		switch r {
		case '"', '/':
			if afterStart {
				literal = `\\*` + literal
			} else {
				literal = `\\?` + literal
			}
		case '\t':
			literal = `\t|\\+t`
		case utf8.RuneError:
			if size == 1 {
				literal += `|` + bytesToRunes(string(utf8.RuneError))
			}
		}
		b.WriteString(`(?:` + literal + `|`)
		for _, unit := range utf16.AppendRune(nil, r) {
			fmt.Fprintf(&b, `\\+u(?i:%04x)`, unit)
		}
		// Errors that quote text with %q write these bytes and runes in Go's own escapes.
		if size == 1 {
			fmt.Fprintf(&b, `|\\+x(?i:%02x)`, first)
		} else if r > 0xFFFF {
			fmt.Fprintf(&b, `|\\+U(?i:%08x)`, r)
		}
		b.WriteString(`)`)
		afterStart = true
	}
	return b.String()
}

type redactedError struct {
	text string
	err  error
}

func (e *redactedError) Error() string { return e.text }

func (e *redactedError) Unwrap() error { return e.err }

func redactError(err error, redact func(string) string) error {
	original := err.Error()
	text := redact(original)
	if text == original {
		return err
	}
	return &redactedError{text: text, err: err}
}

func redactStreamBodyErrors(redact func(string) string) option.Middleware {
	return func(req *http.Request, next option.MiddlewareNext) (*http.Response, error) {
		res, err := next(req)
		if err != nil || res == nil || res.StatusCode < 200 || res.StatusCode >= 300 {
			return res, err
		}
		res.Body = &errorRedactingBody{body: res.Body, redact: redact}
		return res, nil
	}
}

type errorRedactingBody struct {
	body   io.ReadCloser
	redact func(string) string
}

func (b *errorRedactingBody) Read(p []byte) (int, error) {
	n, err := b.body.Read(p)
	// Not errors.Is: an error that wraps io.EOF can quote the credential.
	if err == nil || err == io.EOF {
		return n, err
	}
	return n, redactError(err, b.redact)
}

func (b *errorRedactingBody) Close() error {
	if err := b.body.Close(); err != nil {
		return redactError(err, b.redact)
	}
	return nil
}

func newErrorRedactingStream(res *http.Response, redact func(string) string) *ssestream.Stream[openai.ChatCompletionChunk] {
	return ssestream.NewStream[openai.ChatCompletionChunk](&errorRedactingDecoder{Decoder: ssestream.NewDecoder(res), redact: redact}, nil)
}

type errorRedactingDecoder struct {
	ssestream.Decoder
	redact func(string) string
	done   bool
	err    error
}

func (d *errorRedactingDecoder) Next() bool {
	if !d.Decoder.Next() {
		return false
	}
	event := d.Event()
	if d.done || bytes.HasPrefix(event.Data, []byte("[DONE]")) {
		d.done = true
		return true
	}
	result := gjson.GetBytes(event.Data, "error")
	if !result.Exists() {
		// The SDK returns its own decode error, which can quote the event, without asking this decoder.
		if err := json.Unmarshal(event.Data, &openai.ChatCompletionChunk{}); err != nil {
			d.err = redactError(err, d.redact)
			return false
		}
		return true
	}
	// The SDK cannot build this error from scrubbed data: the key "error" would hide the field it looks for.
	d.err = &ssestream.StreamError{
		Message: d.redact("received error while streaming: " + result.String()),
		Event:   ssestream.Event{Type: event.Type, Data: []byte(d.redact(string(event.Data)))},
	}
	return false
}

func (d *errorRedactingDecoder) Err() error {
	if d.err != nil {
		return d.err
	}
	if err := d.Decoder.Err(); err != nil {
		return redactError(err, d.redact)
	}
	return nil
}
