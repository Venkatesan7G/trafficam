package peek

import (
	"bytes"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Venkatesan7G/trafficam/internal/event"
)

// Kinds of captured text, as shown to the user.
const (
	KindEncrypted = "encrypted"
	KindHandshake = "handshake" // the readable start of an encrypted connection
	KindLookup    = "lookup"    // DNS
	KindText      = "text"
	KindBinary    = "binary"
)

// classify says what the start of a payload looks like.
func classify(proto event.Proto, localPort, remotePort uint16, b []byte) string {
	port := func(p uint16) bool { return localPort == p || remotePort == p }
	switch {
	case port(53) || port(5353) || port(5355):
		return KindLookup
	case proto == event.TCP && len(b) >= 3 && b[0] == 22 && b[1] == 3:
		return KindHandshake
	case proto == event.TCP && len(b) >= 3 && b[0] >= 20 && b[0] <= 23 && b[1] == 3:
		return KindEncrypted
	case proto == event.UDP && port(443): // QUIC
		return KindEncrypted
	case bytes.HasPrefix(b, []byte("SSH-")):
		return KindHandshake
	}
	if mostlyText(b) {
		return KindText
	}
	// The middle of a long encrypted message has no marker of its own, so go
	// by the ports that only carry encrypted traffic.
	for _, p := range []uint16{443, 22, 465, 853, 993, 995, 8443} {
		if port(p) {
			return KindEncrypted
		}
	}
	return KindBinary
}

func mostlyText(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	good, total := 0, 0
	for len(b) > 0 {
		r, n := utf8.DecodeRune(b)
		total += n
		if r != utf8.RuneError && (unicode.IsPrint(r) || r == '\n' || r == '\r' || r == '\t') {
			good += n
		}
		b = b[n:]
	}
	return good*100 >= total*90
}

// render turns raw bytes into text that is safe to show: readable characters
// stay, everything else becomes a middle dot. For anything that is not text,
// only plain ASCII counts as readable, because random bytes often happen to
// form letters of some alphabet.
func render(b []byte, kind string) string {
	var sb strings.Builder
	for len(b) > 0 {
		r, n := rune(b[0]), 1
		if kind == KindText {
			r, n = utf8.DecodeRune(b)
		}
		switch {
		case kind == KindText && (r == '\n' || r == '\t'):
			sb.WriteRune(r)
		case kind == KindText && r == '\r':
		case kind != KindText && r >= ' ' && r < 0x7f:
			sb.WriteRune(r)
		case kind == KindText && r != utf8.RuneError && unicode.IsPrint(r):
			sb.WriteRune(r)
		default:
			sb.WriteRune('·')
		}
		b = b[n:]
	}
	return hideSecrets(sb.String())
}

const hidden = "[hidden]"

// secretRules find passwords and sign-in tokens in unencrypted traffic. This
// is a best effort: it knows the common formats, not every program's own.
var secretRules = []*regexp.Regexp{
	// HTTP headers
	regexp.MustCompile(`(?im)^((?:proxy-)?authorization|cookie|set-cookie|x-[a-z-]*(?:key|token|auth)[a-z-]*)([ \t]*:[ \t]*)([^\n]+)`),
	// name=value in links and forms, "name": "value" in JSON
	regexp.MustCompile(`(?i)([a-z0-9_-]*(?:passw(?:or)?d|passwd|pwd|passphrase|secret|token|api_?key|session_?id|credential)[a-z0-9_-]*)(=)([^&\s"']+)`),
	regexp.MustCompile(`(?i)("[a-z0-9_-]*(?:passw(?:or)?d|passwd|pwd|passphrase|secret|token|api_?key|session_?id|credential)[a-z0-9_-]*")(\s*:\s*)("(?:[^"\\]|\\.)*"?|[^,}\s]+)`),
	// mail and file transfer sign-in commands
	regexp.MustCompile(`(?im)^(pass|auth[ \t]+[a-z0-9-]+)([ \t]+)([^\n]+)`),
	regexp.MustCompile(`(?im)^([a-z0-9.]+[ \t]+login)([ \t]+)([^\n]+)`),
}

func hideSecrets(s string) string {
	for _, re := range secretRules {
		s = re.ReplaceAllString(s, "${1}${2}"+hidden)
	}
	return s
}
