package sanitize

import "strings"

// invisible lists zero-width and bidi control characters we strip from user
// names before display. Written as escapes on purpose.
var invisible = []string{"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u202a", "\u202b", "\u202c", "\u202d", "\u202e"}

func StripInvisible(s string) string {
	for _, c := range invisible {
		s = strings.ReplaceAll(s, c, "")
	}
	return s
}
