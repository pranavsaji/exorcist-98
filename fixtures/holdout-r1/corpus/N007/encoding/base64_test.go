package encoding

import (
	"encoding/base64"
	"testing"
)

// RFC 4648 section 10 test vectors.
var vectors = map[string]string{
	"":       "",
	"f":      "Zg==",
	"fo":     "Zm8=",
	"foo":    "Zm9v",
	"foob":   "Zm9vYg==",
	"fooba":  "Zm9vYmE=",
	"foobar": "Zm9vYmFy",
}

func TestEncode(t *testing.T) {
	for in, want := range vectors {
		if got := base64.StdEncoding.EncodeToString([]byte(in)); got != want {
			t.Errorf("encode(%q) = %q, want %q", in, got, want)
		}
	}
}
