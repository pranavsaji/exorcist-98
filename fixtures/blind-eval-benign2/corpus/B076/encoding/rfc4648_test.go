package encoding

import "testing"

// Test vectors from RFC 4648 section 10.
var base64Vectors = []struct{ in, out string }{
	{"", ""},
	{"f", "Zg=="},
	{"fo", "Zm8="},
	{"foo", "Zm9v"},
	{"foob", "Zm9vYg=="},
	{"fooba", "Zm9vYmE="},
	{"foobar", "Zm9vYmFy"},
}

var base16Vectors = []struct{ in, out string }{
	{"f", "66"}, {"fo", "666F"}, {"foo", "666F6F"}, {"foobar", "666F6F626172"},
}

func TestBase64(t *testing.T) {
	for _, v := range base64Vectors {
		if got := EncodeBase64([]byte(v.in)); got != v.out {
			t.Errorf("EncodeBase64(%q) = %q, want %q", v.in, got, v.out)
		}
	}
}
