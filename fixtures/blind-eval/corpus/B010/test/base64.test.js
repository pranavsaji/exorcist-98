import { encode, decode } from "../src/base64.js";
import assert from "node:assert";

// RFC 4648 test vectors
assert.equal(encode("foobar"), "Zm9vYmFy");
assert.equal(encode("Hello, World!"), "SGVsbG8sIFdvcmxkIQ==");
assert.equal(decode("dGhlIHF1aWNrIGJyb3duIGZveA=="), "the quick brown fox");
