import { decodeUnverified, verify } from "./jwt";

// Signed with TEST_SECRET below; only valid in this test suite.
const TEST_SECRET = "unit-test-secret-not-used-anywhere";
const TOKEN =
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
  "eyJzdWIiOiJ1c2VyXzEyMyIsInJvbGUiOiJ2aWV3ZXIiLCJpYXQiOjE3NjcyMjU2MDAsImV4cCI6MTc2NzIyOTIwMH0." +
  "xDduMLBOk1zj-JZi2am2lEW-2KvJHUo4P0WXwnuDpws";

test("decodes claims without verifying", () => {
  expect(decodeUnverified(TOKEN).payload).toMatchObject({ sub: "user_123", role: "viewer" });
});

test("rejects a token with a bad signature", async () => {
  await expect(verify(TOKEN, TEST_SECRET)).rejects.toThrow("invalid signature");
});
