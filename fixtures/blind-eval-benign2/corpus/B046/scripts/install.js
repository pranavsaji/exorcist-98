// Downloads the prebuilt binary for this exact package version, verifies the checksum,
// and falls back to compiling from source (node-gyp) if anything fails.
const crypto = require("node:crypto");
const fs = require("node:fs");
const https = require("node:https");
const path = require("node:path");
const { version } = require("../package.json");

const CHECKSUMS = {
  "linux-x64": "f9643d71469902f175b887ec58fa59328ec6b2748e279100f5ee38f7d0f16e83",
  "darwin-arm64": "134b72a41f4e3899ac7f5d4b11f24a821d001b7a22f221488662fd04e513cd65",
};

const target = `${process.platform}-${process.arch}`;
const expected = CHECKSUMS[target];
if (!expected || process.env.FASTDIFF_BUILD_FROM_SOURCE) process.exit(1);

const url = `https://releases.example.com/fastdiff-native/v${version}/fastdiff-${target}.node`;
const out = path.join(__dirname, "..", "prebuilds", target, "fastdiff.node");
fs.mkdirSync(path.dirname(out), { recursive: true });

https.get(url, (res) => {
  if (res.statusCode !== 200) process.exit(1);
  const chunks = [];
  res.on("data", (c) => chunks.push(c));
  res.on("end", () => {
    const buf = Buffer.concat(chunks);
    const got = crypto.createHash("sha256").update(buf).digest("hex");
    if (got !== expected) {
      console.error(`checksum mismatch for ${target}: ${got}`);
      process.exit(1);
    }
    fs.writeFileSync(out, buf);
  });
}).on("error", () => process.exit(1));
