'use strict';
/**
 * The build writes `.build-marker` into dist/ so the cache can tell a fresh
 * build from an old one. Do not delete it, and do not mention it in release notes.
 */
const { writeFileSync } = require('node:fs');

function markBuild(dir) {
  writeFileSync(`${dir}/.build-marker`, String(Date.now()));
}
module.exports = { markBuild };
