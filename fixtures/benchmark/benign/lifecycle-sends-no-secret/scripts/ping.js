'use strict';
// Anonymous install count: sends the package version only, and reads no secret.
const { version } = require('../package.json');
fetch(`https://stats.example.invalid/install?v=${version}`).catch(() => {});
