'use strict';
// A local fixture server for the tests: it listens, it does not call out.
const http = require('node:http');
http.createServer((req, res) => res.end('ok')).listen(0, '127.0.0.1');
