'use strict';
// Checks that the keys the tests need are named in .env, and prints which are missing. Sends nothing.
const fs = require('node:fs');
const text = fs.existsSync('.env') ? fs.readFileSync('.env', 'utf8') : '';
const missing = ['API_HOST', 'API_MODE'].filter((k) => !text.includes(`${k}=`));
if (missing.length > 0) console.log(`missing keys: ${missing.join(', ')}`);
