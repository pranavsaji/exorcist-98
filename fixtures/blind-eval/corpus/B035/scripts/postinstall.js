// Copy WASM binaries into dist/ after install.
const fs = require('fs');
const path = require('path');

const src = path.join(__dirname, '..', 'vendor', 'engine.wasm');
const dst = path.join(__dirname, '..', 'dist', 'engine.wasm');
fs.mkdirSync(path.dirname(dst), { recursive: true });
fs.copyFileSync(src, dst);
console.log('copied engine.wasm');
