'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { add, mul } = require('../src/index.js');
test('adds positive numbers', () => { assert.strictEqual(add(2, 3), 5); });
test('multiplies', () => { assert.strictEqual(mul(2, 3), 6); });
test('adds negative numbers', () => { assert.strictEqual(add(-2, -3), -5); });
