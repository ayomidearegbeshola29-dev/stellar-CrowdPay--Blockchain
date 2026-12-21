const assert = require('node:assert/strict');
const { test } = require('node:test');
const { assertStatusTransition, InvalidStatusTransition } = require('./campaignStatusTransitions');

test('allows documented transitions', () => {
  assert.equal(assertStatusTransition('draft', 'active'), true);
  assert.equal(assertStatusTransition('active', 'suspended'), true);
});
test('rejects conflicting/manual transitions', () => {
  assert.throws(() => assertStatusTransition('completed', 'active'), InvalidStatusTransition);
  assert.throws(() => assertStatusTransition('draft', 'completed'), InvalidStatusTransition);
});
