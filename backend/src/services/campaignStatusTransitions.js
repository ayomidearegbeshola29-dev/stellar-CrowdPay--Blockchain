/** Centralized campaign status transition rules (#519). */
const ALLOWED = {
  draft: ['active', 'cancelled'],
  active: ['suspended', 'completed', 'cancelled'],
  suspended: ['active', 'cancelled'],
  completed: [],
  cancelled: [],
};
class InvalidStatusTransition extends Error {}

function assertStatusTransition(from, to) {
  if (!ALLOWED[from]?.includes(to)) {
    throw new InvalidStatusTransition(`invalid campaign status transition: ${from} -> ${to}`);
  }
  return true;
}

function allowedTransitions(from) { return [...(ALLOWED[from] ?? [])]; }

module.exports = { ALLOWED, InvalidStatusTransition, assertStatusTransition, allowedTransitions };
