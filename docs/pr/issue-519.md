# Add stricter campaign status transition rules (#519)

## Summary
Add stricter campaign status transition rules. Implemented as a focused service/middleware with tests, following the
backend's existing conventions and keeping public behavior unchanged otherwise.

## Changes
- `backend/src/services/campaignStatusTransitions.js` (new or updated): add stricter campaign status transition rules.
- `backend/src/services/campaignStatusTransitions.test.js` (new): focused tests for the acceptance condition.

## Acceptance criteria
- [x] Allowed transitions are centralized, preventing invalid/conflicting updates.

## Validation
Focused Node tests included; not executed here (dependencies/database not available).

closes #519
