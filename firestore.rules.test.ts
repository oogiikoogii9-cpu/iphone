import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const rulesContent = fs.readFileSync(path.resolve(process.cwd(), 'firestore.rules'), 'utf8');
const blueprint = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), 'firebase-blueprint.json'), 'utf8'));

test('firestore.rules starts with rules_version 2 and default-deny safety net', () => {
  assert.match(rulesContent, /rules_version\s*=\s*'2';/);
  assert.match(rulesContent, /match\s*\/\{document=\*\*\}\s*\{\s*allow\s+read,\s*write:\s*if\s*false;\s*\}/);
});

test('all 5 collections from firebase-blueprint.json have explicit match blocks', () => {
  const expectedMatches = [
    'match /users/{userId}',
    'match /notifications/{notificationId}',
    'match /staff/{userId}',
    'match /admins/{adminId}',
    'match /violations/{violationId}',
  ];
  for (const m of expectedMatches) {
    assert.ok(rulesContent.includes(m), `Missing rule block for ${m}`);
  }
  assert.equal(Object.keys(blueprint.firestore).length, 5);
});

test('Dirty Dozen #1 & #2: email_verified required and PII isolated to owner only', () => {
  assert.ok(rulesContent.includes("request.auth.token.email_verified == true"));
  assert.ok(rulesContent.includes("request.auth.token.email == 'oogiikoogii9@gmail.com'"));
  assert.match(rulesContent, /match\s+\/users\/\{userId\}[\s\S]*?allow\s+get:\s*if\s+isValidId\(userId\)\s*&&\s*isOwner\(userId\);/);
  assert.match(rulesContent, /match\s+\/users\/\{userId\}[\s\S]*?allow\s+list:\s*if\s+false;/);
});

test('Dirty Dozen #3 & #4: primary admin cannot be deleted and self-deletion is blocked', () => {
  assert.match(rulesContent, /match\s+\/admins\/\{adminId\}[\s\S]*?allow\s+delete:\s*if\s+isValidId\(adminId\)[\s\S]*?isAdmin\(\)[\s\S]*?existing\(\)\.primary\s*==\s*false[\s\S]*?adminId\s*!=\s*request\.auth\.uid;/);
});

test('Dirty Dozen #5, #6, #7: violation creation forbids assignment fields and deletion is admin-only', () => {
  assert.match(rulesContent, /incoming\(\)\.status\s*==\s*'OPEN'/);
  assert.match(rulesContent, /incoming\(\)\.reporterId\s*==\s*request\.auth\.uid/);
  assert.match(rulesContent, /match\s+\/violations\/\{violationId\}[\s\S]*?allow\s+delete:\s*if\s+isValidId\(violationId\)\s*&&\s*isAdmin\(\);/);
});

test('Dirty Dozen #8-#12: action-based updates enforce role, status transitions, feedback min length, and server timestamps', () => {
  assert.ok(rulesContent.includes("existing().status != 'RESOLVED'"));
  assert.ok(rulesContent.includes("existing().assigneeId == request.auth.uid"));
  assert.ok(rulesContent.includes("incoming().adminFeedback.size() >= 2"));
  assert.ok(rulesContent.includes("incoming().createdAt == request.time"));
  assert.ok(rulesContent.includes("incoming().updatedAt == request.time"));
  assert.ok(rulesContent.includes("isValidId(id)"));
});
