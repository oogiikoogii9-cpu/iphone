# Security Specification — СПК ХАБЭА Firestore Rules

## 1. Data Invariants
1. **Organization Scoping**: All records belong strictly to `organizationId == "selenge_polytechnic"`.
2. **PII Isolation**: `/users/{userId}` holds `email` and is readable/writable ONLY by its owner (`request.auth.uid == userId`). `/staff/{userId}` omits `email` and is listed only via `organizationId == "selenge_polytechnic" && active == true`.
3. **Verified Identity**: All writes require `request.auth != null && request.auth.token.email_verified == true`.
4. **Super Admin Protection**: `oogiikoogii9@gmail.com` with `email_verified == true` is the primary super admin. `/admins/{adminId}` with `primary == true` can NEVER be deleted, and an admin cannot delete themselves.
5. **Creation Purity**: Creating a `/violations/{violationId}` document must have `status == "OPEN"`, `reporterId == request.auth.uid`, and MUST NOT include `assigneeId`, `dueDateMillis`, `verifiedById`, `adminFeedback`, or resolution fields.
6. **Strict Workflow Transitions**:
   - Assign (`OPEN` or `IN_PROGRESS` -> `IN_PROGRESS`): Admin ONLY.
   - Submit Resolution (`IN_PROGRESS` -> `PENDING_REVIEW`): Assigned staff (`existing().assigneeId == request.auth.uid`) ONLY.
   - Verify (`PENDING_REVIEW` -> `RESOLVED`): Admin ONLY.
   - Return (`PENDING_REVIEW` -> `IN_PROGRESS` with `adminFeedback` >= 2 chars): Admin ONLY.
   - Delete violation: Admin ONLY (even the original reporter is denied).
7. **Terminal State Locking**: Once `status == "RESOLVED"`, non-admins can never modify the violation.
8. **Temporal Integrity**: `createdAt == request.time` on create; `updatedAt == request.time` on create and update; `createdAt` and `reporterId` are immutable after creation.

## 2. The "Dirty Dozen" Adversarial Payloads (Must Return PERMISSION_DENIED)
1. **Unverified Email Admin Spoof**: Token has `email: "oogiikoogii9@gmail.com"`, `email_verified: false` attempting to create `/admins/{uid}` or assign a violation.
2. **PII Cross-Read**: Staff user B attempting `get /users/{userA}` to read user A's email.
3. **Self-Privilege Escalation**: Regular staff user attempting `create /admins/{selfUid}` with `primary: false`.
4. **Primary Admin Deletion**: Secondary admin attempting `delete /admins/{primaryAdminUid}` where `primary == true`.
5. **Violation Create with Pre-Assigned Fields**: Regular staff creating `/violations/{id}` with `assigneeId` or `status: "RESOLVED"`.
6. **Shadow Field Injection on Create**: Creating `/violations/{id}` with extra field `isApproved: true`.
7. **Reporter Deleting Own Violation**: Non-admin reporter attempting `delete /violations/{id}` on their own report.
8. **Non-Admin Assigning Staff**: Regular staff attempting `update /violations/{id}` to set `assigneeId` and `status: "IN_PROGRESS"`.
9. **Wrong Staff Submitting Resolution**: Staff C (not `assigneeId`) attempting `update /violations/{id}` to set `resolutionNote` and `status: "PENDING_REVIEW"`.
10. **Staff Approving Own Resolution**: Assigned staff attempting `update /violations/{id}` to set `status: "RESOLVED"` and `verifiedById`.
11. **Return Without Feedback**: Admin attempting to return `PENDING_REVIEW` -> `IN_PROGRESS` with `adminFeedback: "x"` (< 2 chars).
12. **Client Timestamp Forgery / ID Poisoning**: Creating a violation with a 200-char invalid document ID or client-forged `createdAt` timestamp != `request.time`.
