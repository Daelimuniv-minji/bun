# Security Specification: Lost & Found Registry (`lost_items`)

## 1. Data Invariants
1. Every document in `/lost_items/{itemId}` MUST have a valid alphanumeric/underscore/hyphen `itemId` (`^[a-zA-Z0-9_\-]+$`, max 128 chars).
2. Only authenticated, email-verified users (`request.auth != null && request.auth.token.email_verified == true`) can create or update documents.
3. A user can only `get`, `list`, `create`, and `update` their own `lost_items` (`ownerId == request.auth.uid`).
4. On `create`, `status` MUST start as `'보관중'`, and `createdAt` / `updatedAt` MUST equal `request.time`.
5. On `update`, only the `[반환완료]` transition (`'보관중'` -> `'반환완료'`) is allowed, touching ONLY `['status', 'updatedAt']`, with `updatedAt == request.time`, and `ownerId` / `createdAt` immutable.
6. Terminal state lock: Once `status == '반환완료'`, no further updates are permitted.
7. Exact key allowlist (`hasAll` + `hasOnly`) blocks any shadow/ghost fields, and strict string length bounds prevent payload exhaustion.

## 2. The "Dirty Dozen" Payloads (Expected: PERMISSION_DENIED)
1. **Unauthenticated Create**: Create `/lost_items/item1` with `request.auth == null`.
2. **Unverified Email Create**: Create `/lost_items/item1` with `email_verified: false`.
3. **Identity Spoofing**: Create `/lost_items/item1` with `ownerId: "victim-uid"` while signed in as `"attacker-uid"`.
4. **Shadow / Ghost Field**: Create `/lost_items/item1` including an extra key `isAdmin: true`.
5. **Initial State Shortcutting**: Create `/lost_items/item1` with `status: "반환완료"` instead of `'보관중'`.
6. **Client Timestamp Forgery (Create)**: Create `/lost_items/item1` with client-supplied past timestamp for `createdAt` instead of `request.time`.
7. **Resource Exhaustion (itemName > 100 chars)**: Create `/lost_items/item1` with 150-char `itemName`.
8. **Path Variable Poisoning**: Create `/lost_items/bad$id!@#` with invalid characters in `itemId`.
9. **Unauthorized List Scrape**: List `/lost_items` without scoping `where('ownerId', '==', uid)`.
10. **Cross-Owner Update**: Update another user's `/lost_items/otherItem` to `'반환완료'`.
11. **Terminal State Revert**: Update a document whose `existing().status == '반환완료'` back to `'보관중'`.
12. **Mutate Immutable Field on Update**: Update `itemName` or `ownerId` alongside `status: '반환완료'`.
