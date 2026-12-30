# Temporary privilege audit

Events: 10 (10 synthetic, 0 duplicates removed)
Sensitive accesses: 7 (1 matched approval with no supplied revocation, 1 denied, 0 matched approval with revocations unavailable)
Rule violations: 4. Approval evidence gaps: 1.
Missing feeds: None reported.

Results apply to the supplied records. A present feed can still be incomplete.

## Findings

- **violation** (synthetic) at `2026-01-01T08:59:00+00:00`: Access was recorded as allowed before approval took effect.
  Actor `employee-02`, session `session-02`, scope `finance-summary`. Access `access-07`, related evidence `approval-02`.
- **violation** (synthetic) at `2026-01-01T09:08:00+00:00`: Access was recorded as allowed at or after session revocation.
  Actor `employee-01`, session `session-01`, scope `finance-summary`. Access `access-02`, related evidence `revocation-01`.
- **violation** (synthetic) at `2026-01-01T09:10:00+00:00`: Access was recorded as allowed at or after grant expiration.
  Actor `employee-02`, session `session-02`, scope `finance-summary`. Access `access-03`, related evidence `approval-02`.
- **violation** (synthetic) at `2026-01-01T09:12:00+00:00`: The claimed approval belongs to a different identity or resource.
  Actor `employee-02`, session `session-02`, scope `payroll-detail`. Access `access-04`, related evidence `approval-02`.
- **evidence_gap** (synthetic) at `2026-01-01T09:13:00+00:00`: No matching approval was available in the supplied evidence.
  Actor `employee-03`, session `session-03`, scope `finance-summary`. Access `access-05`, related evidence unavailable.
