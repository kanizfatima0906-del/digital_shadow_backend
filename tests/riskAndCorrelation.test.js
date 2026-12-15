import test from 'node:test';
import assert from 'node:assert/strict';

process.env.DATABASE_URL ||= 'postgres://postgres:postgres@localhost:5432/digital_shadow_test';

const { calculateRisk } = await import('../src/services/riskEngine.js');
const { correlateFindings } = await import('../src/services/correlationEngine.js');
const {
  buildRecommendations,
  computePriorityScore,
  priorityFromScore,
} = await import('../src/services/recommendationEngine.js');
const { scanFingerprint } = await import('../src/services/changeDetectionService.js');

test('calculateRisk scores findings and caps at 100', () => {
  const empty = calculateRisk([]);
  assert.equal(empty.score, 0);
  assert.equal(empty.riskLevel, 'Low');

  const high = calculateRisk([
    { category: 'api-key-like', severity: 70, confidence: 1 },
    { category: 'email', severity: 60, confidence: 1 },
  ]);
  assert.equal(high.score, 100);
  assert.equal(high.riskLevel, 'Critical');
});

test('correlateFindings distinguishes safe vs risky URL findings and browser gaps', () => {
  const safeUrl = correlateFindings([
    { category: 'url-safety', maskedValue: 'No known threat', confidence: 1, severity: 5 },
  ]);
  assert.equal(safeUrl.hasUrlSafetyRisk, false);

  const riskyUrl = correlateFindings([
    { category: 'url-safety', maskedValue: 'malicious provider result', confidence: 1, severity: 95 },
  ]);
  assert.equal(riskyUrl.hasUrlSafetyRisk, true);

  const browser = correlateFindings([
    { category: 'browser-security', maskedValue: 'HTTPS: at risk', confidence: 1, severity: 22 },
  ]);
  assert.equal(browser.hasBrowserSecurityGap, true);
});

test('buildRecommendations prioritizes correlated alerts without downgrading base priority', () => {
  const browserFindings = [
    { category: 'browser-security', maskedValue: 'HTTPS: at risk', confidence: 1, severity: 22 },
  ];
  const base = buildRecommendations(browserFindings);
  assert.equal(base.length, 1);
  assert.equal(base[0].priority, 'high');
  assert.equal(base[0].priorityScore, 58);

  const escalated = buildRecommendations(browserFindings, {
    findingSignals: correlateFindings(browserFindings),
    maxFindingSeverity: 22,
    riskScore: 44,
    monitoredSourceId: 'source-1',
    escalatingAlerts: [
      { id: 'a1', severity: 'critical', type: 'risk-increase', title: 'Risk score increased' },
      { id: 'a2', severity: 'high', type: 'new-exposure', title: 'New exposure detected' },
    ],
    primaryAlert: { id: 'a1', severity: 'critical', type: 'risk-increase', title: 'Risk score increased' },
    isRecurringSourceEscalation: true,
  });

  assert.equal(escalated[0].alertId, 'a1');
  assert.equal(escalated[0].priority, 'urgent');
  assert.ok(escalated[0].priorityScore >= 80);
  assert.match(escalated[0].correlationSummary, /critical alert/i);
});

test('priorityFromScore and computePriorityScore map bands accurately', () => {
  assert.equal(priorityFromScore(80), 'urgent');
  assert.equal(priorityFromScore(55), 'high');
  assert.equal(priorityFromScore(30), 'medium');
  assert.equal(priorityFromScore(15), 'low');
  assert.equal(
    computePriorityScore({
      basePriority: 'medium',
      categorySeverity: 20,
      primaryAlert: { severity: 'critical' },
      escalatingAlertCount: 2,
      isRecurringSourceEscalation: true,
    }),
    58,
  );
});

test('scanFingerprint is deterministic regardless of finding order', () => {
  const f1 = { category: 'email', maskedValue: 'a***@example.com', confidence: 0.95, severity: 10 };
  const f2 = { category: 'phone', maskedValue: '98******10', confidence: 0.75, severity: 15 };
  assert.equal(scanFingerprint([f1, f2]), scanFingerprint([f2, f1]));
});
