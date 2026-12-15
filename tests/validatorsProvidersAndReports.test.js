import test from 'node:test';
import assert from 'node:assert/strict';

process.env.DATABASE_URL ||= 'postgres://postgres:postgres@localhost:5432/digital_shadow_test';

const { validateScan } = await import('../src/validators/scanValidator.js');
const { emailHash, maskEmail, checkEmailExposure } = await import('../src/providers/emailExposureProvider.js');
const { normalizeUrl, urlHash, checkUrlReputation } = await import('../src/providers/urlReputationProvider.js');
const {
  escapeCsvCell,
  toCsv,
  buildMaskedScanReport,
  buildWorkspaceSummaryReport,
} = await import('../src/services/reportService.js');
const {
  computeNextCheckAt,
  isBackgroundSchedulerEnabled,
  startBackgroundScheduler,
  stopBackgroundScheduler,
  getSchedulerConfig,
} = await import('../src/services/schedulerService.js');

test('validateScan accepts supported types including browser and rejects malformed findings', () => {
  assert.equal(validateScan({
    fileName: 'notes.txt',
    fileType: 'txt',
    findings: [],
  }).valid, true);

  assert.equal(validateScan({
    fileName: 'Default browser profile',
    fileType: 'browser',
    findings: [{ category: 'browser-security', maskedValue: 'Cookies: needs review', confidence: 1, severity: 10 }],
  }).valid, true);

  assert.equal(validateScan({
    fileName: 'bad.exe',
    fileType: 'exe',
    findings: [],
  }).valid, false);

  assert.equal(validateScan({
    fileName: 'notes.txt',
    fileType: 'txt',
    findings: [{ category: 'email', maskedValue: 'x', confidence: 2, severity: 10 }],
  }).valid, false);
});

test('emailExposureProvider hashes and masks emails deterministically in mock mode', async () => {
  process.env.EMAIL_EXPOSURE_PROVIDER = 'mock';
  assert.equal(emailHash('Alice@Example.com '), emailHash('alice@example.com'));
  assert.equal(maskEmail('alice@example.com'), 'a****@example.com');
  const res = await checkEmailExposure('alice@example.com');
  assert.equal(res.status, 'completed');
  assert.ok(Number.isInteger(res.exposureCount) && res.exposureCount >= 0);
});

test('urlReputationProvider rejects private IPs, localhost, credentials, and redacts queries', async () => {
  await assert.rejects(() => normalizeUrl('http://localhost:3000/test'), /Localhost/);
  await assert.rejects(() => normalizeUrl('http://127.0.0.1/admin'), /Private/);
  await assert.rejects(() => normalizeUrl('http://192.168.1.1/'), /Private/);
  await assert.rejects(() => normalizeUrl('https://user:pass@example.com/'), /credentials/);
  await assert.rejects(() => normalizeUrl('ftp://example.com'), /HTTP and HTTPS/);

  const normalized = await normalizeUrl('https://93.184.216.34/login?token=secret123#frag');
  assert.equal(normalized.normalizedHost, '93.184.216.34');
  assert.equal(normalized.normalizedUrl, 'https://93.184.216.34/login?token=redacted');
  assert.equal(urlHash(normalized.normalizedUrl).length, 64);

  process.env.URL_REPUTATION_PROVIDER = 'mock';
  const safe = await checkUrlReputation('https://93.184.216.34/home');
  assert.equal(safe.riskLevel, 'safe');
  const bad = await checkUrlReputation('https://93.184.216.34/phishing');
  assert.equal(bad.riskLevel, 'malicious');
});

test('reportService escapes CSV formulas and produces masked JSON/CSV reports', () => {
  assert.equal(escapeCsvCell('=CMD()'), "'=CMD()");
  assert.equal(escapeCsvCell('+1+1'), "'+1+1");
  assert.equal(escapeCsvCell('-10'), "'-10");
  assert.equal(escapeCsvCell('@SUM(A1)'), "'@SUM(A1)");
  assert.equal(escapeCsvCell('a,b"c'), '"a,b""c"');
  assert.equal(escapeCsvCell(new Date('2026-12-14T10:00:00.000Z')), '2026-12-14T10:00:00.000Z');

  const csvTable = toCsv(['h1', 'h2'], [['=evil', 'ok']]);
  assert.ok(csvTable.startsWith("h1,h2\r\n'=evil,ok\r\n"));

  const { report, csv } = buildMaskedScanReport({
    id: 'scan-1',
    fileName: 'notes.txt',
    fileType: 'txt',
    sourceType: 'local-file',
    status: 'completed',
    scannedAt: '2026-12-14T10:00:00.000Z',
    RiskAssessment: { score: 30, riskLevel: 'Moderate', explanation: 'Masked' },
    Findings: [{ id: 'f1', category: 'email', maskedValue: 'a***@example.com', confidence: 0.9, severity: 10, status: 'open' }],
    Recommendations: [],
    Alerts: [],
  });
  assert.equal(report.findings[0].maskedValue, 'a***@example.com');
  assert.ok(csv.includes('a***@example.com'));

  const workspace = buildWorkspaceSummaryReport({
    scans: [{ id: 's1', fileName: 'notes.txt', fileType: 'txt', sourceType: 'local-file', scannedAt: '2026-12-14T10:00:00.000Z', RiskAssessment: { score: 30, riskLevel: 'Moderate' } }],
    openAlerts: [],
    openRecommendations: [],
    monitoredSources: [],
  });
  assert.equal(workspace.report.summary.totalScans, 1);
});

test('schedulerService clamps intervals and gates background worker behind ENABLE_BACKGROUND_SCHEDULER', () => {
  const base = new Date('2026-01-01T00:00:00.000Z');
  assert.equal(computeNextCheckAt(24, base).toISOString(), '2026-01-02T00:00:00.000Z');
  assert.equal(computeNextCheckAt(-5, base).toISOString(), '2026-01-01T01:00:00.000Z');
  assert.equal(computeNextCheckAt(undefined, base).toISOString(), '2026-01-08T00:00:00.000Z');
  assert.equal(computeNextCheckAt(5000, base).getTime() - base.getTime(), 720 * 3600 * 1000);

  delete process.env.ENABLE_BACKGROUND_SCHEDULER;
  assert.equal(isBackgroundSchedulerEnabled(), false);
  assert.equal(startBackgroundScheduler().started, false);

  process.env.ENABLE_BACKGROUND_SCHEDULER = 'true';
  process.env.SCHEDULER_POLL_INTERVAL_MS = '15000';
  const started = startBackgroundScheduler();
  assert.equal(started.started, true);
  assert.equal(getSchedulerConfig().running, true);
  assert.equal(stopBackgroundScheduler(), true);
  assert.equal(getSchedulerConfig().running, false);
});
