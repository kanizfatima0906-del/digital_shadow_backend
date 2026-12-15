const FORMULA_PREFIX = /^[=+\-@\t\r]/;

export function escapeCsvCell(value) {
  if (value === null || value === undefined) return '';
  let text = value instanceof Date ? value.toISOString() : String(value);
  if (FORMULA_PREFIX.test(text)) {
    text = `'${text}`;
  }
  if (/[",\n\r]/.test(text)) {
    return `"${text.replaceAll('"', '""')}"`;
  }
  return text;
}

export function toCsv(headers, rows) {
  const lines = [
    headers.map(escapeCsvCell).join(','),
    ...rows.map((row) => row.map(escapeCsvCell).join(',')),
  ];
  return `${lines.join('\r\n')}\r\n`;
}

export function buildMaskedScanReport(scan) {
  const plain = typeof scan.toJSON === 'function' ? scan.toJSON() : scan;
  const findings = (plain.Findings || []).map((finding) => ({
    id: finding.id,
    category: finding.category,
    maskedValue: finding.maskedValue,
    confidence: finding.confidence,
    severity: finding.severity,
    status: finding.status,
    resolvedAt: finding.resolvedAt || null,
  }));
  const recommendations = (plain.Recommendations || []).map((rec) => ({
    id: rec.id,
    title: rec.title,
    description: rec.description,
    priority: rec.priority,
    priorityScore: rec.priorityScore ?? 0,
    status: rec.status,
    correlationSummary: rec.correlationSummary || null,
  }));
  const alerts = (plain.Alerts || []).map((alert) => ({
    id: alert.id,
    type: alert.type,
    severity: alert.severity,
    title: alert.title,
    description: alert.description,
    status: alert.status,
    createdAt: alert.createdAt,
  }));

  const report = {
    reportVersion: '1.0',
    exportedAt: new Date().toISOString(),
    privacyNotice: 'Contains masked metadata only. Original file content and raw matched values are excluded.',
    scan: {
      id: plain.id,
      fileName: plain.fileName,
      fileType: plain.fileType,
      sourceType: plain.sourceType,
      status: plain.status,
      scannedAt: plain.scannedAt,
      fingerprint: plain.fingerprint || null,
    },
    riskAssessment: plain.RiskAssessment
      ? {
          score: plain.RiskAssessment.score,
          riskLevel: plain.RiskAssessment.riskLevel,
          explanation: plain.RiskAssessment.explanation,
        }
      : null,
    findings,
    recommendations,
    alerts,
  };

  const headers = [
    'recordType',
    'scanName',
    'sourceType',
    'scannedAt',
    'riskScore',
    'riskLevel',
    'categoryOrType',
    'maskedDetail',
    'severityOrPriority',
    'confidenceOrScore',
    'status',
  ];

  const rows = [];
  const riskScore = report.riskAssessment?.score ?? '';
  const riskLevel = report.riskAssessment?.riskLevel ?? '';

  for (const finding of findings) {
    rows.push([
      'finding',
      report.scan.fileName,
      report.scan.sourceType,
      report.scan.scannedAt,
      riskScore,
      riskLevel,
      finding.category,
      finding.maskedValue,
      finding.severity,
      finding.confidence,
      finding.status,
    ]);
  }
  for (const rec of recommendations) {
    rows.push([
      'recommendation',
      report.scan.fileName,
      report.scan.sourceType,
      report.scan.scannedAt,
      riskScore,
      riskLevel,
      rec.priority,
      rec.title,
      rec.priority,
      rec.priorityScore,
      rec.status,
    ]);
  }
  for (const alert of alerts) {
    rows.push([
      'alert',
      report.scan.fileName,
      report.scan.sourceType,
      report.scan.scannedAt,
      riskScore,
      riskLevel,
      alert.type,
      alert.title,
      alert.severity,
      '',
      alert.status,
    ]);
  }
  if (rows.length === 0) {
    rows.push([
      'scan',
      report.scan.fileName,
      report.scan.sourceType,
      report.scan.scannedAt,
      riskScore,
      riskLevel,
      'summary',
      report.riskAssessment?.explanation || 'No masked findings recorded',
      '',
      '',
      report.scan.status,
    ]);
  }

  return { report, csv: toCsv(headers, rows) };
}

export function buildWorkspaceSummaryReport({
  scans = [],
  openAlerts = [],
  openRecommendations = [],
  monitoredSources = [],
}) {
  const safeScans = scans.map((scan) => {
    const plain = typeof scan.toJSON === 'function' ? scan.toJSON() : scan;
    return {
      id: plain.id,
      fileName: plain.fileName,
      fileType: plain.fileType,
      sourceType: plain.sourceType,
      scannedAt: plain.scannedAt,
      riskScore: plain.RiskAssessment?.score ?? null,
      riskLevel: plain.RiskAssessment?.riskLevel ?? null,
    };
  });

  const safeAlerts = openAlerts.map((alert) => ({
    id: alert.id,
    type: alert.type,
    severity: alert.severity,
    title: alert.title,
    description: alert.description,
    status: alert.status,
    createdAt: alert.createdAt,
  }));

  const safeActions = openRecommendations.map((rec) => ({
    id: rec.id,
    title: rec.title,
    priority: rec.priority,
    priorityScore: rec.priorityScore ?? 0,
    status: rec.status,
    correlationSummary: rec.correlationSummary || null,
    createdAt: rec.createdAt,
  }));

  const safeSources = monitoredSources.map((source) => ({
    id: source.id,
    displayName: source.displayName,
    sourceType: source.sourceType,
    enabled: source.enabled,
    scheduleEnabled: source.scheduleEnabled,
    checkIntervalHours: source.checkIntervalHours,
    lastCheckedAt: source.lastCheckedAt,
    lastRiskScore: source.lastRiskScore,
  }));

  const report = {
    reportVersion: '1.0',
    exportedAt: new Date().toISOString(),
    privacyNotice: 'Contains masked workspace summary metadata only. Original file content, raw emails, and raw URLs are excluded.',
    summary: {
      totalScans: safeScans.length,
      latestRiskScore: safeScans[0]?.riskScore ?? null,
      latestRiskLevel: safeScans[0]?.riskLevel ?? null,
      openAlerts: safeAlerts.length,
      openActions: safeActions.length,
      monitoredSources: safeSources.length,
    },
    scans: safeScans,
    openAlerts: safeAlerts,
    prioritizedActions: safeActions,
    monitoredSources: safeSources,
  };

  const headers = ['section', 'nameOrTitle', 'typeOrPriority', 'severityOrScore', 'status', 'timestamp'];
  const rows = [
    ...safeScans.map((s) => ['scan', s.fileName, s.sourceType, s.riskScore ?? '', s.riskLevel || '', s.scannedAt]),
    ...safeAlerts.map((a) => ['open-alert', a.title, a.type, a.severity, a.status, a.createdAt]),
    ...safeActions.map((r) => ['open-action', r.title, r.priority, r.priorityScore, r.status, r.createdAt]),
    ...safeSources.map((m) => ['monitored-source', m.displayName, m.sourceType, m.lastRiskScore ?? '', m.enabled ? 'active' : 'paused', m.lastCheckedAt || '']),
  ];

  return { report, csv: toCsv(headers, rows) };
}
