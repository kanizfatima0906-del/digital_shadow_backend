import { Op } from 'sequelize';
import { Alert, Scan } from '../models/index.js';

const SEVERITY_RANK = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

export function compareAlertSeverity(left, right) {
  return (SEVERITY_RANK[right?.severity] || 0) - (SEVERITY_RANK[left?.severity] || 0);
}

export function correlateFindings(findings = []) {
  const categories = new Set(findings.map((finding) => finding.category));
  return {
    hasCredentialLikeFinding:
      categories.has('api-key-like') || categories.has('credential-label'),
    hasMultipleHighConfidenceFindings:
      findings.filter((finding) => finding.confidence >= 0.8).length >= 2,
    hasPersonalInfo:
      categories.has('email') || categories.has('phone') || categories.has('aadhaar-like'),
    hasEmailExposure: categories.has('email-exposure'),
    hasUrlSafetyRisk: findings.some(
      (finding) => finding.category === 'url-safety' && (Number(finding.severity) || 0) > 10,
    ),
    hasBrowserSecurityGap: categories.has('browser-security'),
  };
}

export async function correlateScanContext({
  userId,
  currentScan,
  currentFindings = [],
  currentRisk = null,
  createdAlerts = [],
  transaction,
}) {
  const findingSignals = correlateFindings(currentFindings);
  const maxFindingSeverity = currentFindings.reduce(
    (max, finding) => Math.max(max, Number(finding.severity) || 0),
    0,
  );

  let priorOpenAlerts = [];
  if (userId && currentScan) {
    const sourceScanWhere = currentScan.monitoredSourceId
      ? { userId, monitoredSourceId: currentScan.monitoredSourceId }
      : {
          userId,
          sourceType: currentScan.sourceType || 'local-file',
          sourceIdentifier: currentScan.sourceIdentifier || currentScan.fileName,
        };

    priorOpenAlerts = await Alert.findAll({
      where: {
        userId,
        status: 'open',
        scanId: { [Op.ne]: currentScan.id },
      },
      include: [{
        model: Scan,
        where: sourceScanWhere,
        attributes: ['id', 'fileName', 'sourceType', 'scannedAt'],
        required: true,
      }],
      order: [['createdAt', 'DESC']],
      limit: 20,
      transaction,
    });
  }

  const escalatingNewAlerts = createdAlerts.filter((alert) => alert.type !== 'risk-reduced');
  const escalatingPriorAlerts = priorOpenAlerts.filter((alert) => alert.type !== 'risk-reduced');
  const escalatingAlerts = [...escalatingNewAlerts, ...escalatingPriorAlerts]
    .sort(compareAlertSeverity);
  const primaryAlert = escalatingAlerts[0] || null;

  return {
    findingSignals,
    maxFindingSeverity,
    riskScore: currentRisk?.score ?? 0,
    monitoredSourceId: currentScan?.monitoredSourceId || null,
    newAlerts: createdAlerts,
    openSourceAlerts: priorOpenAlerts,
    escalatingAlerts,
    primaryAlert,
    highestAlertSeverity: primaryAlert?.severity || null,
    isRecurringSourceEscalation:
      escalatingAlerts.length >= 2
      || (escalatingPriorAlerts.length >= 1 && escalatingNewAlerts.length >= 1),
  };
}
