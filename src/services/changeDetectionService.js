import crypto from 'node:crypto';
import { Op } from 'sequelize';
import { Alert, Finding, RiskAssessment, Scan } from '../models/index.js';
import { createTimelineEvent } from './timelineService.js';

function createFingerprint(findings) {
  const normalized = findings
    .map((finding) => [
      finding.category,
      finding.maskedValue,
      finding.confidence,
      finding.severity,
    ])
    .sort((left, right) => JSON.stringify(left).localeCompare(JSON.stringify(right)));
  return crypto.createHash('sha256').update(JSON.stringify(normalized)).digest('hex');
}

function alertRecord(userId, currentScan, previousScan, type, severity, title, description, metadata) {
  return {
    userId,
    scanId: currentScan.id,
    previousScanId: previousScan.id,
    type,
    severity,
    title,
    description,
    metadata,
  };
}

export async function detectScanChanges({
  userId,
  currentScan,
  currentFindings,
  currentRisk,
  transaction,
}) {
  const previousScan = await Scan.findOne({
    where: {
      userId,
      sourceType: currentScan.sourceType,
      sourceIdentifier: currentScan.sourceIdentifier,
      id: { [Op.ne]: currentScan.id },
    },
    include: [Finding, RiskAssessment],
    order: [['scannedAt', 'DESC']],
    transaction,
  });

  if (!previousScan) return [];

  const previousFindings = previousScan.Findings || [];
  const previousRisk = previousScan.RiskAssessment;
  const alerts = [];
  const previousCategories = new Set(previousFindings.map((finding) => finding.category));
  const currentCategories = new Set(currentFindings.map((finding) => finding.category));
  const newCategories = [...currentCategories].filter((category) => !previousCategories.has(category));
  const previousCount = previousFindings.length;
  const currentCount = currentFindings.length;
  const previousScore = previousRisk?.score ?? 0;
  const currentScore = currentRisk.score;

  if (currentCount > previousCount) {
    alerts.push(alertRecord(
      userId,
      currentScan,
      previousScan,
      'new-exposure',
      currentScore >= 76 ? 'critical' : 'high',
      'New potential exposure detected',
      `${currentCount - previousCount} additional masked potential finding(s) appeared since the previous review.`,
      { previousCount, currentCount },
    ));
  }

  if (currentScore > previousScore) {
    alerts.push(alertRecord(
      userId,
      currentScan,
      previousScan,
      'risk-increase',
      currentScore >= 76 ? 'critical' : currentScore > 50 ? 'high' : 'medium',
      'Digital risk score increased',
      `The rule-based risk score rose from ${previousScore} to ${currentScore}.`,
      { previousScore, currentScore },
    ));
  }

  if (newCategories.length) {
    alerts.push(alertRecord(
      userId,
      currentScan,
      previousScan,
      'new-category',
      'medium',
      'A new exposure category appeared',
      `New category pattern(s): ${newCategories.join(', ')}.`,
      { newCategories },
    ));
  }

  if (currentScore < previousScore) {
    alerts.push(alertRecord(
      userId,
      currentScan,
      previousScan,
      'risk-reduced',
      'low',
      'Digital risk score decreased',
      `The rule-based risk score fell from ${previousScore} to ${currentScore}.`,
      { previousScore, currentScore },
    ));
  }

  if (alerts.length) {
    const createdAlerts = await Alert.bulkCreate(alerts, {
      transaction,
      returning: true,
    });
    for (const alert of createdAlerts) {
      await createTimelineEvent({
        userId,
        eventType: 'alert-created',
        title: alert.title,
        description: alert.description,
        severity: alert.severity,
        metadata: alert.metadata,
        scanId: currentScan.id,
        alertId: alert.id,
        monitoredSourceId: currentScan.monitoredSourceId,
        transaction,
      });
    }
    return createdAlerts;
  }
  return [];
}

export function scanFingerprint(findings) {
  return createFingerprint(findings);
}
