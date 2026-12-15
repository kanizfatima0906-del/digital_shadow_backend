import { Alert, UrlSafetyCheck } from '../models/index.js';
import { createScanRecord } from '../controllers/scanController.js';
import { correlateAlertWithRecommendations } from './recommendationEngine.js';
import { createTimelineEvent } from './timelineService.js';

function severityForRisk(riskLevel) {
  if (riskLevel === 'malicious') return 'critical';
  if (riskLevel === 'suspicious') return 'medium';
  return 'low';
}

function findingForRisk(riskLevel) {
  const severity = riskLevel === 'malicious' ? 95 : riskLevel === 'suspicious' ? 55 : 5;
  return [{
    category: 'url-safety',
    maskedValue: riskLevel === 'safe'
      ? 'No known threat'
      : `${riskLevel} provider result`,
    confidence: 1,
    severity,
  }];
}

export async function recordUrlSafetyCheck({
  userId,
  source,
  urlHashValue,
  normalizedHost,
  providerDisplayName,
  providerResult,
  transaction,
}) {
  const previousScanId = source.lastScanId;
  const previousCheck = await UrlSafetyCheck.findOne({
    where: { userId, monitoredSourceId: source.id },
    order: [['checkedAt', 'DESC']],
    transaction,
  });

  const scanResult = await createScanRecord({
    userId,
    body: {
      fileName: normalizedHost,
      fileType: 'url',
      sourceType: source.sourceType,
      sourceIdentifier: source.sourceIdentifier,
      findings: findingForRisk(providerResult.riskLevel),
    },
    transaction,
    monitoredSource: source,
  });

  const check = await UrlSafetyCheck.create({
    userId,
    monitoredSourceId: source.id,
    provider: providerDisplayName,
    urlHash: urlHashValue,
    normalizedHost,
    status: providerResult.status,
    riskLevel: providerResult.riskLevel,
    threatCategories: providerResult.threatCategories,
    checkedAt: new Date(),
    providerReference: providerResult.providerReference,
    metadata: providerResult.metadata,
  }, { transaction });

  const previousRisk = previousCheck?.riskLevel;
  const riskChanged = previousRisk !== undefined && previousRisk !== providerResult.riskLevel;
  const firstRisk = previousCheck === null && providerResult.riskLevel !== 'safe';
  if (riskChanged || firstRisk) {
    const alert = await Alert.create({
      userId,
      scanId: scanResult.scan.id,
      previousScanId: previousCheck ? previousScanId : null,
      type: 'url-safety-change',
      severity: severityForRisk(providerResult.riskLevel),
      title: firstRisk
        ? 'URL reputation risk detected'
        : `URL risk changed to ${providerResult.riskLevel}`,
      description: firstRisk
        ? `The configured provider marked this URL as ${providerResult.riskLevel}.`
        : `The provider risk level changed from ${previousRisk} to ${providerResult.riskLevel}.`,
      status: 'open',
      metadata: {
        previousRisk,
        currentRisk: providerResult.riskLevel,
        threatCategories: providerResult.threatCategories,
        provider: providerDisplayName,
      },
    }, { transaction });
    await createTimelineEvent({
      userId,
      eventType: 'alert-created',
      title: alert.title,
      description: alert.description,
      severity: alert.severity,
      metadata: alert.metadata,
      scanId: scanResult.scan.id,
      alertId: alert.id,
      monitoredSourceId: source.id,
      transaction,
    });
    await correlateAlertWithRecommendations({
      userId,
      scanId: scanResult.scan.id,
      alert,
      monitoredSourceId: source.id,
      transaction,
    });
  }

  return { check, scanResult };
}
