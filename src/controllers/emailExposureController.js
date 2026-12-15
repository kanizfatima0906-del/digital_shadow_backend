import sequelize from '../config/database.js';
import {
  Alert,
  EmailExposureCheck,
  MonitoredSource,
} from '../models/index.js';
import {
  checkEmailExposure,
  emailHash,
  maskEmail,
  providerName,
} from '../providers/emailExposureProvider.js';
import { createError } from '../utils/http.js';
import { createScanRecord } from './scanController.js';
import { correlateAlertWithRecommendations } from '../services/recommendationEngine.js';
import { createTimelineEvent } from '../services/timelineService.js';

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function alertSeverity(exposureCount) {
  if (exposureCount >= 5) return 'critical';
  if (exposureCount >= 3) return 'high';
  if (exposureCount > 0) return 'medium';
  return 'low';
}

function exposureFinding(exposureCount) {
  if (exposureCount === 0) return [];
  return [{
    category: 'email-exposure',
    maskedValue: `${exposureCount} provider exposure${exposureCount === 1 ? '' : 's'}`,
    confidence: 1,
    severity: Math.min(100, exposureCount * 15),
  }];
}

export async function checkEmailExposureForUser(req, res, next) {
  const transaction = await sequelize.transaction();
  try {
    const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    if (!EMAIL_PATTERN.test(email)) throw createError(400, 'Enter a valid email address');
    if (req.body?.consent !== true) {
      throw createError(400, 'Consent is required to send the email to the configured provider');
    }

    const hash = emailHash(email);
    const maskedEmail = maskEmail(email);
    const providerDisplayName = providerName();
    const providerResult = await checkEmailExposure(email);

    const [source] = await MonitoredSource.findOrCreate({
      where: {
        userId: req.user.id,
        sourceType: 'email-exposure',
        sourceIdentifier: hash,
      },
      defaults: {
        userId: req.user.id,
        sourceType: 'email-exposure',
        sourceIdentifier: hash,
        displayName: maskedEmail,
      },
      transaction,
    });
    if (!source.enabled) throw createError(409, 'Email exposure source is paused');
    const previousScanId = source.lastScanId;

    const previousCheck = await EmailExposureCheck.findOne({
      where: { userId: req.user.id, monitoredSourceId: source.id },
      order: [['checkedAt', 'DESC']],
      transaction,
    });

    const scanResult = await createScanRecord({
      userId: req.user.id,
      body: {
        fileName: maskedEmail,
        fileType: 'email',
        sourceType: 'email-exposure',
        sourceIdentifier: hash,
        findings: exposureFinding(providerResult.exposureCount),
      },
      transaction,
      monitoredSource: source,
    });

    const check = await EmailExposureCheck.create({
      userId: req.user.id,
      monitoredSourceId: source.id,
      provider: providerDisplayName,
      emailHash: hash,
      maskedEmail,
      exposureCount: providerResult.exposureCount,
      status: providerResult.status,
      checkedAt: new Date(),
      providerReference: providerResult.providerReference,
      metadata: providerResult.metadata,
    }, { transaction });

    const previousCount = previousCheck?.exposureCount;
    const countChanged = previousCount !== undefined
      && previousCount !== providerResult.exposureCount;
    const firstExposure = previousCheck === null && providerResult.exposureCount > 0;
    if (countChanged || firstExposure) {
      const increased = previousCount === undefined || providerResult.exposureCount > previousCount;
      const alert = await Alert.create({
        userId: req.user.id,
        scanId: scanResult.scan.id,
        previousScanId: previousCheck ? previousScanId : null,
        type: 'email-exposure-change',
        severity: alertSeverity(providerResult.exposureCount),
        title: firstExposure
          ? 'Email exposure record found'
          : increased
            ? 'Email exposure count increased'
            : 'Email exposure count decreased',
        description: firstExposure
          ? `The configured provider reported ${providerResult.exposureCount} exposure record(s).`
          : `The provider result changed from ${previousCount} to ${providerResult.exposureCount}.`,
        status: 'open',
        metadata: {
          previousCount,
          currentCount: providerResult.exposureCount,
          provider: providerDisplayName,
        },
      }, { transaction });
      await createTimelineEvent({
        userId: req.user.id,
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
        userId: req.user.id,
        scanId: scanResult.scan.id,
        alert,
        monitoredSourceId: source.id,
        transaction,
      });
    }

    await transaction.commit();
    res.status(201).json({
      check,
      scanId: scanResult.scan.id,
      risk: scanResult.risk,
      maskedEmail,
      provider: providerDisplayName,
    });
  } catch (error) {
    await transaction.rollback();
    next(error);
  }
}

export async function listEmailExposureChecks(req, res, next) {
  try {
    const checks = await EmailExposureCheck.findAll({
      where: { userId: req.user.id },
      order: [['checkedAt', 'DESC']],
      limit: 100,
    });
    res.json({ checks });
  } catch (error) { next(error); }
}
