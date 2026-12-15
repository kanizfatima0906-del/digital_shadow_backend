import sequelize from '../config/database.js';
import { MonitoredSource, UrlSafetyCheck } from '../models/index.js';
import {
  checkUrlReputation,
  normalizeUrl,
  providerName,
  urlHash,
} from '../providers/urlReputationProvider.js';
import { recordUrlSafetyCheck } from '../services/urlSafetyService.js';
import { createError } from '../utils/http.js';

export async function checkUrlSafety(req, res, next) {
  const transaction = await sequelize.transaction();
  try {
    if (req.body?.consent !== true) {
      throw createError(400, 'Consent is required before the URL is sent to the configured provider');
    }
    const normalized = await normalizeUrl(req.body?.url);
    const hash = urlHash(normalized.normalizedUrl);
    const providerDisplayName = providerName();
    const providerResult = await checkUrlReputation(normalized.normalizedUrl);

    const [source] = await MonitoredSource.findOrCreate({
      where: {
        userId: req.user.id,
        sourceType: 'url-safety',
        sourceIdentifier: hash,
      },
      defaults: {
        userId: req.user.id,
        sourceType: 'url-safety',
        sourceIdentifier: hash,
        displayName: normalized.normalizedHost,
      },
      transaction,
    });
    if (!source.enabled) throw createError(409, 'URL safety source is paused');

    const { check, scanResult } = await recordUrlSafetyCheck({
      userId: req.user.id,
      source,
      urlHashValue: hash,
      normalizedHost: normalized.normalizedHost,
      providerDisplayName,
      providerResult,
      transaction,
    });

    await transaction.commit();
    res.status(201).json({
      check,
      scanId: scanResult.scan.id,
      risk: scanResult.risk,
      normalizedHost: normalized.normalizedHost,
      provider: providerDisplayName,
    });
  } catch (error) {
    await transaction.rollback();
    next(error);
  }
}

export async function listUrlSafetyChecks(req, res, next) {
  try {
    const checks = await UrlSafetyCheck.findAll({
      where: { userId: req.user.id },
      order: [['checkedAt', 'DESC']],
      limit: 100,
    });
    res.json({ checks });
  } catch (error) { next(error); }
}
