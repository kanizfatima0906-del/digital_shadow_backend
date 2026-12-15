import crypto from 'node:crypto';
import sequelize from '../config/database.js';
import { BrowserSecurityCheck, MonitoredSource } from '../models/index.js';
import { createError } from '../utils/http.js';
import { createScanRecord } from './scanController.js';

const VALID_STATUSES = new Set(['pass', 'warn', 'fail']);
const VALID_CATEGORIES = new Set(['runtime', 'guided']);
const KEY_PATTERN = /^[a-z0-9_-]{1,64}$/i;

function sanitizeText(value, maxLength) {
  if (typeof value !== 'string') return '';
  return value.trim().slice(0, maxLength);
}

function profileIdentifier(profileName) {
  return crypto.createHash('sha256').update(profileName.toLowerCase()).digest('hex');
}

function validateChecks(checks) {
  if (!Array.isArray(checks) || checks.length === 0 || checks.length > 25) {
    throw createError(400, 'Provide between 1 and 25 browser security check items');
  }
  return checks.map((item) => {
    const key = sanitizeText(item?.key, 64);
    const label = sanitizeText(item?.label, 120);
    const category = item?.category;
    const status = item?.status;
    const detail = sanitizeText(item?.detail, 240);

    if (!KEY_PATTERN.test(key) || !label) {
      throw createError(400, 'Each browser check requires a valid key and label');
    }
    if (!VALID_CATEGORIES.has(category)) {
      throw createError(400, 'Each browser check category must be runtime or guided');
    }
    if (!VALID_STATUSES.has(status)) {
      throw createError(400, 'Each browser check status must be pass, warn, or fail');
    }
    return { key, label, category, status, detail };
  });
}

function buildBrowserFindings(checks) {
  return checks
    .filter((item) => item.status !== 'pass')
    .map((item) => ({
      category: 'browser-security',
      maskedValue: `${item.label}: ${item.status === 'fail' ? 'at risk' : 'needs review'}`.slice(0, 120),
      confidence: 1,
      severity: item.status === 'fail' ? 22 : 10,
    }));
}

export async function checkBrowserSecurity(req, res, next) {
  const transaction = await sequelize.transaction();
  try {
    const profileName = sanitizeText(req.body?.profileName, 100) || 'Default browser profile';
    const browserFamily = sanitizeText(req.body?.browserFamily, 60) || 'Browser';
    const secureContext = Boolean(req.body?.secureContext);
    const checks = validateChecks(req.body?.checks);

    const sourceIdentifier = profileIdentifier(profileName);
    const [source] = await MonitoredSource.findOrCreate({
      where: {
        userId: req.user.id,
        sourceType: 'browser-security',
        sourceIdentifier,
      },
      defaults: {
        userId: req.user.id,
        sourceType: 'browser-security',
        sourceIdentifier,
        displayName: profileName,
      },
      transaction,
    });
    if (!source.enabled) throw createError(409, 'Browser security source is paused');

    const findings = buildBrowserFindings(checks);
    const scanResult = await createScanRecord({
      userId: req.user.id,
      body: {
        fileName: profileName,
        fileType: 'browser',
        sourceType: 'browser-security',
        sourceIdentifier,
        findings,
      },
      transaction,
      monitoredSource: source,
    });

    const passedCount = checks.filter((item) => item.status === 'pass').length;
    const warningCount = checks.filter((item) => item.status === 'warn').length;
    const failedCount = checks.filter((item) => item.status === 'fail').length;

    const check = await BrowserSecurityCheck.create({
      userId: req.user.id,
      monitoredSourceId: source.id,
      profileName,
      browserFamily,
      secureContext,
      passedCount,
      warningCount,
      failedCount,
      score: scanResult.risk.score,
      riskLevel: scanResult.risk.riskLevel,
      checksSummary: checks,
      checkedAt: new Date(),
    }, { transaction });

    await transaction.commit();
    res.status(201).json({
      check,
      scanId: scanResult.scan.id,
      risk: scanResult.risk,
    });
  } catch (error) {
    await transaction.rollback();
    next(error);
  }
}

export async function listBrowserSecurityChecks(req, res, next) {
  try {
    const checks = await BrowserSecurityCheck.findAll({
      where: { userId: req.user.id },
      order: [['checkedAt', 'DESC']],
      limit: 50,
    });
    res.json({ checks });
  } catch (error) {
    next(error);
  }
}
