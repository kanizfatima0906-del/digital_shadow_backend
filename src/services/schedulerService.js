import { Op } from 'sequelize';
import sequelize from '../config/database.js';
import {
  Alert,
  MonitoredSource,
  RefreshToken,
  ScheduledJobRun,
} from '../models/index.js';
import {
  checkUrlReputation,
  normalizeUrl,
  providerName,
  urlHash,
} from '../providers/urlReputationProvider.js';
import { recordUrlSafetyCheck } from './urlSafetyService.js';
import { createTimelineEvent } from './timelineService.js';

let activeTimer = null;
let isCycleRunning = false;
let lastCycleSummary = null;

export function isBackgroundSchedulerEnabled() {
  return process.env.ENABLE_BACKGROUND_SCHEDULER === 'true';
}

export function getSchedulerConfig() {
  const pollIntervalMs = Math.max(
    10000,
    Number(process.env.SCHEDULER_POLL_INTERVAL_MS) || 60000,
  );
  const batchLimit = Math.min(
    100,
    Math.max(1, Number(process.env.SCHEDULER_BATCH_LIMIT) || 20),
  );
  return {
    enabled: isBackgroundSchedulerEnabled(),
    running: Boolean(activeTimer),
    cycleInProgress: isCycleRunning,
    pollIntervalMs,
    batchLimit,
    lastCycleSummary,
  };
}

export function computeNextCheckAt(intervalHours = 168, fromDate = new Date()) {
  const hours = Math.min(720, Math.max(1, Number(intervalHours) || 168));
  return new Date(fromDate.getTime() + hours * 3600 * 1000);
}

async function createDueReminder(source, now) {
  const transaction = await sequelize.transaction();
  try {
    let alertCreated = false;
    if (source.lastScanId) {
      const existingOpenReminder = await Alert.findOne({
        where: {
          userId: source.userId,
          scanId: source.lastScanId,
          type: 'recheck-due',
          status: 'open',
        },
        transaction,
      });

      if (!existingOpenReminder) {
        const alert = await Alert.create({
          userId: source.userId,
          scanId: source.lastScanId,
          type: 'recheck-due',
          severity: 'low',
          title: 'Scheduled review due',
          description: `"${source.displayName}" reached its ${source.checkIntervalHours}-hour check interval. Run a manual review to detect changes.`,
          status: 'open',
          metadata: {
            monitoredSourceId: source.id,
            sourceType: source.sourceType,
            checkIntervalHours: source.checkIntervalHours,
          },
        }, { transaction });
        await createTimelineEvent({
          userId: source.userId,
          eventType: 'scheduled-check-due',
          title: alert.title,
          description: alert.description,
          severity: 'low',
          metadata: alert.metadata,
          scanId: source.lastScanId,
          alertId: alert.id,
          monitoredSourceId: source.id,
          transaction,
        });
        alertCreated = true;
      }
    } else {
      await createTimelineEvent({
        userId: source.userId,
        eventType: 'scheduled-check-due',
        title: 'Scheduled review due',
        description: `"${source.displayName}" is scheduled for an initial review.`,
        severity: 'low',
        metadata: {
          monitoredSourceId: source.id,
          sourceType: source.sourceType,
          checkIntervalHours: source.checkIntervalHours,
        },
        monitoredSourceId: source.id,
        transaction,
      });
      alertCreated = true;
    }

    await source.update({
      lastScheduledRunAt: now,
      lastScheduleStatus: 'due',
      nextCheckAt: computeNextCheckAt(source.checkIntervalHours, now),
    }, { transaction });

    await transaction.commit();
    return { outcome: alertCreated ? 'reminder' : 'skipped' };
  } catch (error) {
    await transaction.rollback();
    throw error;
  }
}

async function recheckScheduledUrlSource(source, now) {
  const normalized = await normalizeUrl(`https://${source.displayName}`);
  const hash = urlHash(normalized.normalizedUrl);
  const providerDisplayName = providerName();
  const providerResult = await checkUrlReputation(normalized.normalizedUrl);

  const transaction = await sequelize.transaction();
  try {
    await recordUrlSafetyCheck({
      userId: source.userId,
      source,
      urlHashValue: hash,
      normalizedHost: normalized.normalizedHost,
      providerDisplayName,
      providerResult,
      transaction,
    });
    await source.update({
      lastScheduledRunAt: now,
      lastScheduleStatus: 'completed',
      nextCheckAt: computeNextCheckAt(source.checkIntervalHours, now),
    }, { transaction });
    await transaction.commit();
    return { outcome: 'rechecked' };
  } catch (error) {
    await transaction.rollback();
    throw error;
  }
}

export async function processDueMonitoredSource(source, { now = new Date() } = {}) {
  if (source.sourceType === 'url-safety') {
    return recheckScheduledUrlSource(source, now);
  }
  return createDueReminder(source, now);
}

export async function runSchedulerCycle({ userId = null, trigger = 'background' } = {}) {
  if (trigger === 'background' && isCycleRunning) {
    return { skipped: true, reason: 'cycle-in-progress' };
  }

  const startedAt = new Date();
  const config = getSchedulerConfig();
  if (trigger === 'background') isCycleRunning = true;

  let dueSourcesFound = 0;
  let recheckedCount = 0;
  let remindersCreated = 0;
  let expiredTokensCleaned = 0;
  let errorCount = 0;
  const errors = [];

  try {
    const where = {
      enabled: true,
      scheduleEnabled: true,
      nextCheckAt: { [Op.lte]: startedAt },
    };
    if (userId) where.userId = userId;

    const dueSources = await MonitoredSource.findAll({
      where,
      order: [['nextCheckAt', 'ASC']],
      limit: config.batchLimit,
    });
    dueSourcesFound = dueSources.length;

    for (const source of dueSources) {
      try {
        const result = await processDueMonitoredSource(source, { now: startedAt });
        if (result.outcome === 'rechecked') recheckedCount += 1;
        if (result.outcome === 'reminder') remindersCreated += 1;
      } catch (error) {
        errorCount += 1;
        errors.push({ sourceId: source.id, message: error.message });
        await source.update({
          lastScheduledRunAt: startedAt,
          lastScheduleStatus: 'error',
          nextCheckAt: computeNextCheckAt(source.checkIntervalHours, startedAt),
        }).catch(() => {});
      }
    }

    const tokenWhere = { expiresAt: { [Op.lt]: startedAt } };
    if (userId) tokenWhere.userId = userId;
    expiredTokensCleaned = await RefreshToken.destroy({ where: tokenWhere });

    const completedAt = new Date();
    const durationMs = completedAt.getTime() - startedAt.getTime();
    const run = await ScheduledJobRun.create({
      userId,
      trigger,
      status: errorCount > 0 && recheckedCount === 0 && remindersCreated === 0 ? 'failed' : 'completed',
      dueSourcesFound,
      recheckedCount,
      remindersCreated,
      expiredTokensCleaned,
      errorCount,
      durationMs,
      metadata: errors.length ? { errors } : {},
      startedAt,
      completedAt,
    });

    lastCycleSummary = {
      id: run.id,
      trigger: run.trigger,
      status: run.status,
      dueSourcesFound,
      recheckedCount,
      remindersCreated,
      expiredTokensCleaned,
      errorCount,
      durationMs,
      completedAt,
    };
    return run;
  } finally {
    if (trigger === 'background') isCycleRunning = false;
  }
}

export function startBackgroundScheduler() {
  if (!isBackgroundSchedulerEnabled()) {
    return { started: false, reason: 'ENABLE_BACKGROUND_SCHEDULER is not true' };
  }
  if (activeTimer) {
    return { started: true, alreadyRunning: true, ...getSchedulerConfig() };
  }
  const { pollIntervalMs } = getSchedulerConfig();
  activeTimer = setInterval(() => {
    runSchedulerCycle({ trigger: 'background' }).catch((error) => {
      console.error('Background scheduler cycle failed:', error.message);
    });
  }, pollIntervalMs);
  activeTimer.unref?.();
  return { started: true, pollIntervalMs };
}

export function stopBackgroundScheduler() {
  if (activeTimer) {
    clearInterval(activeTimer);
    activeTimer = null;
    return true;
  }
  return false;
}
