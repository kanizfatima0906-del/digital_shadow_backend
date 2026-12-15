import sequelize from '../config/database.js';
import { MonitoredSource } from '../models/index.js';
import { createError } from '../utils/http.js';
import { createScanRecord } from './scanController.js';
import { computeNextCheckAt } from '../services/schedulerService.js';

function validateSource(body = {}) {
  const sourceType = typeof body.sourceType === 'string' ? body.sourceType.trim() : '';
  const sourceIdentifier = typeof body.sourceIdentifier === 'string'
    ? body.sourceIdentifier.trim()
    : '';
  const displayName = typeof body.displayName === 'string' ? body.displayName.trim() : '';

  if (!sourceType || !sourceIdentifier || !displayName) {
    return { valid: false, message: 'Source type, source identifier and display name are required' };
  }
  if (sourceIdentifier.length > 255 || displayName.length > 255) {
    return { valid: false, message: 'Source identifier and display name must be 255 characters or fewer' };
  }
  return { valid: true, sourceType, sourceIdentifier, displayName };
}

export async function listMonitoredSources(req, res, next) {
  try {
    const sources = await MonitoredSource.findAll({
      where: { userId: req.user.id },
      order: [['updatedAt', 'DESC']],
    });
    res.json({ sources });
  } catch (error) { next(error); }
}

export async function createMonitoredSource(req, res, next) {
  try {
    const validation = validateSource(req.body);
    if (!validation.valid) throw createError(400, validation.message);

    const scheduleEnabled = req.body?.scheduleEnabled === true;
    const checkIntervalHours = req.body?.checkIntervalHours !== undefined
      ? Number(req.body.checkIntervalHours)
      : 168;
    if (!Number.isInteger(checkIntervalHours) || checkIntervalHours < 1 || checkIntervalHours > 720) {
      throw createError(400, 'Check interval hours must be an integer between 1 and 720');
    }

    const [source, created] = await MonitoredSource.findOrCreate({
      where: {
        userId: req.user.id,
        sourceType: validation.sourceType,
        sourceIdentifier: validation.sourceIdentifier,
      },
      defaults: {
        userId: req.user.id,
        sourceType: validation.sourceType,
        sourceIdentifier: validation.sourceIdentifier,
        displayName: validation.displayName,
        scheduleEnabled,
        checkIntervalHours,
        nextCheckAt: scheduleEnabled ? computeNextCheckAt(checkIntervalHours) : null,
        lastScheduleStatus: scheduleEnabled ? 'scheduled' : 'idle',
      },
    });
    res.status(created ? 201 : 200).json({ source, created });
  } catch (error) { next(error); }
}

export async function updateMonitoredSource(req, res, next) {
  try {
    const source = await MonitoredSource.findOne({
      where: { id: req.params.id, userId: req.user.id },
    });
    if (!source) throw createError(404, 'Monitored source not found');

    const updates = {};
    if (req.body?.displayName !== undefined) {
      const displayName = typeof req.body.displayName === 'string'
        ? req.body.displayName.trim()
        : '';
      if (!displayName) throw createError(400, 'Display name is required');
      updates.displayName = displayName;
    }
    if (req.body?.enabled !== undefined) {
      if (typeof req.body.enabled !== 'boolean') {
        throw createError(400, 'Enabled must be a boolean');
      }
      updates.enabled = req.body.enabled;
      updates.status = req.body.enabled ? 'active' : 'paused';
    }
    if (req.body?.status !== undefined) {
      if (!['active', 'paused'].includes(req.body.status)) {
        throw createError(400, 'Status must be active or paused');
      }
      updates.status = req.body.status;
      updates.enabled = req.body.status === 'active';
    }
    if (req.body?.checkIntervalHours !== undefined) {
      const interval = Number(req.body.checkIntervalHours);
      if (!Number.isInteger(interval) || interval < 1 || interval > 720) {
        throw createError(400, 'Check interval hours must be an integer between 1 and 720');
      }
      updates.checkIntervalHours = interval;
    }
    if (req.body?.scheduleEnabled !== undefined) {
      if (typeof req.body.scheduleEnabled !== 'boolean') {
        throw createError(400, 'Schedule enabled must be a boolean');
      }
      updates.scheduleEnabled = req.body.scheduleEnabled;
    }

    const nextScheduleEnabled = updates.scheduleEnabled ?? source.scheduleEnabled;
    const nextInterval = updates.checkIntervalHours ?? source.checkIntervalHours;
    if (updates.scheduleEnabled === false) {
      updates.nextCheckAt = null;
      updates.lastScheduleStatus = 'idle';
    } else if (
      (updates.scheduleEnabled === true || updates.checkIntervalHours !== undefined)
      && nextScheduleEnabled
    ) {
      updates.nextCheckAt = computeNextCheckAt(nextInterval, source.lastCheckedAt || new Date());
      updates.lastScheduleStatus = 'scheduled';
    }
    await source.update(updates);
    res.json({ source });
  } catch (error) { next(error); }
}

export async function deleteMonitoredSource(req, res, next) {
  try {
    const deleted = await MonitoredSource.destroy({
      where: { id: req.params.id, userId: req.user.id },
    });
    if (!deleted) throw createError(404, 'Monitored source not found');
    res.status(204).send();
  } catch (error) { next(error); }
}

export async function recheckMonitoredSource(req, res, next) {
  const transaction = await sequelize.transaction();
  try {
    const source = await MonitoredSource.findOne({
      where: { id: req.params.id, userId: req.user.id },
      transaction,
      lock: transaction.LOCK.UPDATE,
    });
    if (!source) throw createError(404, 'Monitored source not found');
    if (!source.enabled) throw createError(409, 'Monitored source is paused');

    const body = {
      ...req.body,
      sourceType: source.sourceType,
      sourceIdentifier: source.sourceIdentifier,
      monitoredSourceId: source.id,
    };
    const result = await createScanRecord({
      userId: req.user.id,
      body,
      transaction,
      monitoredSource: source,
    });
    await transaction.commit();
    res.status(201).json({ scanId: result.scan.id, risk: result.risk, source });
  } catch (error) {
    await transaction.rollback();
    next(error);
  }
}
