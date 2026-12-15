import { Op } from 'sequelize';
import { MonitoredSource, ScheduledJobRun } from '../models/index.js';
import { getSchedulerConfig, runSchedulerCycle } from '../services/schedulerService.js';

export async function getSchedulerStatus(req, res, next) {
  try {
    const config = getSchedulerConfig();
    const now = new Date();
    const [scheduledSourcesCount, dueSourcesCount, recentRuns] = await Promise.all([
      MonitoredSource.count({
        where: { userId: req.user.id, enabled: true, scheduleEnabled: true },
      }),
      MonitoredSource.count({
        where: {
          userId: req.user.id,
          enabled: true,
          scheduleEnabled: true,
          nextCheckAt: { [Op.lte]: now },
        },
      }),
      ScheduledJobRun.findAll({
        where: { userId: req.user.id },
        order: [['startedAt', 'DESC']],
        limit: 10,
      }),
    ]);

    res.json({
      scheduler: {
        enabled: config.enabled,
        running: config.running,
        pollIntervalMs: config.pollIntervalMs,
        batchLimit: config.batchLimit,
      },
      scheduledSourcesCount,
      dueSourcesCount,
      recentRuns,
    });
  } catch (error) {
    next(error);
  }
}

export async function triggerUserSchedulerRun(req, res, next) {
  try {
    const run = await runSchedulerCycle({
      userId: req.user.id,
      trigger: 'manual',
    });
    res.status(201).json({ run });
  } catch (error) {
    next(error);
  }
}
