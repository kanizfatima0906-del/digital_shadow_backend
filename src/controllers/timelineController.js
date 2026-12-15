import { Op } from 'sequelize';
import { TimelineEvent } from '../models/index.js';
import { createError } from '../utils/http.js';

export async function listTimeline(req, res, next) {
  try {
    const where = { userId: req.user.id };
    if (req.query.eventType) where.eventType = req.query.eventType;
    if (req.query.severity) where.severity = req.query.severity;
    if (req.query.monitoredSourceId) where.monitoredSourceId = req.query.monitoredSourceId;
    if (req.query.from && Number.isNaN(Date.parse(req.query.from))) {
      throw createError(400, 'Invalid from date');
    }
    if (req.query.to && Number.isNaN(Date.parse(req.query.to))) {
      throw createError(400, 'Invalid to date');
    }
    if (req.query.from || req.query.to) {
      where.createdAt = {};
      if (req.query.from) where.createdAt[Op.gte] = new Date(req.query.from);
      if (req.query.to) where.createdAt[Op.lte] = new Date(req.query.to);
    }

    const limit = Math.min(Math.max(Number(req.query.limit) || 100, 1), 250);
    const events = await TimelineEvent.findAll({
      where,
      order: [['createdAt', 'DESC']],
      limit,
    });
    res.json({ events });
  } catch (error) { next(error); }
}
