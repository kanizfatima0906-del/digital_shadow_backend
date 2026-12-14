import { Alert } from '../models/index.js';
import { createError } from '../utils/http.js';
import { createTimelineEvent } from '../services/timelineService.js';

export async function listAlerts(req, res, next) {
  try {
    const alerts = await Alert.findAll({
      where: { userId: req.user.id },
      order: [['createdAt', 'DESC']],
    });
    res.json({ alerts });
  } catch (error) { next(error); }
}

export async function updateAlert(req, res, next) {
  try {
    if (!['open', 'resolved', 'dismissed'].includes(req.body?.status)) {
      throw createError(400, 'Invalid alert status');
    }
    const alert = await Alert.findOne({
      where: { id: req.params.id, userId: req.user.id },
    });
    if (!alert) throw createError(404, 'Alert not found');
    alert.status = req.body.status;
    await alert.save();
    await createTimelineEvent({
      userId: req.user.id,
      eventType: 'alert-status-changed',
      title: `Alert marked ${req.body.status}`,
      description: `Alert status changed to ${req.body.status}.`,
      severity: alert.severity,
      metadata: { status: req.body.status, alertType: alert.type },
      alertId: alert.id,
      scanId: alert.scanId,
    });
    res.json({ alert });
  } catch (error) { next(error); }
}
