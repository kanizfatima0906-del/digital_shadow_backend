import { Alert } from '../models/index.js';
import { createError } from '../utils/http.js';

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
    res.json({ alert });
  } catch (error) { next(error); }
}
