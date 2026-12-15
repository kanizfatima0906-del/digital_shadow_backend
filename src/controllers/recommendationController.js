import { Alert, MonitoredSource, Recommendation, Scan } from '../models/index.js';
import { createTimelineEvent } from '../services/timelineService.js';

const FALLBACK_SCORE = {
  urgent: 80,
  high: 55,
  medium: 30,
  low: 15,
};

export async function listRecommendations(req, res, next) {
  try {
    const [recommendations, openAlerts] = await Promise.all([
      Recommendation.findAll({
        where: { userId: req.user.id },
        include: [
          {
            model: Alert,
            attributes: ['id', 'title', 'severity', 'status', 'type', 'createdAt'],
            required: false,
          },
          {
            model: Scan,
            attributes: ['id', 'fileName', 'fileType', 'sourceType', 'monitoredSourceId', 'scannedAt'],
            required: false,
          },
          {
            model: MonitoredSource,
            attributes: ['id', 'displayName', 'sourceType', 'lastRiskScore'],
            required: false,
          },
        ],
        order: [['priorityScore', 'DESC'], ['createdAt', 'DESC']],
      }),
      Alert.findAll({
        where: { userId: req.user.id, status: 'open' },
        include: [{
          model: Scan,
          attributes: ['id', 'monitoredSourceId'],
          required: false,
        }],
        order: [['createdAt', 'DESC']],
      }),
    ]);

    const openAlertsByScan = new Map();
    const openAlertsBySource = new Map();
    for (const alert of openAlerts) {
      if (alert.scanId) {
        const list = openAlertsByScan.get(alert.scanId) || [];
        list.push(alert);
        openAlertsByScan.set(alert.scanId, list);
      }
      const sourceId = alert.Scan?.monitoredSourceId;
      if (sourceId) {
        const list = openAlertsBySource.get(sourceId) || [];
        list.push(alert);
        openAlertsBySource.set(sourceId, list);
      }
    }

    const enriched = recommendations
      .map((item) => {
        const plain = item.toJSON();
        const baseScore = plain.priorityScore > 0
          ? plain.priorityScore
          : (FALLBACK_SCORE[plain.priority] ?? 15);
        const sourceId = plain.monitoredSourceId || plain.Scan?.monitoredSourceId || null;
        const relatedOpenAlerts = sourceId
          ? (openAlertsBySource.get(sourceId) || [])
          : (openAlertsByScan.get(plain.scanId) || []);
        const linkedAlertOpen = plain.Alert?.status === 'open';
        const activeAlertBoost = linkedAlertOpen || relatedOpenAlerts.length > 0 ? 5 : 0;
        const effectivePriorityScore = Math.min(100, baseScore + activeAlertBoost);

        return {
          ...plain,
          priorityScore: baseScore,
          effectivePriorityScore,
          openCorrelatedAlerts: relatedOpenAlerts.length,
          hasActiveAlert: linkedAlertOpen || relatedOpenAlerts.length > 0,
        };
      })
      .sort((left, right) => {
        if (right.effectivePriorityScore !== left.effectivePriorityScore) {
          return right.effectivePriorityScore - left.effectivePriorityScore;
        }
        return new Date(right.createdAt) - new Date(left.createdAt);
      });

    const openItems = enriched.filter((item) => item.status === 'open');
    res.json({
      recommendations: enriched,
      summary: {
        open: openItems.length,
        completed: enriched.filter((item) => item.status === 'completed').length,
        dismissed: enriched.filter((item) => item.status === 'dismissed').length,
        alertLinked: openItems.filter((item) => item.alertId || item.openCorrelatedAlerts > 0).length,
        urgentOrHigh: openItems.filter((item) => ['urgent', 'high'].includes(item.priority)).length,
        topPriorityScore: openItems[0]?.effectivePriorityScore ?? null,
      },
    });
  } catch (error) { next(error); }
}

export async function updateRecommendation(req, res, next) {
  try {
    if (!['open', 'completed', 'dismissed'].includes(req.body.status)) {
      return res.status(400).json({ message: 'Invalid recommendation status' });
    }
    const recommendation = await Recommendation.findOne({
      where: { id: req.params.id, userId: req.user.id },
    });
    if (!recommendation) return res.status(404).json({ message: 'Recommendation not found' });
    recommendation.status = req.body.status;
    await recommendation.save();
    await createTimelineEvent({
      userId: req.user.id,
      eventType: req.body.status === 'completed' ? 'action-completed' : 'action-status-changed',
      title: req.body.status === 'completed' ? 'Action completed' : `Action marked ${req.body.status}`,
      description: `${recommendation.title} is now ${req.body.status}.`,
      severity: recommendation.priority === 'urgent' ? 'critical' : recommendation.priority,
      metadata: {
        status: req.body.status,
        priority: recommendation.priority,
        priorityScore: recommendation.priorityScore,
      },
      scanId: recommendation.scanId,
      alertId: recommendation.alertId || null,
      monitoredSourceId: recommendation.monitoredSourceId || null,
    });
    res.json({ recommendation });
  } catch (error) { next(error); }
}
