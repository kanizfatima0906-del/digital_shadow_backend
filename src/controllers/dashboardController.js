import { Op } from 'sequelize';
import {
  Alert,
  MonitoredSource,
  Recommendation,
  RiskAssessment,
  Scan,
} from '../models/index.js';
import { buildWorkspaceSummaryReport } from '../services/reportService.js';

export async function dashboardSummary(req, res, next) {
  try {
    const scans = await Scan.findAll({
      where: { userId: req.user.id },
      include: [RiskAssessment],
      order: [['scannedAt', 'DESC']],
    });
    const openRecommendations = await Recommendation.count({
      where: { userId: req.user.id, status: 'open' },
    });
    const urgentRecommendations = await Recommendation.count({
      where: {
        userId: req.user.id,
        status: 'open',
        priority: { [Op.in]: ['urgent', 'high'] },
      },
    });
    const openAlerts = await Alert.count({
      where: { userId: req.user.id, status: 'open' },
    });
    res.json({
      totalScans: scans.length,
      latestRiskScore: scans[0]?.RiskAssessment?.score ?? null,
      latestRiskLevel: scans[0]?.RiskAssessment?.riskLevel ?? null,
      openRecommendations,
      urgentRecommendations,
      openAlerts,
    });
  } catch (error) { next(error); }
}

export async function exportWorkspaceReport(req, res, next) {
  try {
    const format = req.query?.format === 'csv' ? 'csv' : 'json';
    const [scans, openAlerts, openRecommendations, monitoredSources] = await Promise.all([
      Scan.findAll({
        where: { userId: req.user.id },
        include: [RiskAssessment],
        order: [['scannedAt', 'DESC']],
        limit: 100,
      }),
      Alert.findAll({
        where: { userId: req.user.id, status: 'open' },
        order: [['createdAt', 'DESC']],
        limit: 100,
      }),
      Recommendation.findAll({
        where: { userId: req.user.id, status: 'open' },
        order: [['priorityScore', 'DESC'], ['createdAt', 'DESC']],
        limit: 100,
      }),
      MonitoredSource.findAll({
        where: { userId: req.user.id },
        order: [['updatedAt', 'DESC']],
      }),
    ]);

    const { report, csv } = buildWorkspaceSummaryReport({
      scans,
      openAlerts,
      openRecommendations,
      monitoredSources,
    });

    if (format === 'csv') {
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="digital-shadow-workspace-report.csv"');
      return res.send(csv);
    }

    if (req.query?.download === 'true') {
      res.setHeader('Content-Disposition', 'attachment; filename="digital-shadow-workspace-report.json"');
    }
    return res.json(report);
  } catch (error) { next(error); }
}
