import { Op } from 'sequelize';
import { Alert, Recommendation, RiskAssessment, Scan } from '../models/index.js';

export async function dashboardSummary(req, res, next) {
  try {
    const scans = await Scan.findAll({
      where: { userId: req.user.id },
      include: [RiskAssessment],
      order: [['scannedAt', 'DESC']],
    });
    const openRecommendations = await Recommendation.count({
      where: { userId: req.user.id, status: { [Op.ne]: 'completed' } },
    });
    const openAlerts = await Alert.count({
      where: { userId: req.user.id, status: 'open' },
    });
    res.json({
      totalScans: scans.length,
      latestRiskScore: scans[0]?.RiskAssessment?.score ?? null,
      latestRiskLevel: scans[0]?.RiskAssessment?.riskLevel ?? null,
      openRecommendations,
      openAlerts,
    });
  } catch (error) { next(error); }
}
