import sequelize from '../config/database.js';
import { Finding, Recommendation, RiskAssessment, Scan } from '../models/index.js';
import { calculateRisk } from '../services/riskEngine.js';
import { buildRecommendations } from '../services/recommendationEngine.js';
import { validateScan } from '../validators/scanValidator.js';
import { detectScanChanges, scanFingerprint } from '../services/changeDetectionService.js';

export async function createScan(req, res, next) {
  const transaction = await sequelize.transaction();
  try {
    const validation = validateScan(req.body);
    if (!validation.valid) {
      await transaction.rollback();
      return res.status(400).json({ message: validation.message });
    }
    const { fileName, fileType, findings } = req.body;
    const sourceType = req.body.sourceType || 'local-file';
    const sourceIdentifier = req.body.sourceIdentifier || fileName;
    const scan = await Scan.create({
      userId: req.user.id,
      fileName,
      fileType,
      status: 'completed',
      sourceType,
      sourceIdentifier,
      fingerprint: scanFingerprint(findings),
    }, { transaction });
    await Finding.bulkCreate(findings.map((finding) => ({ ...finding, scanId: scan.id })), { transaction });
    const risk = calculateRisk(findings);
    await RiskAssessment.create({ ...risk, scanId: scan.id }, { transaction });
    await detectScanChanges({
      userId: req.user.id,
      currentScan: scan,
      currentFindings: findings,
      currentRisk: risk,
      transaction,
    });
    const recommendations = buildRecommendations(findings);
    if (recommendations.length) {
      await Recommendation.bulkCreate(recommendations.map((item) => ({
        ...item,
        scanId: scan.id,
        userId: req.user.id,
      })), { transaction });
    }
    await transaction.commit();
    res.status(201).json({ scanId: scan.id, risk });
  } catch (error) {
    await transaction.rollback();
    next(error);
  }
}

export async function listScans(req, res, next) {
  try {
    const scans = await Scan.findAll({
      where: { userId: req.user.id },
      include: [RiskAssessment],
      order: [['scannedAt', 'DESC']],
    });
    res.json({ scans });
  } catch (error) { next(error); }
}

export async function getScan(req, res, next) {
  try {
    const scan = await Scan.findOne({
      where: { id: req.params.scanId, userId: req.user.id },
      include: [Finding, RiskAssessment, Recommendation],
    });
    if (!scan) return res.status(404).json({ message: 'Scan not found' });
    res.json({ scan });
  } catch (error) { next(error); }
}

export async function getFindings(req, res, next) {
  try {
    const scan = await Scan.findOne({ where: { id: req.params.scanId, userId: req.user.id } });
    if (!scan) return res.status(404).json({ message: 'Scan not found' });
    const findings = await Finding.findAll({ where: { scanId: scan.id } });
    res.json({ findings });
  } catch (error) { next(error); }
}

export async function compareScans(req, res, next) {
  try {
    const scans = await Scan.findAll({
      where: { id: [req.params.scanId, req.params.otherScanId], userId: req.user.id },
      include: [Finding, RiskAssessment],
    });
    if (scans.length !== 2) return res.status(404).json({ message: 'Both scans must belong to you' });
    const byId = Object.fromEntries(scans.map((scan) => [scan.id, scan]));
    const current = byId[req.params.scanId];
    const previous = byId[req.params.otherScanId];
    res.json({
      current: { id: current.id, score: current.RiskAssessment?.score, findings: current.Findings.length },
      previous: { id: previous.id, score: previous.RiskAssessment?.score, findings: previous.Findings.length },
      scoreChange: (current.RiskAssessment?.score || 0) - (previous.RiskAssessment?.score || 0),
    });
  } catch (error) { next(error); }
}
