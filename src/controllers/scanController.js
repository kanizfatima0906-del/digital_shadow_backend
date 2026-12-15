import sequelize from '../config/database.js';
import { Alert, Finding, Recommendation, RiskAssessment, Scan } from '../models/index.js';
import { calculateRisk } from '../services/riskEngine.js';
import { correlateScanContext } from '../services/correlationEngine.js';
import { buildRecommendations } from '../services/recommendationEngine.js';
import { buildMaskedScanReport } from '../services/reportService.js';
import { validateScan } from '../validators/scanValidator.js';
import { detectScanChanges, scanFingerprint } from '../services/changeDetectionService.js';
import { createError } from '../utils/http.js';
import { createTimelineEvent } from '../services/timelineService.js';
import { computeNextCheckAt } from '../services/schedulerService.js';

export async function createScanRecord({ userId, body, transaction, monitoredSource }) {
  const validation = validateScan(body);
  if (!validation.valid) throw createError(400, validation.message);
  const { fileName, fileType, findings } = body;
  const sourceType = monitoredSource?.sourceType || body.sourceType || 'local-file';
  const sourceIdentifier = monitoredSource?.sourceIdentifier || body.sourceIdentifier || fileName;
  const scan = await Scan.create({
      userId,
      fileName,
      fileType,
      status: 'completed',
      sourceType,
      sourceIdentifier,
      fingerprint: scanFingerprint(findings),
    monitoredSourceId: monitoredSource?.id || null,
  }, { transaction });
  await Finding.bulkCreate(findings.map((finding) => ({ ...finding, scanId: scan.id })), { transaction });
  const risk = calculateRisk(findings);
  await RiskAssessment.create({ ...risk, scanId: scan.id }, { transaction });
  const createdAlerts = await detectScanChanges({
      userId,
      currentScan: scan,
      currentFindings: findings,
      currentRisk: risk,
      transaction,
  });
  const correlationContext = await correlateScanContext({
    userId,
    currentScan: scan,
    currentFindings: findings,
    currentRisk: risk,
    createdAlerts,
    transaction,
  });
  const recommendations = buildRecommendations(findings, correlationContext);
  if (recommendations.length) {
    await Recommendation.bulkCreate(recommendations.map((item) => ({
        ...item,
        scanId: scan.id,
        userId,
    })), { transaction });
  }
  if (monitoredSource) {
    const sourceUpdates = {
      lastCheckedAt: scan.scannedAt,
      lastScanId: scan.id,
      lastFingerprint: scan.fingerprint,
      lastRiskScore: risk.score,
      status: 'active',
    };
    if (monitoredSource.scheduleEnabled) {
      sourceUpdates.nextCheckAt = computeNextCheckAt(monitoredSource.checkIntervalHours, scan.scannedAt);
      sourceUpdates.lastScheduleStatus = 'completed';
    }
    await monitoredSource.update(sourceUpdates, { transaction });
  }
  await createTimelineEvent({
    userId,
    eventType: 'scan-completed',
    title: sourceType === 'email-exposure'
      ? 'Email exposure check completed'
      : sourceType === 'url-safety'
        ? 'URL safety check completed'
        : sourceType === 'browser-security'
          ? 'Browser security review completed'
          : 'Local privacy review completed',
    description: `${findings.length} masked potential finding(s) were reviewed.`,
    severity: risk.score >= 76 ? 'critical' : risk.score > 50 ? 'high' : risk.score > 25 ? 'medium' : 'low',
    metadata: {
      riskScore: risk.score,
      riskLevel: risk.riskLevel,
      findingCount: findings.length,
    },
    scanId: scan.id,
    monitoredSourceId: monitoredSource?.id || null,
    transaction,
  });
  return { scan, risk };
}

export async function createScan(req, res, next) {
  const transaction = await sequelize.transaction();
  try {
    const result = await createScanRecord({
      userId: req.user.id,
      body: req.body,
      transaction,
    });
    await transaction.commit();
    res.status(201).json({ scanId: result.scan.id, risk: result.risk });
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

export async function updateFindingStatus(req, res, next) {
  const transaction = await sequelize.transaction();
  try {
    const status = req.body?.status;
    if (!['open', 'resolved', 'dismissed'].includes(status)) {
      throw createError(400, 'Invalid finding status');
    }
    const finding = await Finding.findOne({
      where: { id: req.params.findingId },
      include: [{
        model: Scan,
        where: { userId: req.user.id },
        required: true,
      }],
      transaction,
      lock: transaction.LOCK.UPDATE,
    });
    if (!finding) throw createError(404, 'Finding not found');
    if (finding.status === status) {
      await transaction.commit();
      return res.json({ finding });
    }

    const previousStatus = finding.status;
    finding.status = status;
    finding.resolvedAt = status === 'open' ? null : new Date();
    finding.resolutionSource = status === 'open' ? null : (req.body.resolutionSource || 'manual');
    await finding.save({ transaction });
    await createTimelineEvent({
      userId: req.user.id,
      eventType: 'finding-status-changed',
      title: `Finding marked ${status}`,
      description: `Masked finding status changed from ${previousStatus} to ${status}.`,
      severity: status === 'resolved' ? 'low' : 'medium',
      metadata: { previousStatus, status, category: finding.category },
      scanId: finding.Scan.id,
      findingId: finding.id,
      transaction,
    });
    await transaction.commit();
    res.json({ finding });
  } catch (error) {
    await transaction.rollback();
    next(error);
  }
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

export async function exportScanReport(req, res, next) {
  try {
    const format = req.query?.format === 'csv' ? 'csv' : 'json';
    const scan = await Scan.findOne({
      where: { id: req.params.scanId, userId: req.user.id },
      include: [Finding, RiskAssessment, Recommendation, Alert],
    });
    if (!scan) return res.status(404).json({ message: 'Scan not found' });

    const { report, csv } = buildMaskedScanReport(scan);
    const shortId = String(scan.id).slice(0, 8);
    if (format === 'csv') {
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="digital-shadow-scan-${shortId}.csv"`);
      return res.send(csv);
    }

    if (req.query?.download === 'true') {
      res.setHeader('Content-Disposition', `attachment; filename="digital-shadow-scan-${shortId}.json"`);
    }
    return res.json(report);
  } catch (error) { next(error); }
}
