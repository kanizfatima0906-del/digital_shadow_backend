import { Recommendation } from '../models/index.js';
import { compareAlertSeverity, correlateFindings } from './correlationEngine.js';

const BASE_PRIORITY_SCORE = {
  urgent: 80,
  high: 55,
  medium: 30,
  low: 15,
};

const ALERT_SEVERITY_BOOST = {
  critical: 15,
  high: 12,
  medium: 8,
  low: 4,
};

export function priorityFromScore(score) {
  if (score >= 80) return 'urgent';
  if (score >= 55) return 'high';
  if (score >= 30) return 'medium';
  return 'low';
}

export function computePriorityScore({
  basePriority,
  categorySeverity = 0,
  primaryAlert = null,
  escalatingAlertCount = 0,
  isRecurringSourceEscalation = false,
}) {
  const base = BASE_PRIORITY_SCORE[basePriority] ?? BASE_PRIORITY_SCORE.low;
  const severityBoost = Math.min(15, Math.round(Math.max(0, categorySeverity) * 0.15));
  const alertBoost = primaryAlert
    ? (ALERT_SEVERITY_BOOST[primaryAlert.severity] || 0)
    : 0;
  const multiAlertBoost = Math.min(10, Math.max(0, escalatingAlertCount - 1) * 5);
  const recurrenceBoost = isRecurringSourceEscalation ? 5 : 0;
  return Math.min(100, base + severityBoost + alertBoost + multiAlertBoost + recurrenceBoost);
}

function buildCorrelationSummary({
  primaryAlert,
  escalatingAlerts,
  isRecurringSourceEscalation,
  categorySeverity,
  riskScore,
}) {
  const parts = [];
  if (primaryAlert) {
    parts.push(`Correlated with ${primaryAlert.severity} alert: ${primaryAlert.title}.`);
  }
  if (escalatingAlerts.length > 1) {
    parts.push(`${escalatingAlerts.length} active alert(s) on this source.`);
  }
  if (isRecurringSourceEscalation) {
    parts.push('Repeated changes escalated action priority.');
  }
  if (!parts.length && (riskScore > 0 || categorySeverity > 0)) {
    parts.push(`Prioritized from scan risk (${riskScore}/100) and finding severity (${categorySeverity}).`);
  }
  return parts.join(' ') || null;
}

function maxSeverityForCategories(findings, categories) {
  return findings
    .filter((finding) => categories.includes(finding.category))
    .reduce((max, finding) => Math.max(max, Number(finding.severity) || 0), 0);
}

function prioritizeItem(item, findings, context) {
  const categorySeverity = item.categorySeverity
    ?? maxSeverityForCategories(findings, item.sourceCategories || [])
    ?? context?.maxFindingSeverity
    ?? 0;
  const escalatingAlerts = context?.escalatingAlerts || [];
  const primaryAlert = context?.primaryAlert || null;
  const isRecurringSourceEscalation = Boolean(context?.isRecurringSourceEscalation);
  const riskScore = context?.riskScore ?? 0;

  const priorityScore = computePriorityScore({
    basePriority: item.priority,
    categorySeverity,
    primaryAlert,
    escalatingAlertCount: escalatingAlerts.length,
    isRecurringSourceEscalation,
  });

  const priority = priorityFromScore(priorityScore);
  const correlationSummary = buildCorrelationSummary({
    primaryAlert,
    escalatingAlerts,
    isRecurringSourceEscalation,
    categorySeverity,
    riskScore,
  });

  return {
    title: item.title,
    description: item.description,
    category: item.category,
    priority,
    priorityScore,
    alertId: primaryAlert?.id || null,
    monitoredSourceId: context?.monitoredSourceId || null,
    correlationSummary,
    metadata: {
      basePriority: item.priority,
      categorySeverity,
      riskScore,
      alertCount: escalatingAlerts.length,
      highestAlertSeverity: primaryAlert?.severity || null,
      isRecurringSourceEscalation,
      correlatedAlertTypes: [...new Set(escalatingAlerts.map((alert) => alert.type))],
    },
  };
}

export function buildRecommendations(findings = [], context = null) {
  const signals = context?.findingSignals || correlateFindings(findings);
  const drafts = [];

  if (signals.hasCredentialLikeFinding) {
    drafts.push({
      title: 'Review possible secrets',
      description: 'Check whether the detected value is genuine. If it is, rotate it and remove it from the file.',
      priority: 'urgent',
      category: 'credentials',
      sourceCategories: ['api-key-like', 'credential-label'],
    });
  }
  if (signals.hasMultipleHighConfidenceFindings) {
    drafts.push({
      title: 'Perform a detailed document review',
      description: 'Multiple high-confidence potential matches occurred together.',
      priority: 'high',
      category: 'multi-finding',
      categorySeverity: context?.maxFindingSeverity || 0,
    });
  }
  if (signals.hasPersonalInfo) {
    drafts.push({
      title: 'Review personal information',
      description: 'Remove unnecessary personal details before sharing the file.',
      priority: 'medium',
      category: 'pii',
      sourceCategories: ['email', 'phone', 'aadhaar-like'],
    });
  }
  if (signals.hasEmailExposure) {
    drafts.push({
      title: 'Review the reported email exposure',
      description: 'Review the provider result, secure the affected account, and enable multifactor authentication.',
      priority: 'urgent',
      category: 'email-exposure',
      sourceCategories: ['email-exposure'],
    });
  }
  if (signals.hasUrlSafetyRisk) {
    drafts.push({
      title: 'Review the URL reputation result',
      description: 'Confirm the destination before opening it and avoid entering credentials on an untrusted page.',
      priority: 'high',
      category: 'url-safety',
      sourceCategories: ['url-safety'],
    });
  }
  if (signals.hasBrowserSecurityGap) {
    const browserSeverity = maxSeverityForCategories(findings, ['browser-security']);
    drafts.push({
      title: 'Harden browser security posture',
      description: 'Address flagged browser runtime or hardening gaps such as password saving, third-party cookies, or outdated protections.',
      priority: browserSeverity >= 22 ? 'high' : 'medium',
      category: 'browser-security',
      sourceCategories: ['browser-security'],
    });
  }

  if (drafts.length === 0 && context?.escalatingAlerts?.length) {
    const topAlert = context.primaryAlert;
    drafts.push({
      title: 'Investigate source change alert',
      description: topAlert?.description || 'Review recent changes detected on this monitored source.',
      priority: topAlert?.severity === 'critical' ? 'urgent' : 'high',
      category: 'alert-response',
      categorySeverity: context.maxFindingSeverity || 0,
    });
  }

  return drafts
    .map((item) => prioritizeItem(item, findings, context))
    .sort((left, right) => right.priorityScore - left.priorityScore);
}

export async function correlateAlertWithRecommendations({
  userId,
  scanId,
  alert,
  monitoredSourceId = null,
  transaction,
}) {
  if (!alert || alert.type === 'risk-reduced') return [];
  const recommendations = await Recommendation.findAll({
    where: { userId, scanId },
    transaction,
  });

  if (recommendations.length === 0) {
    const priorityScore = computePriorityScore({
      basePriority: alert.severity === 'critical' ? 'urgent' : 'high',
      categorySeverity: 0,
      primaryAlert: alert,
      escalatingAlertCount: 1,
      isRecurringSourceEscalation: false,
    });
    const created = await Recommendation.create({
      userId,
      scanId,
      title: 'Investigate provider change alert',
      description: alert.description,
      category: 'alert-response',
      priority: priorityFromScore(priorityScore),
      priorityScore,
      alertId: alert.id,
      monitoredSourceId,
      correlationSummary: `Correlated with ${alert.severity} alert: ${alert.title}.`,
      metadata: {
        basePriority: alert.severity === 'critical' ? 'urgent' : 'high',
        alertCount: 1,
        highestAlertSeverity: alert.severity,
        correlatedAlertTypes: [alert.type],
      },
    }, { transaction });
    return [created];
  }

  const updated = [];
  for (const recommendation of recommendations) {
    const meta = recommendation.metadata || {};
    const existingTypes = Array.isArray(meta.correlatedAlertTypes) ? meta.correlatedAlertTypes : [];
    const correlatedAlertTypes = [...new Set([...existingTypes, alert.type])];
    const alertCount = Math.max(1, (meta.alertCount || 0) + 1);
    const highestAlertSeverity = meta.highestAlertSeverity
      ? ([{ severity: meta.highestAlertSeverity }, alert].sort(compareAlertSeverity)[0]?.severity || alert.severity)
      : alert.severity;
    const isRecurringSourceEscalation = alertCount >= 2 || Boolean(meta.isRecurringSourceEscalation);

    const priorityScore = computePriorityScore({
      basePriority: meta.basePriority || recommendation.priority,
      categorySeverity: meta.categorySeverity || 0,
      primaryAlert: { severity: highestAlertSeverity },
      escalatingAlertCount: alertCount,
      isRecurringSourceEscalation,
    });

    recommendation.priorityScore = priorityScore;
    recommendation.priority = priorityFromScore(priorityScore);
    if (!recommendation.alertId || compareAlertSeverity(alert, { severity: meta.highestAlertSeverity }) < 0) {
      recommendation.alertId = alert.id;
    }
    if (monitoredSourceId) recommendation.monitoredSourceId = monitoredSourceId;
    recommendation.correlationSummary = buildCorrelationSummary({
      primaryAlert: alert,
      escalatingAlerts: new Array(alertCount).fill(alert),
      isRecurringSourceEscalation,
      categorySeverity: meta.categorySeverity || 0,
      riskScore: meta.riskScore || 0,
    });
    recommendation.metadata = {
      ...meta,
      alertCount,
      highestAlertSeverity,
      isRecurringSourceEscalation,
      correlatedAlertTypes,
    };
    await recommendation.save({ transaction });
    updated.push(recommendation);
  }
  return updated;
}
