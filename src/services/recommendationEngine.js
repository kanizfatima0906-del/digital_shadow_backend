import { correlateFindings } from './correlationEngine.js';

export function buildRecommendations(findings) {
  const correlations = correlateFindings(findings);
  const recommendations = [];
  if (correlations.hasCredentialLikeFinding) {
    recommendations.push({
      title: 'Review possible secrets',
      description: 'Check whether the detected value is genuine. If it is, rotate it and remove it from the file.',
      priority: 'urgent',
    });
  }
  if (correlations.hasMultipleHighConfidenceFindings) {
    recommendations.push({
      title: 'Perform a detailed document review',
      description: 'Multiple high-confidence potential matches occurred together.',
      priority: 'high',
    });
  }
  if (findings.some((finding) => ['email', 'phone', 'aadhaar-like'].includes(finding.category))) {
    recommendations.push({
      title: 'Review personal information',
      description: 'Remove unnecessary personal details before sharing the file.',
      priority: 'medium',
    });
  }
  return recommendations;
}
