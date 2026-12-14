export function calculateRisk(findings) {
  const score = Math.min(100, Math.round(findings.reduce(
    (total, finding) => total + finding.severity * finding.confidence, 0,
  )));
  const riskLevel = score <= 25 ? 'Low' : score <= 50 ? 'Moderate' : score <= 75 ? 'High' : 'Critical';
  const categories = [...new Set(findings.map((finding) => finding.category))];
  return {
    score,
    riskLevel,
    explanation: categories.length
      ? `Score based on ${findings.length} masked potential match(es) in: ${categories.join(', ')}.`
      : 'No supported potential patterns were detected.',
  };
}

