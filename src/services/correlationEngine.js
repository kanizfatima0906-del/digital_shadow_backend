export function correlateFindings(findings) {
  const categories = new Set(findings.map((finding) => finding.category));
  return {
    hasCredentialLikeFinding:
      categories.has('api-key-like') || categories.has('credential-label'),
    hasMultipleHighConfidenceFindings:
      findings.filter((finding) => finding.confidence >= 0.8).length >= 2,
  };
}
