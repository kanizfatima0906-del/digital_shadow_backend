const ALLOWED_TYPES = ['txt', 'csv', 'md', 'email', 'url', 'browser'];

export function validateScan(body = {}) {
  if (!body.fileName || !ALLOWED_TYPES.includes(body.fileType)) {
    return { valid: false, message: 'Provide supported file metadata' };
  }
  if (!Array.isArray(body.findings) || !body.findings.every(isValidFinding)) {
    return { valid: false, message: 'Provide valid masked findings' };
  }
  if (body.sourceType !== undefined && typeof body.sourceType !== 'string') {
    return { valid: false, message: 'Source type must be a string' };
  }
  if (body.sourceIdentifier !== undefined && typeof body.sourceIdentifier !== 'string') {
    return { valid: false, message: 'Source identifier must be a string' };
  }
  if (body.sourceIdentifier !== undefined && body.sourceIdentifier.length > 255) {
    return { valid: false, message: 'Source identifier must be 255 characters or fewer' };
  }
  return { valid: true };
}

function isValidFinding(finding) {
  return finding && typeof finding.category === 'string'
    && typeof finding.maskedValue === 'string'
    && Number.isFinite(finding.confidence) && finding.confidence >= 0 && finding.confidence <= 1
    && Number.isInteger(finding.severity) && finding.severity >= 0;
}
