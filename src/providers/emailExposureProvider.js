import crypto from 'node:crypto';
import { createError } from '../utils/http.js';

function normalizedEmail(email) {
  return email.trim().toLowerCase();
}

export function emailHash(email) {
  return crypto.createHash('sha256').update(normalizedEmail(email)).digest('hex');
}

export function maskEmail(email) {
  const [local, domain] = normalizedEmail(email).split('@');
  if (!domain) return '***';
  const visible = local.slice(0, 1);
  return `${visible}${'*'.repeat(Math.max(3, local.length - 1))}@${domain}`;
}

export function providerName() {
  return process.env.EMAIL_EXPOSURE_PROVIDER_NAME
    || process.env.EMAIL_EXPOSURE_PROVIDER
    || 'mock';
}

function normalizeProviderResult(result) {
  const exposureCount = Number(result.exposureCount);
  if (!Number.isInteger(exposureCount) || exposureCount < 0) {
    throw createError(502, 'Email exposure provider returned an invalid exposure count');
  }
  return {
    exposureCount,
    status: typeof result.status === 'string' ? result.status : 'completed',
    providerReference: typeof result.providerReference === 'string'
      ? crypto.createHash('sha256').update(result.providerReference).digest('hex')
      : null,
    metadata: {},
  };
}

async function checkMockProvider(email) {
  const hash = emailHash(email);
  const exposureCount = Number.parseInt(hash.slice(0, 4), 16) % 5;
  return normalizeProviderResult({
    exposureCount,
    status: 'completed',
    providerReference: `mock-${hash.slice(0, 12)}`,
    metadata: { mode: 'mock' },
  });
}

async function checkHttpProvider(email) {
  const url = process.env.EMAIL_EXPOSURE_PROVIDER_URL;
  if (!url) throw createError(500, 'Email exposure provider URL is not configured');
  const parsedUrl = new URL(url);
  const isLocal = ['localhost', '127.0.0.1'].includes(parsedUrl.hostname);
  if (parsedUrl.protocol !== 'https:' && !(parsedUrl.protocol === 'http:' && isLocal)) {
    throw createError(500, 'Email exposure provider URL must use HTTPS');
  }

  const controller = new AbortController();
  const timeout = setTimeout(
    () => controller.abort(),
    Number(process.env.EMAIL_EXPOSURE_PROVIDER_TIMEOUT_MS) || 8000,
  );
  try {
    const response = await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(process.env.EMAIL_EXPOSURE_PROVIDER_TOKEN
          ? { Authorization: `Bearer ${process.env.EMAIL_EXPOSURE_PROVIDER_TOKEN}` }
          : {}),
      },
      body: JSON.stringify({ email: normalizedEmail(email) }),
      signal: controller.signal,
    });
    if (!response.ok) throw createError(502, 'Email exposure provider request failed');
    const result = await response.json();
    return {
      ...normalizeProviderResult(result),
      metadata: { mode: 'http' },
    };
  } catch (error) {
    if (error.name === 'AbortError') {
      throw createError(504, 'Email exposure provider timed out');
    }
    if (error.status) throw error;
    throw createError(502, 'Email exposure provider request failed');
  } finally {
    clearTimeout(timeout);
  }
}

export async function checkEmailExposure(email) {
  const provider = process.env.EMAIL_EXPOSURE_PROVIDER || 'mock';
  if (provider === 'mock') return checkMockProvider(email);
  if (provider === 'http') return checkHttpProvider(email);
  throw createError(500, 'Unsupported email exposure provider');
}
