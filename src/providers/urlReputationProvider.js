import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';
import { createError } from '../utils/http.js';

function isPrivateIPv4(address) {
  const parts = address.split('.').map(Number);
  if (parts.some((part) => Number.isNaN(part))) return true;
  const [a, b] = parts;
  return a === 0
    || a === 10
    || a === 127
    || (a === 169 && b === 254)
    || (a === 172 && b >= 16 && b <= 31)
    || (a === 192 && b === 168)
    || (a === 100 && b >= 64 && b <= 127)
    || a >= 224;
}

function isPrivateIPv6(address) {
  const normalized = address.toLowerCase();
  if (normalized === '::' || normalized === '::1') return true;
  if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true;
  if (normalized.startsWith('fe8') || normalized.startsWith('fe9')
    || normalized.startsWith('fea') || normalized.startsWith('feb')) return true;
  if (normalized.startsWith('::ffff:')) {
    return isPrivateIPv4(normalized.slice(7));
  }
  return false;
}

function isPrivateAddress(address) {
  const type = net.isIP(address);
  if (type === 4) return isPrivateIPv4(address);
  if (type === 6) return isPrivateIPv6(address);
  return true;
}

export function urlHash(url) {
  return crypto.createHash('sha256').update(url).digest('hex');
}

export function providerName() {
  return process.env.URL_REPUTATION_PROVIDER_NAME
    || process.env.URL_REPUTATION_PROVIDER
    || 'mock';
}

export async function normalizeUrl(input) {
  if (typeof input !== 'string') throw createError(400, 'A URL is required');
  let parsed;
  try {
    parsed = new URL(input.trim());
  } catch {
    throw createError(400, 'Enter a valid URL');
  }

  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw createError(400, 'Only HTTP and HTTPS URLs are supported');
  }
  if (parsed.username || parsed.password) {
    throw createError(400, 'URLs containing credentials are not supported');
  }
  if (parsed.hostname === 'localhost' || parsed.hostname.endsWith('.localhost')) {
    throw createError(400, 'Localhost URLs are not supported');
  }

  parsed.hash = '';
  parsed.searchParams.forEach((_value, key) => parsed.searchParams.set(key, 'redacted'));
  parsed.hostname = parsed.hostname.toLowerCase();
  const hostname = parsed.hostname.replace(/^\[|\]$/g, '');
  const directIp = net.isIP(hostname);
  let addresses;
  try {
    addresses = directIp
      ? [hostname]
      : (await dns.lookup(hostname, { all: true })).map((item) => item.address);
  } catch {
    throw createError(400, 'The URL hostname could not be resolved');
  }

  if (!addresses.length || addresses.some(isPrivateAddress)) {
    throw createError(400, 'Private or local network URLs are not supported');
  }

  const normalizedUrl = parsed.toString();
  return {
    normalizedUrl,
    normalizedHost: hostname,
  };
}

function normalizeProviderResult(result) {
  const riskLevel = ['safe', 'suspicious', 'malicious'].includes(result.riskLevel)
    ? result.riskLevel
    : null;
  if (!riskLevel) throw createError(502, 'URL reputation provider returned an invalid risk level');
  const threatCategories = Array.isArray(result.threatCategories)
    ? result.threatCategories.filter((item) => typeof item === 'string').slice(0, 10)
    : [];
  return {
    status: typeof result.status === 'string' ? result.status : 'completed',
    riskLevel,
    threatCategories,
    providerReference: typeof result.providerReference === 'string'
      ? crypto.createHash('sha256').update(result.providerReference).digest('hex')
      : null,
    metadata: {},
  };
}

async function checkMockProvider(normalizedUrl) {
  const hash = urlHash(normalizedUrl);
  const unsafe = /(?:malware|phishing|suspicious|bad)/i.test(normalizedUrl);
  const riskLevel = unsafe ? 'malicious' : 'safe';
  return normalizeProviderResult({
    status: 'completed',
    riskLevel,
    threatCategories: unsafe ? ['mock-threat'] : [],
    providerReference: `mock-${hash.slice(0, 12)}`,
    metadata: { mode: 'mock' },
  });
}

async function checkHttpProvider(normalizedUrl) {
  const url = process.env.URL_REPUTATION_PROVIDER_URL;
  if (!url) throw createError(500, 'URL reputation provider URL is not configured');
  let parsedProviderUrl;
  try {
    parsedProviderUrl = new URL(url);
  } catch {
    throw createError(500, 'URL reputation provider URL is invalid');
  }
  if (parsedProviderUrl.protocol !== 'https:' && !(
    parsedProviderUrl.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(parsedProviderUrl.hostname)
  )) {
    throw createError(500, 'URL reputation provider URL must use HTTPS');
  }

  const controller = new AbortController();
  const timeout = setTimeout(
    () => controller.abort(),
    Number(process.env.URL_REPUTATION_PROVIDER_TIMEOUT_MS) || 8000,
  );
  try {
    const response = await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(process.env.URL_REPUTATION_PROVIDER_TOKEN
          ? { Authorization: `Bearer ${process.env.URL_REPUTATION_PROVIDER_TOKEN}` }
          : {}),
      },
      body: JSON.stringify({ url: normalizedUrl }),
      redirect: 'manual',
      signal: controller.signal,
    });
    if (response.status >= 300 && response.status < 400) {
      throw createError(502, 'URL reputation provider redirected unexpectedly');
    }
    if (!response.ok) throw createError(502, 'URL reputation provider request failed');
    const result = await response.json();
    return {
      ...normalizeProviderResult(result),
      metadata: { mode: 'http' },
    };
  } catch (error) {
    if (error.name === 'AbortError') throw createError(504, 'URL reputation provider timed out');
    if (error.status) throw error;
    throw createError(502, 'URL reputation provider request failed');
  } finally {
    clearTimeout(timeout);
  }
}

export async function checkUrlReputation(normalizedUrl) {
  const provider = process.env.URL_REPUTATION_PROVIDER || 'mock';
  if (provider === 'mock') return checkMockProvider(normalizedUrl);
  if (provider === 'http') return checkHttpProvider(normalizedUrl);
  throw createError(500, 'Unsupported URL reputation provider');
}
