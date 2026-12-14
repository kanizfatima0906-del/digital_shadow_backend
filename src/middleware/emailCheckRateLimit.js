import { createError } from '../utils/http.js';

const WINDOW_MS = 60 * 1000;
const LIMIT = 5;
const attempts = new Map();

export function emailCheckRateLimit(req, _res, next) {
  const now = Date.now();
  const key = req.user.id;
  const current = attempts.get(key);
  if (!current || current.resetAt <= now) {
    attempts.set(key, { count: 1, resetAt: now + WINDOW_MS });
    return next();
  }
  if (current.count >= LIMIT) {
    return next(createError(429, 'Email exposure check rate limit exceeded'));
  }
  current.count += 1;
  next();
}
