import { verifyAccessToken } from '../services/tokenService.js';
import { createError } from '../utils/http.js';

export function requireAuth(req, res, next) {
  const header = req.headers.authorization;
  if (!header?.startsWith('Bearer ')) {
    return next(createError(401, 'Authentication required'));
  }
  try {
    const payload = verifyAccessToken(header.slice(7));
    req.user = { id: payload.sub, email: payload.email };
    next();
  } catch {
    next(createError(401, 'Invalid or expired access token'));
  }
}
