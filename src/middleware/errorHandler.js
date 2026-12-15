export function errorHandler(error, _req, res, _next) {
  if (error.name === 'SequelizeUniqueConstraintError') {
    return res.status(409).json({ message: 'Email already registered' });
  }
  if (error.name === 'SequelizeValidationError') {
    return res.status(400).json({ message: error.errors?.[0]?.message || 'Invalid data' });
  }
  if (error.name === 'JsonWebTokenError' || error.name === 'TokenExpiredError') {
    return res.status(401).json({ message: 'Invalid or expired token' });
  }
  if (error.name === 'SequelizeDatabaseError' && error.parent?.code === '22P02') {
    return res.status(400).json({ message: 'Invalid identifier or parameter format' });
  }
  if (error.type === 'entity.parse.failed') {
    return res.status(400).json({ message: 'Invalid JSON body' });
  }

  const status = Number.isInteger(error.status) ? error.status : 500;
  if (status >= 500) console.error(error);
  return res.status(status).json({
    message: status >= 500 ? 'Server error' : error.message,
  });
}
