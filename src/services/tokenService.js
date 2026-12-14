import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';
import sequelize from '../config/database.js';
import { RefreshToken, User } from '../models/index.js';
import { createError } from '../utils/http.js';

const ISSUER = 'digital-shadow';
const AUDIENCE = 'digital-shadow-api';

function secret(name) {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is required`);
  return value;
}

function hashToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

function verify(token, signingSecret, type) {
  const payload = jwt.verify(token, signingSecret, {
    issuer: ISSUER,
    audience: AUDIENCE,
  });
  if (payload.type !== type || !payload.sub) {
    throw createError(401, 'Invalid token');
  }
  return payload;
}

export function verifyAccessToken(token) {
  return verify(token, secret('JWT_SECRET'), 'access');
}

export function verifyRefreshToken(token) {
  return verify(token, secret('JWT_REFRESH_SECRET'), 'refresh');
}

export async function issueTokenPair(user, transaction) {
  const accessToken = jwt.sign(
    { sub: user.id, email: user.email, type: 'access' },
    secret('JWT_SECRET'),
    {
      expiresIn: process.env.JWT_ACCESS_EXPIRES_IN || '15m',
      issuer: ISSUER,
      audience: AUDIENCE,
    },
  );
  const refreshToken = jwt.sign(
    { sub: user.id, type: 'refresh', jti: crypto.randomUUID() },
    secret('JWT_REFRESH_SECRET'),
    {
      expiresIn: process.env.JWT_REFRESH_EXPIRES_IN || '7d',
      issuer: ISSUER,
      audience: AUDIENCE,
    },
  );
  const refreshPayload = jwt.decode(refreshToken);
  if (!refreshPayload?.exp) throw new Error('Refresh token expiration missing');
  await RefreshToken.create({
    userId: user.id,
    tokenHash: hashToken(refreshToken),
    expiresAt: new Date(refreshPayload.exp * 1000),
  }, { transaction });

  return { accessToken, refreshToken };
}

export async function rotateRefreshToken(token) {
  const payload = verifyRefreshToken(token);
  const transaction = await sequelize.transaction();
  try {
    const storedToken = await RefreshToken.findOne({
      where: { tokenHash: hashToken(token) },
      transaction,
      lock: transaction.LOCK.UPDATE,
    });
    if (!storedToken || storedToken.userId !== payload.sub || storedToken.expiresAt <= new Date()) {
      if (storedToken) await storedToken.destroy({ transaction });
      throw createError(401, 'Refresh token is invalid or expired');
    }

    const user = await User.findByPk(payload.sub, { transaction });
    if (!user) throw createError(401, 'Refresh token user no longer exists');

    await storedToken.destroy({ transaction });
    const pair = await issueTokenPair(user, transaction);
    await transaction.commit();
    return pair;
  } catch (error) {
    await transaction.rollback();
    throw error;
  }
}

export async function revokeRefreshToken(token, userId) {
  const payload = verifyRefreshToken(token);
  if (payload.sub !== userId) throw createError(401, 'Refresh token does not belong to this user');
  await RefreshToken.destroy({ where: { tokenHash: hashToken(token) } });
}
