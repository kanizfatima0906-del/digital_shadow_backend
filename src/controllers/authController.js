import bcrypt from 'bcryptjs';
import { User } from '../models/index.js';
import {
  issueTokenPair,
  revokeRefreshToken,
  rotateRefreshToken,
} from '../services/tokenService.js';
import { validateRegistration } from '../validators/authValidator.js';
import { createError } from '../utils/http.js';

function authResponse(user, pair) {
  return {
    accessToken: pair.accessToken,
    refreshToken: pair.refreshToken,
    token: pair.accessToken,
    tokenType: 'Bearer',
    user: { id: user.id, name: user.name, email: user.email },
  };
}

export async function register(req, res, next) {
  try {
    const validation = validateRegistration(req.body);
    if (!validation.valid) return res.status(400).json({ message: validation.message });
    const { name, email, password } = req.body;
    const user = await User.create({
      name: name.trim(),
      email: email.trim().toLowerCase(),
      passwordHash: await bcrypt.hash(password, 12),
    });
    const pair = await issueTokenPair(user);
    res.status(201).json(authResponse(user, pair));
  } catch (error) { next(error); }
}

export async function login(req, res, next) {
  try {
    const email = req.body?.email?.trim().toLowerCase();
    const user = await User.findOne({ where: { email } });
    if (!user || !(await bcrypt.compare(req.body?.password || '', user.passwordHash))) {
      return res.status(401).json({ message: 'Invalid email or password' });
    }
    const pair = await issueTokenPair(user);
    res.json(authResponse(user, pair));
  } catch (error) { next(error); }
}

export async function refresh(req, res, next) {
  try {
    const token = req.body?.refreshToken;
    if (!token) throw createError(400, 'Refresh token is required');
    const pair = await rotateRefreshToken(token);
    res.json({
      accessToken: pair.accessToken,
      refreshToken: pair.refreshToken,
      token: pair.accessToken,
      tokenType: 'Bearer',
    });
  } catch (error) { next(error); }
}

export async function logout(req, res, next) {
  try {
    const token = req.body?.refreshToken;
    if (!token) throw createError(400, 'Refresh token is required');
    await revokeRefreshToken(token, req.user.id);
    res.status(204).send();
  } catch (error) { next(error); }
}

export async function me(req, res, next) {
  try {
    const user = await User.findByPk(req.user.id, { attributes: ['id', 'name', 'email'] });
    if (!user) throw createError(404, 'User not found');
    res.json({ user });
  } catch (error) { next(error); }
}
