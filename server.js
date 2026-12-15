import './src/config/loadEnv.js';
import express from 'express';
import cors from 'cors';
import sequelize from './src/config/database.js';
import authRoutes from './src/routes/authRoutes.js';
import scanRoutes from './src/routes/scanRoutes.js';
import dashboardRoutes from './src/routes/dashboardRoutes.js';
import recommendationRoutes from './src/routes/recommendationRoutes.js';
import alertRoutes from './src/routes/alertRoutes.js';
import monitoredSourceRoutes from './src/routes/monitoredSourceRoutes.js';
import timelineRoutes from './src/routes/timelineRoutes.js';
import emailExposureRoutes from './src/routes/emailExposureRoutes.js';
import urlSafetyRoutes from './src/routes/urlSafetyRoutes.js';
import browserSecurityRoutes from './src/routes/browserSecurityRoutes.js';
import schedulerRoutes from './src/routes/schedulerRoutes.js';
import {
  startBackgroundScheduler,
  stopBackgroundScheduler,
} from './src/services/schedulerService.js';
import { errorHandler } from './src/middleware/errorHandler.js';

const app = express();
const allowedOrigins = [
  'http://localhost:5173',
  'http://127.0.0.1:5173',
  ...(process.env.CLIENT_URL || '')
    .split(',')
    .map((origin) => origin.trim().replace(/\/+$/, ''))
    .filter(Boolean),
];

app.use(cors({
  origin(origin, callback) {
    if (!origin || allowedOrigins.includes(origin)) {
      callback(null, true);
    } else {
      const error = new Error(`Origin ${origin} is not allowed by CORS`);
      error.status = 403;
      callback(error);
    }
  },
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization'],
}));
app.use(express.json({ limit: '100kb' }));

app.get('/api/health', (_req, res) => res.json({ status: 'ok' }));
app.use('/api/auth', authRoutes);
app.use('/api/scans', scanRoutes);
app.use('/api/dashboard', dashboardRoutes);
app.use('/api/recommendations', recommendationRoutes);
app.use('/api/alerts', alertRoutes);
app.use('/api/monitored-sources', monitoredSourceRoutes);
app.use('/api/timeline', timelineRoutes);
app.use('/api/email-exposure', emailExposureRoutes);
app.use('/api/url-safety', urlSafetyRoutes);
app.use('/api/browser-security', browserSecurityRoutes);
app.use('/api/scheduler', schedulerRoutes);
app.use(errorHandler);

const port = process.env.PORT || 5000;

try {
  await sequelize.authenticate();
  const server = app.listen(port, () => {
    console.log(`Digital Shadow API listening on ${port}`);
    const scheduler = startBackgroundScheduler();
    if (scheduler.started) {
      console.log(`Background scheduler started (poll interval ${scheduler.pollIntervalMs}ms)`);
    }
  });
  const shutdown = () => {
    stopBackgroundScheduler();
    server.close(() => {
      sequelize.close().finally(() => process.exit(0));
    });
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
} catch (error) {
  console.error('Database connection failed:', error);
  process.exit(1);
}
