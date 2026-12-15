import { DataTypes } from 'sequelize';
import sequelize from '../config/database.js';

export const User = sequelize.define('User', {
  id: { type: DataTypes.UUID, defaultValue: DataTypes.UUIDV4, primaryKey: true },
  name: { type: DataTypes.STRING, allowNull: false },
  email: { type: DataTypes.STRING, allowNull: false, unique: true, validate: { isEmail: true } },
  passwordHash: { type: DataTypes.STRING, allowNull: false },
}, { underscored: true, tableName: 'users' });

export const RefreshToken = sequelize.define('RefreshToken', {
  id: { type: DataTypes.UUID, defaultValue: DataTypes.UUIDV4, primaryKey: true },
  userId: {
    type: DataTypes.UUID,
    allowNull: false,
    references: { model: 'users', key: 'id' },
  },
  tokenHash: { type: DataTypes.STRING(64), allowNull: false, unique: true },
  expiresAt: { type: DataTypes.DATE, allowNull: false },
}, { underscored: true, tableName: 'refresh_tokens' });

export const Scan = sequelize.define('Scan', {
  id: { type: DataTypes.UUID, defaultValue: DataTypes.UUIDV4, primaryKey: true },
  fileName: { type: DataTypes.STRING, allowNull: false },
  fileType: { type: DataTypes.STRING, allowNull: false },
  status: { type: DataTypes.STRING, defaultValue: 'completed' },
  scannedAt: { type: DataTypes.DATE, defaultValue: DataTypes.NOW },
  sourceType: { type: DataTypes.STRING, defaultValue: 'local-file' },
  sourceIdentifier: { type: DataTypes.STRING, allowNull: true },
  fingerprint: { type: DataTypes.STRING(64), allowNull: true },
  monitoredSourceId: { type: DataTypes.UUID, allowNull: true },
}, { underscored: true, tableName: 'scans' });

export const MonitoredSource = sequelize.define('MonitoredSource', {
  id: { type: DataTypes.UUID, defaultValue: DataTypes.UUIDV4, primaryKey: true },
  sourceType: { type: DataTypes.STRING, allowNull: false, defaultValue: 'local-file' },
  sourceIdentifier: { type: DataTypes.STRING, allowNull: false },
  displayName: { type: DataTypes.STRING, allowNull: false },
  enabled: { type: DataTypes.BOOLEAN, allowNull: false, defaultValue: true },
  status: { type: DataTypes.STRING, allowNull: false, defaultValue: 'active' },
  lastCheckedAt: { type: DataTypes.DATE, allowNull: true },
  lastScanId: { type: DataTypes.UUID, allowNull: true },
  lastFingerprint: { type: DataTypes.STRING(64), allowNull: true },
  lastRiskScore: { type: DataTypes.INTEGER, allowNull: true },
  scheduleEnabled: { type: DataTypes.BOOLEAN, allowNull: false, defaultValue: false },
  checkIntervalHours: { type: DataTypes.INTEGER, allowNull: false, defaultValue: 168 },
  nextCheckAt: { type: DataTypes.DATE, allowNull: true },
  lastScheduledRunAt: { type: DataTypes.DATE, allowNull: true },
  lastScheduleStatus: { type: DataTypes.STRING, allowNull: true },
}, {
  underscored: true,
  tableName: 'monitored_sources',
  indexes: [{
    unique: true,
    fields: ['user_id', 'source_type', 'source_identifier'],
  }],
});

export const Finding = sequelize.define('Finding', {
  id: { type: DataTypes.UUID, defaultValue: DataTypes.UUIDV4, primaryKey: true },
  category: { type: DataTypes.STRING, allowNull: false },
  maskedValue: { type: DataTypes.STRING, allowNull: false },
  confidence: { type: DataTypes.FLOAT, allowNull: false },
  severity: { type: DataTypes.INTEGER, allowNull: false },
  status: { type: DataTypes.STRING, allowNull: false, defaultValue: 'open' },
  resolvedAt: { type: DataTypes.DATE, allowNull: true },
  resolutionSource: { type: DataTypes.STRING, allowNull: true },
}, { underscored: true, tableName: 'findings' });

export const RiskAssessment = sequelize.define('RiskAssessment', {
  id: { type: DataTypes.UUID, defaultValue: DataTypes.UUIDV4, primaryKey: true },
  score: { type: DataTypes.INTEGER, allowNull: false },
  riskLevel: { type: DataTypes.STRING, allowNull: false },
  explanation: { type: DataTypes.TEXT, allowNull: false },
}, { underscored: true, tableName: 'risk_assessments' });

export const Recommendation = sequelize.define('Recommendation', {
  id: { type: DataTypes.UUID, defaultValue: DataTypes.UUIDV4, primaryKey: true },
  title: { type: DataTypes.STRING, allowNull: false },
  description: { type: DataTypes.TEXT, allowNull: false },
  priority: { type: DataTypes.STRING, allowNull: false },
  priorityScore: { type: DataTypes.INTEGER, allowNull: false, defaultValue: 0 },
  category: { type: DataTypes.STRING, allowNull: true },
  status: { type: DataTypes.STRING, defaultValue: 'open' },
  alertId: { type: DataTypes.UUID, allowNull: true },
  monitoredSourceId: { type: DataTypes.UUID, allowNull: true },
  correlationSummary: { type: DataTypes.TEXT, allowNull: true },
  metadata: { type: DataTypes.JSONB, defaultValue: {} },
}, { underscored: true, tableName: 'recommendations' });

export const Alert = sequelize.define('Alert', {
  id: { type: DataTypes.UUID, defaultValue: DataTypes.UUIDV4, primaryKey: true },
  type: { type: DataTypes.STRING, allowNull: false },
  severity: { type: DataTypes.STRING, allowNull: false },
  title: { type: DataTypes.STRING, allowNull: false },
  description: { type: DataTypes.TEXT, allowNull: false },
  status: { type: DataTypes.STRING, defaultValue: 'open' },
  previousScanId: { type: DataTypes.UUID, allowNull: true },
  metadata: { type: DataTypes.JSONB, defaultValue: {} },
}, { underscored: true, tableName: 'alerts' });

export const TimelineEvent = sequelize.define('TimelineEvent', {
  id: { type: DataTypes.UUID, defaultValue: DataTypes.UUIDV4, primaryKey: true },
  eventType: { type: DataTypes.STRING, allowNull: false },
  title: { type: DataTypes.STRING, allowNull: false },
  description: { type: DataTypes.TEXT, allowNull: false },
  severity: { type: DataTypes.STRING, allowNull: false, defaultValue: 'low' },
  metadata: { type: DataTypes.JSONB, defaultValue: {} },
  scanId: { type: DataTypes.UUID, allowNull: true },
  alertId: { type: DataTypes.UUID, allowNull: true },
  findingId: { type: DataTypes.UUID, allowNull: true },
  monitoredSourceId: { type: DataTypes.UUID, allowNull: true },
}, { underscored: true, tableName: 'timeline_events' });

export const EmailExposureCheck = sequelize.define('EmailExposureCheck', {
  id: { type: DataTypes.UUID, defaultValue: DataTypes.UUIDV4, primaryKey: true },
  provider: { type: DataTypes.STRING, allowNull: false },
  emailHash: { type: DataTypes.STRING(64), allowNull: false },
  maskedEmail: { type: DataTypes.STRING, allowNull: false },
  exposureCount: { type: DataTypes.INTEGER, allowNull: false, defaultValue: 0 },
  status: { type: DataTypes.STRING, allowNull: false, defaultValue: 'completed' },
  checkedAt: { type: DataTypes.DATE, allowNull: false, defaultValue: DataTypes.NOW },
  providerReference: { type: DataTypes.STRING, allowNull: true },
  metadata: { type: DataTypes.JSONB, defaultValue: {} },
}, { underscored: true, tableName: 'email_exposure_checks' });

export const UrlSafetyCheck = sequelize.define('UrlSafetyCheck', {
  id: { type: DataTypes.UUID, defaultValue: DataTypes.UUIDV4, primaryKey: true },
  provider: { type: DataTypes.STRING, allowNull: false },
  urlHash: { type: DataTypes.STRING(64), allowNull: false },
  normalizedHost: { type: DataTypes.STRING, allowNull: false },
  status: { type: DataTypes.STRING, allowNull: false, defaultValue: 'completed' },
  riskLevel: { type: DataTypes.STRING, allowNull: false, defaultValue: 'safe' },
  threatCategories: { type: DataTypes.JSONB, defaultValue: [] },
  checkedAt: { type: DataTypes.DATE, allowNull: false, defaultValue: DataTypes.NOW },
  providerReference: { type: DataTypes.STRING, allowNull: true },
  metadata: { type: DataTypes.JSONB, defaultValue: {} },
}, { underscored: true, tableName: 'url_safety_checks' });

export const BrowserSecurityCheck = sequelize.define('BrowserSecurityCheck', {
  id: { type: DataTypes.UUID, defaultValue: DataTypes.UUIDV4, primaryKey: true },
  profileName: { type: DataTypes.STRING, allowNull: false },
  browserFamily: { type: DataTypes.STRING, allowNull: false, defaultValue: 'Unknown' },
  secureContext: { type: DataTypes.BOOLEAN, allowNull: false, defaultValue: false },
  passedCount: { type: DataTypes.INTEGER, allowNull: false, defaultValue: 0 },
  warningCount: { type: DataTypes.INTEGER, allowNull: false, defaultValue: 0 },
  failedCount: { type: DataTypes.INTEGER, allowNull: false, defaultValue: 0 },
  score: { type: DataTypes.INTEGER, allowNull: false, defaultValue: 0 },
  riskLevel: { type: DataTypes.STRING, allowNull: false, defaultValue: 'Low' },
  checksSummary: { type: DataTypes.JSONB, defaultValue: [] },
  checkedAt: { type: DataTypes.DATE, allowNull: false, defaultValue: DataTypes.NOW },
}, { underscored: true, tableName: 'browser_security_checks' });

export const ScheduledJobRun = sequelize.define('ScheduledJobRun', {
  id: { type: DataTypes.UUID, defaultValue: DataTypes.UUIDV4, primaryKey: true },
  userId: { type: DataTypes.UUID, allowNull: true },
  trigger: { type: DataTypes.STRING, allowNull: false, defaultValue: 'background' },
  status: { type: DataTypes.STRING, allowNull: false, defaultValue: 'completed' },
  dueSourcesFound: { type: DataTypes.INTEGER, allowNull: false, defaultValue: 0 },
  recheckedCount: { type: DataTypes.INTEGER, allowNull: false, defaultValue: 0 },
  remindersCreated: { type: DataTypes.INTEGER, allowNull: false, defaultValue: 0 },
  expiredTokensCleaned: { type: DataTypes.INTEGER, allowNull: false, defaultValue: 0 },
  errorCount: { type: DataTypes.INTEGER, allowNull: false, defaultValue: 0 },
  durationMs: { type: DataTypes.INTEGER, allowNull: false, defaultValue: 0 },
  metadata: { type: DataTypes.JSONB, defaultValue: {} },
  startedAt: { type: DataTypes.DATE, allowNull: false, defaultValue: DataTypes.NOW },
  completedAt: { type: DataTypes.DATE, allowNull: true },
}, { underscored: true, tableName: 'scheduled_job_runs' });

User.hasMany(Scan, { foreignKey: { name: 'userId', allowNull: false }, onDelete: 'CASCADE' });
User.hasMany(RefreshToken, { foreignKey: { name: 'userId', allowNull: false }, onDelete: 'CASCADE' });
RefreshToken.belongsTo(User, { foreignKey: { name: 'userId', allowNull: false } });
Scan.belongsTo(User, { foreignKey: { name: 'userId', allowNull: false } });
User.hasMany(MonitoredSource, { foreignKey: { name: 'userId', allowNull: false }, onDelete: 'CASCADE' });
MonitoredSource.belongsTo(User, { foreignKey: { name: 'userId', allowNull: false } });
MonitoredSource.hasMany(Scan, { foreignKey: { name: 'monitoredSourceId', allowNull: true }, onDelete: 'SET NULL' });
Scan.belongsTo(MonitoredSource, { foreignKey: { name: 'monitoredSourceId', allowNull: true } });
Scan.hasMany(Finding, { foreignKey: { name: 'scanId', allowNull: false }, onDelete: 'CASCADE' });
Finding.belongsTo(Scan, { foreignKey: { name: 'scanId', allowNull: false } });
Scan.hasOne(RiskAssessment, { foreignKey: { name: 'scanId', allowNull: false }, onDelete: 'CASCADE' });
RiskAssessment.belongsTo(Scan, { foreignKey: { name: 'scanId', allowNull: false } });
Scan.hasMany(Recommendation, { foreignKey: { name: 'scanId', allowNull: false }, onDelete: 'CASCADE' });
Recommendation.belongsTo(Scan, { foreignKey: { name: 'scanId', allowNull: false } });
User.hasMany(Recommendation, { foreignKey: { name: 'userId', allowNull: false }, onDelete: 'CASCADE' });
Recommendation.belongsTo(User, { foreignKey: { name: 'userId', allowNull: false } });
User.hasMany(Alert, { foreignKey: { name: 'userId', allowNull: false }, onDelete: 'CASCADE' });
Alert.belongsTo(User, { foreignKey: { name: 'userId', allowNull: false } });
Scan.hasMany(Alert, { foreignKey: { name: 'scanId', allowNull: false }, onDelete: 'CASCADE' });
Alert.belongsTo(Scan, { foreignKey: { name: 'scanId', allowNull: false } });
User.hasMany(TimelineEvent, { foreignKey: { name: 'userId', allowNull: false }, onDelete: 'CASCADE' });
TimelineEvent.belongsTo(User, { foreignKey: { name: 'userId', allowNull: false } });
Scan.hasMany(TimelineEvent, { foreignKey: { name: 'scanId', allowNull: true }, onDelete: 'SET NULL' });
TimelineEvent.belongsTo(Scan, { foreignKey: { name: 'scanId', allowNull: true } });
Alert.hasMany(TimelineEvent, { foreignKey: { name: 'alertId', allowNull: true }, onDelete: 'SET NULL' });
TimelineEvent.belongsTo(Alert, { foreignKey: { name: 'alertId', allowNull: true } });
Finding.hasMany(TimelineEvent, { foreignKey: { name: 'findingId', allowNull: true }, onDelete: 'SET NULL' });
TimelineEvent.belongsTo(Finding, { foreignKey: { name: 'findingId', allowNull: true } });
MonitoredSource.hasMany(TimelineEvent, { foreignKey: { name: 'monitoredSourceId', allowNull: true }, onDelete: 'SET NULL' });
TimelineEvent.belongsTo(MonitoredSource, { foreignKey: { name: 'monitoredSourceId', allowNull: true } });
User.hasMany(EmailExposureCheck, { foreignKey: { name: 'userId', allowNull: false }, onDelete: 'CASCADE' });
EmailExposureCheck.belongsTo(User, { foreignKey: { name: 'userId', allowNull: false } });
MonitoredSource.hasMany(EmailExposureCheck, { foreignKey: { name: 'monitoredSourceId', allowNull: false }, onDelete: 'CASCADE' });
EmailExposureCheck.belongsTo(MonitoredSource, { foreignKey: { name: 'monitoredSourceId', allowNull: false } });
User.hasMany(UrlSafetyCheck, { foreignKey: { name: 'userId', allowNull: false }, onDelete: 'CASCADE' });
UrlSafetyCheck.belongsTo(User, { foreignKey: { name: 'userId', allowNull: false } });
MonitoredSource.hasMany(UrlSafetyCheck, { foreignKey: { name: 'monitoredSourceId', allowNull: false }, onDelete: 'CASCADE' });
UrlSafetyCheck.belongsTo(MonitoredSource, { foreignKey: { name: 'monitoredSourceId', allowNull: false } });
Alert.hasMany(Recommendation, { foreignKey: { name: 'alertId', allowNull: true }, onDelete: 'SET NULL' });
Recommendation.belongsTo(Alert, { foreignKey: { name: 'alertId', allowNull: true } });
MonitoredSource.hasMany(Recommendation, { foreignKey: { name: 'monitoredSourceId', allowNull: true }, onDelete: 'SET NULL' });
Recommendation.belongsTo(MonitoredSource, { foreignKey: { name: 'monitoredSourceId', allowNull: true } });
User.hasMany(BrowserSecurityCheck, { foreignKey: { name: 'userId', allowNull: false }, onDelete: 'CASCADE' });
BrowserSecurityCheck.belongsTo(User, { foreignKey: { name: 'userId', allowNull: false } });
MonitoredSource.hasMany(BrowserSecurityCheck, { foreignKey: { name: 'monitoredSourceId', allowNull: false }, onDelete: 'CASCADE' });
BrowserSecurityCheck.belongsTo(MonitoredSource, { foreignKey: { name: 'monitoredSourceId', allowNull: false } });
User.hasMany(ScheduledJobRun, { foreignKey: { name: 'userId', allowNull: true }, onDelete: 'CASCADE' });
ScheduledJobRun.belongsTo(User, { foreignKey: { name: 'userId', allowNull: true } });
