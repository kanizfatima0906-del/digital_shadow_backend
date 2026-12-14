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
}, { underscored: true, tableName: 'scans' });

export const Finding = sequelize.define('Finding', {
  id: { type: DataTypes.UUID, defaultValue: DataTypes.UUIDV4, primaryKey: true },
  category: { type: DataTypes.STRING, allowNull: false },
  maskedValue: { type: DataTypes.STRING, allowNull: false },
  confidence: { type: DataTypes.FLOAT, allowNull: false },
  severity: { type: DataTypes.INTEGER, allowNull: false },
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
  status: { type: DataTypes.STRING, defaultValue: 'open' },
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

User.hasMany(Scan, { foreignKey: { name: 'userId', allowNull: false }, onDelete: 'CASCADE' });
User.hasMany(RefreshToken, { foreignKey: { name: 'userId', allowNull: false }, onDelete: 'CASCADE' });
RefreshToken.belongsTo(User, { foreignKey: { name: 'userId', allowNull: false } });
Scan.belongsTo(User, { foreignKey: { name: 'userId', allowNull: false } });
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
