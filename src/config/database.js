import { Sequelize } from 'sequelize';

const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '::1']);

export function resolveDatabaseUrl(env = process.env) {
  if (env.NODE_ENV === 'production' && env.PRODUCTION_DATABASE_URL) {
    return env.PRODUCTION_DATABASE_URL;
  }
  return env.DATABASE_URL;
}

export function shouldUseSsl(connectionUrl, env = process.env) {
  if (env.DATABASE_SSL === 'false') return false;
  if (env.DATABASE_SSL === 'true') return true;

  try {
    const parsed = new URL(connectionUrl);
    if (parsed.searchParams.get('sslmode') === 'disable') return false;
    if (parsed.searchParams.get('sslmode') === 'require') return true;
    const hostname = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    if (hostname.endsWith('.supabase.co') || hostname.endsWith('.supabase.com')) {
      return true;
    }
    if (env.NODE_ENV === 'production' && !LOCAL_HOSTS.has(hostname)) {
      return true;
    }
  } catch {
    return env.NODE_ENV === 'production';
  }

  return false;
}

export function stripSslModeParam(connectionUrl) {
  try {
    const parsed = new URL(connectionUrl);
    if (parsed.searchParams.has('sslmode')) {
      parsed.searchParams.delete('sslmode');
      return parsed.toString();
    }
  } catch {
    return connectionUrl;
  }
  return connectionUrl;
}

export function buildDatabaseConfig(env = process.env) {
  const rawUrl = resolveDatabaseUrl(env);
  if (!rawUrl) {
    throw new Error('DATABASE_URL is required');
  }

  const useSsl = shouldUseSsl(rawUrl, env);
  const url = useSsl ? stripSslModeParam(rawUrl) : rawUrl;
  const options = {
    dialect: 'postgres',
    logging: false,
    pool: {
      max: Number(env.DB_POOL_MAX) || 10,
      min: Number(env.DB_POOL_MIN) || 0,
      acquire: 30000,
      idle: 10000,
    },
  };

  if (useSsl) {
    options.dialectOptions = {
      ssl: {
        require: true,
        rejectUnauthorized: env.DATABASE_SSL_REJECT_UNAUTHORIZED === 'true',
      },
    };
  }

  return { url, options, useSsl };
}

const { url, options } = buildDatabaseConfig(process.env);
const sequelize = new Sequelize(url, options);

export default sequelize;
