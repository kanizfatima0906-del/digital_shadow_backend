import test from 'node:test';
import assert from 'node:assert/strict';

process.env.DATABASE_URL ||= 'postgres://postgres:postgres@localhost:5432/digital_shadow_test';

const {
  buildDatabaseConfig,
  resolveDatabaseUrl,
  shouldUseSsl,
  stripSslModeParam,
} = await import('../src/config/database.js');

test('resolveDatabaseUrl prefers PRODUCTION_DATABASE_URL only in production', () => {
  const env = {
    NODE_ENV: 'development',
    DATABASE_URL: 'postgres://postgres:pw@localhost:5432/dev',
    PRODUCTION_DATABASE_URL: 'postgresql://postgres:pw@db.dgiwhxlhfvolazjuslda.supabase.co:5432/postgres',
  };
  assert.equal(resolveDatabaseUrl(env), env.DATABASE_URL);
  assert.equal(
    resolveDatabaseUrl({ ...env, NODE_ENV: 'production' }),
    env.PRODUCTION_DATABASE_URL,
  );
});

test('shouldUseSsl enables SSL automatically for Supabase hosts and respects overrides', () => {
  const supabaseUrl = 'postgresql://postgres:pw@db.dgiwhxlhfvolazjuslda.supabase.co:5432/postgres';
  assert.equal(shouldUseSsl(supabaseUrl, {}), true);
  assert.equal(shouldUseSsl('postgres://postgres:pw@localhost:5432/db', {}), false);
  assert.equal(shouldUseSsl('postgres://postgres:pw@localhost:5432/db', { DATABASE_SSL: 'true' }), true);
  assert.equal(shouldUseSsl(supabaseUrl, { DATABASE_SSL: 'false' }), false);
});

test('buildDatabaseConfig strips sslmode query param and configures SSL dialectOptions for Supabase', () => {
  const { url, options, useSsl } = buildDatabaseConfig({
    NODE_ENV: 'production',
    DATABASE_URL: 'postgresql://postgres:pw@db.dgiwhxlhfvolazjuslda.supabase.co:5432/postgres?sslmode=require',
  });
  assert.equal(useSsl, true);
  assert.equal(url, 'postgresql://postgres:pw@db.dgiwhxlhfvolazjuslda.supabase.co:5432/postgres');
  assert.deepEqual(options.dialectOptions, {
    ssl: { require: true, rejectUnauthorized: false },
  });
  assert.equal(stripSslModeParam('postgres://u:p@localhost:5432/db'), 'postgres://u:p@localhost:5432/db');
});
