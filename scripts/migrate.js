import 'dotenv/config';
import sequelize from '../src/config/database.js';
import '../src/models/index.js';

try {
  await sequelize.authenticate();
  const [tableResult] = await sequelize.query(
    'SELECT to_regclass(?) AS table_name',
    { replacements: ['public.scans'] },
  );
  if (tableResult[0]?.table_name) {
    await sequelize.query(`
      UPDATE scans
      SET
        file_name = COALESCE(file_name, 'legacy-local-file-' || id::text),
        file_type = COALESCE(file_type, 'txt'),
        source_type = COALESCE(source_type, 'local-file'),
        source_identifier = COALESCE(
          source_identifier,
          COALESCE(file_name, 'legacy-local-file-' || id::text)
        )
      WHERE file_name IS NULL
         OR file_type IS NULL
         OR source_type IS NULL
         OR source_identifier IS NULL
    `);
  }
  await sequelize.sync({ alter: true });
  console.log('Database schema migration completed');
} catch (error) {
  console.error('Database schema migration failed:', error.message);
  process.exitCode = 1;
} finally {
  await sequelize.close();
}
