import '../src/config/loadEnv.js';
import bcrypt from 'bcryptjs';
import sequelize from '../src/config/database.js';
import { User } from '../src/models/index.js';

function readArgument(name) {
  const index = process.argv.indexOf(`--${name}`);
  return index >= 0 ? process.argv[index + 1] : undefined;
}

const name = readArgument('name') || process.env.SEED_USER_NAME;
const email = (readArgument('email') || process.env.SEED_USER_EMAIL)?.trim().toLowerCase();
const password = readArgument('password') || process.env.SEED_USER_PASSWORD;

if (!name?.trim() || !email || !password) {
  console.error(
    'Usage: npm run db:create-user -- --name "Name" --email "user@example.com" --password "StrongPassword"',
  );
  process.exitCode = 1;
} else if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
  console.error('A valid email address is required');
  process.exitCode = 1;
} else if (password.length < 8) {
  console.error('Password must be at least 8 characters');
  process.exitCode = 1;
} else {
  try {
    await sequelize.authenticate();
    const [user, created] = await User.findOrCreate({
      where: { email },
      defaults: {
        name: name.trim(),
        email,
        passwordHash: await bcrypt.hash(password, 12),
      },
    });
    console.log(
      created
        ? `Created user ${user.email}`
        : `User ${user.email} already exists; no changes made`,
    );
  } catch (error) {
    console.error('User creation failed:', error.message);
    process.exitCode = 1;
  } finally {
    await sequelize.close();
  }
}
