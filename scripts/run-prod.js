process.env.NODE_ENV = 'production';

const target = process.argv[2];
if (!target) {
  console.error('Usage: node scripts/run-prod.js <script-path>');
  process.exit(1);
}

await import(new URL(`./${target}`, import.meta.url));
