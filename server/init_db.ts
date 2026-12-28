import fs from 'fs';
import path from 'path';
import { Pool } from 'pg';
import dotenv from 'dotenv';

dotenv.config();

const connectionString = process.env.DATABASE_URL || '';
if (!connectionString) {
  console.error('DATABASE_URL is not set. Copy .env.example to .env and configure PostgreSQL first.');
  process.exit(1);
}

async function initDb() {
  const schemaPath = path.join(process.cwd(), 'server', 'schema.sql');
  const sql = fs.readFileSync(schemaPath, 'utf-8');
  const isLocalDb = /@(127\.0\.0\.1|localhost)(:|\/|$)/.test(connectionString);
  const needsSsl = !isLocalDb && (process.env.PGSSLMODE === 'require' || /sslmode=require|neon\.tech|supabase\.(co|com)|render\.com|railway\.app/i.test(connectionString));
  const pool = new Pool({ connectionString, ...(needsSsl ? { ssl: { rejectUnauthorized: false } } : {}) });
  try {
    await pool.query(sql);
    console.log('Initialized PostgreSQL schema from server/schema.sql.');
  } finally {
    await pool.end();
  }
}

initDb().catch(err => {
  console.error('Failed to initialize database schema:', err);
  process.exit(1);
});
