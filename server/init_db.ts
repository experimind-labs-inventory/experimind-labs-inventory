import fs from 'fs';
import path from 'path';
import { Pool } from 'pg';
import dotenv from 'dotenv';

dotenv.config();

const connectionString = process.env.DATABASE_URL;
if (!connectionString) {
  console.error('DATABASE_URL is not set. Copy .env.example to .env and configure PostgreSQL first.');
  process.exit(1);
}

async function initDb() {
  const schemaPath = path.join(process.cwd(), 'server', 'schema.sql');
  const sql = fs.readFileSync(schemaPath, 'utf-8');
  const pool = new Pool({ connectionString });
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
