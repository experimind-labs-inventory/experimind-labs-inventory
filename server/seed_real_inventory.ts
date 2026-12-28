import fs from 'fs';
import path from 'path';
import { Pool } from 'pg';
import dotenv from 'dotenv';
import { hashPassword } from './auth';

dotenv.config();
const dbUrl = process.env.DATABASE_URL || '';
const isLocalDb = !dbUrl || /@(127\.0\.0\.1|localhost)(:|\/|$)/.test(dbUrl);
const needsSsl = !isLocalDb && (process.env.PGSSLMODE === 'require' || /sslmode=require|neon\.tech|supabase\.(co|com)|render\.com|railway\.app/i.test(dbUrl));
const pool = new Pool({ connectionString: dbUrl || undefined, ...(needsSsl ? { ssl: { rejectUnauthorized: false } } : {}) });

// RFC-4180 quote-aware CSV parser (handles embedded newlines inside quoted descriptions!)
function parseCsv(src: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let cur = '';
  let inQ = false;
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    if (ch === '"') {
      if (inQ && src[i + 1] === '"') {
        cur += '"';
        i++;
      } else {
        inQ = !inQ;
      }
    } else if (ch === ',' && !inQ) {
      row.push(cur.trim());
      cur = '';
    } else if ((ch === '\n' || ch === '\r') && !inQ) {
      if (ch === '\r' && src[i + 1] === '\n') i++;
      row.push(cur.trim());
      if (row.some(c => c !== '')) rows.push(row);
      row = [];
      cur = '';
    } else {
      cur += ch;
    }
  }
  row.push(cur.trim());
  if (row.some(c => c !== '')) rows.push(row);
  return rows;
}

async function seed() {
  // 1. Default Admin user (idempotent)
  const adminEmail = process.env.ADMIN_EMAIL || 'admin@experimindlabs.com';
  const adminPass = process.env.ADMIN_PASSWORD || 'changeme-experimind-2026';
  await pool.query(
    `INSERT INTO users (email, name, role, password_hash)
     VALUES ($1, 'Samartha Admin', 'ADMIN', $2)
     ON CONFLICT (email) DO NOTHING`,
    [adminEmail, hashPassword(adminPass)]
  );

  // 2. Seed all 322 real items from data/Assets.csv (default Pending Stocktake: on_hand=NULL, stock_verified=FALSE)
  const csvPath = path.join(process.cwd(), 'data/Assets.csv');
  const rows = parseCsv(fs.readFileSync(csvPath, 'utf-8'));
  const headers = rows[0].map(h => h.toLowerCase());
  const col = (row: string[], ...names: string[]) => {
    for (const n of names) {
      const idx = headers.findIndex(h => h === n || h.includes(n));
      if (idx !== -1 && row[idx]) return row[idx];
    }
    return '';
  };

  let count = 0;
  for (let i = 1; i < rows.length; i++) {
    const cols = rows[i];
    const sku = col(cols, 'barcode', 'asset id', 'sku') || `EL-${i}`;
    const name = col(cols, 'asset name', 'name') || `Item ${sku}`;
    const category = col(cols, 'category') || 'General';
    const description = col(cols, 'description').replace(/\r?\n/g, ' · ');
    const imageUrl = col(cols, 'imageurl', 'image', 'photo', 'url');
    const rack = col(cols, 'rack', 'room');
    const shelf = col(cols, 'shelf');
    const box = col(cols, 'box');
    const priceRaw = col(cols, 'price');
    const unitPrice = priceRaw && !Number.isNaN(Number(priceRaw)) && Number(priceRaw) > 0 ? Number(priceRaw) : null;
    await pool.query(
      `INSERT INTO inventory_items (sku, name, category, description, image_url, rack, shelf, box, unit_price_inr, stock_verified, on_hand)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,FALSE,NULL)
       ON CONFLICT (sku) DO UPDATE SET
         name = EXCLUDED.name,
         category = EXCLUDED.category,
         description = EXCLUDED.description,
         image_url = COALESCE(NULLIF(EXCLUDED.image_url, ''), inventory_items.image_url),
         rack = EXCLUDED.rack,
         shelf = EXCLUDED.shelf,
         box = EXCLUDED.box,
         unit_price_inr = COALESCE(EXCLUDED.unit_price_inr, inventory_items.unit_price_inr)`,
      [sku, name, category, description, imageUrl, rack, shelf, box, unitPrice]
    );
    count++;
  }
  console.log(`Seeded admin (${adminEmail}) + ${count} real Experimind Labs items (Pending Stocktake).`);
  await pool.end();
}

seed().catch(err => { console.error(err); process.exit(1); });
