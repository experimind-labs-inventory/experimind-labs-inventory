import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import path from 'path';
import fs from 'fs';
import crypto from 'crypto';
import { Pool } from 'pg';
import dotenv from 'dotenv';
import {
  SESSION_COOKIE,
  verifyPassword,
  hashPassword,
  createSession,
  getSessionUser,
  parseCookies,
  requireAdmin,
  requireStaffOrAdmin,
  requireAuth
} from './auth';

dotenv.config();

const IS_VERCEL = Boolean(process.env.VERCEL);
const COOKIE_SECURE = IS_VERCEL || process.env.NODE_ENV === 'production' ? '; Secure' : '';
const app = express();
const dbUrl = process.env.DATABASE_URL || '';
const isLocalDb = !dbUrl || /@(127\.0\.0\.1|localhost)(:|\/|$)/.test(dbUrl);
const needsSsl =
  !isLocalDb &&
  (process.env.PGSSLMODE === 'require' ||
    /sslmode=require|neon\.tech|supabase\.(co|com)|render\.com|railway\.app/i.test(dbUrl) ||
    IS_VERCEL);
const pool = new Pool({
  connectionString: dbUrl || undefined,
  max: IS_VERCEL ? 5 : 10,
  idleTimeoutMillis: 30000,
  keepAlive: true,
  ...(needsSsl ? { ssl: { rejectUnauthorized: false } } : {})
});
const PORT = Number(process.env.PORT || 3100);
const UPLOADS_DIR = IS_VERCEL ? '/tmp/uploads' : path.join(process.cwd(), 'uploads');
try {
  fs.mkdirSync(UPLOADS_DIR, { recursive: true });
} catch {
  // Ignore read-only filesystem errors in serverless environments
}

app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors({ origin: true, credentials: true }));
app.use(express.json({ limit: '10mb' }));
app.use('/api', (req, res, next) => {
  if (!req.path.endsWith('/image')) {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
    res.setHeader('Pragma', 'no-cache');
  }
  next();
});
app.use('/uploads', express.static(UPLOADS_DIR));

const adminGuard = requireAdmin(pool);
const staffGuard = requireStaffOrAdmin(pool);
const authGuard = requireAuth(pool);

// ==================== HEALTH & AUTH ====================
app.get('/api/health', async (_req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({ ok: true, db: 'connected', version: '3.0.0' });
  } catch (err) {
    res.status(503).json({ ok: false, error: String(err) });
  }
});

app.get('/api/auth/me', async (req, res) => {
  try {
    const user = await getSessionUser(pool, req);
    res.json({ user });
  } catch (err) {
    res.status(500).json({ error: String(err) });
  }
});

app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) return res.status(400).json({ error: 'Email and password are required.' });
  try {
    const { rows } = await pool.query('SELECT * FROM users WHERE LOWER(email) = LOWER($1)', [String(email).trim()]);
    const user = rows[0];
    if (!user || !verifyPassword(String(password), user.password_hash)) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }
    if (user.active === false) {
      return res.status(403).json({ error: 'This account has been deactivated. Contact an Administrator.' });
    }
    await pool.query('UPDATE users SET last_login_at = NOW() WHERE id = $1', [user.id]);
    const { token, expiresAt } = await createSession(pool, user.id);
    res.setHeader('Set-Cookie', `${SESSION_COOKIE}=${encodeURIComponent(token)}; HttpOnly; Path=/; SameSite=Lax${COOKIE_SECURE}; Expires=${expiresAt.toUTCString()}`);
    res.json({ user: { id: user.id, email: user.email, name: user.name, role: user.role } });
  } catch (err) {
    res.status(500).json({ error: String(err) });
  }
});

app.post('/api/auth/change-password', authGuard, async (req, res) => {
  const { currentPassword, newPassword } = req.body || {};
  if (!currentPassword || !newPassword || String(newPassword).length < 8) {
    return res.status(400).json({ error: 'New password must be at least 8 characters.' });
  }
  const userObj = (req as express.Request & { user?: { id: number } }).user;
  const { rows } = await pool.query('SELECT id, password_hash FROM users WHERE id = $1', [userObj?.id]);
  if (!rows.length || !verifyPassword(String(currentPassword), rows[0].password_hash)) {
    return res.status(401).json({ error: 'Current password is incorrect.' });
  }
  await pool.query('UPDATE users SET password_hash = $1 WHERE id = $2', [hashPassword(String(newPassword)), rows[0].id]);
  res.json({ ok: true });
});

app.post('/api/auth/logout', async (req, res) => {
  const cookies = parseCookies(req.headers.cookie);
  const token = cookies[SESSION_COOKIE];
  if (token) await pool.query('DELETE FROM sessions WHERE token = $1', [token]).catch(() => {});
  res.setHeader('Set-Cookie', `${SESSION_COOKIE}=; HttpOnly; Path=/; SameSite=Lax${COOKIE_SECURE}; Max-Age=0`);
  res.json({ ok: true });
});

// ==================== BOOTSTRAP ====================
const LIFECYCLE_STAGES = [
  'Planned', 'Sourcing', 'Building', 'Ready / Packed', 'Completed'
];

function normalizeStageIndex(rawStage: unknown): number {
  const s = String(rawStage || '').trim();
  const direct = LIFECYCLE_STAGES.indexOf(s);
  if (direct >= 0) return direct;
  const legacyMap: Record<string, number> = {
    Lead: 0, Discovery: 0, 'Site Survey': 0, Planning: 0, Quotation: 0,
    Approved: 1, Procurement: 1,
    Execution: 2, 'In Prep': 2,
    Ready: 3, Packed: 3, Delivered: 3, Delivery: 3, Setup: 3,
    Completed: 4, Closed: 4
  };
  return legacyMap[s] ?? 0;
}

function parseLocationParts(b: Record<string, unknown>) {
  const rawLoc = typeof b.location === 'string' ? b.location.trim() : '';
  if (b.rack !== undefined || b.shelf !== undefined || b.box !== undefined) {
    return {
      rack: String(b.rack || ''),
      shelf: String(b.shelf || ''),
      box: String(b.box || '')
    };
  }
  if (!rawLoc) return { rack: '', shelf: '', box: '' };
  const parts = rawLoc.split('·').map(s => s.trim()).filter(Boolean);
  return {
    rack: parts[0] || '',
    shelf: parts[1] || '',
    box: parts.slice(2).join(' · ')
  };
}

function formatLocation(r: Record<string, unknown>): string {
  const parts = [r.rack, r.shelf, r.box]
    .map(v => String(v || '').trim())
    .filter(Boolean);
  return parts.length ? parts.join(' · ') : 'Main Store';
}

const INV_SELECT_COLS = `
  id, sku, name, category, unit, description,
  CASE WHEN image_url LIKE 'data:image/%' THEN '__inline__' ELSE COALESCE(image_url, '') END AS image_url,
  rack, shelf, box, stock_verified, on_hand, reserved_qty, reorder_point,
  unit_price_inr, storefront_visible, storefront_price_inr, assigned_kit_name,
  is_common, serial_tracked, mpn, manufacturer, package_footprint,
  mounting_type, datasheet_url, is_kit, kit_template_id, updated_at
`;

function validateInlineImage(raw: unknown): string | null {
  const s = String(raw || '').trim();
  if (!s.startsWith('data:')) return s;
  const match = s.match(/^data:image\/(png|jpeg|jpg|webp);base64,(.+)$/i);
  if (!match) return null;
  const bufLen = Buffer.byteLength(match[2], 'base64');
  if (bufLen > 4 * 1024 * 1024) return null;
  return s;
}

function mapInvRow(r: Record<string, unknown>) {
  const reorder = Number(r.reorder_point ?? 5);
  const storeVisible = Boolean(r.storefront_visible);
  const storePriceVal = r.storefront_price_inr === null || r.storefront_price_inr === undefined ? null : Number(r.storefront_price_inr);
  const rawImg = String(r.image_url || '');
  const updatedTs = r.updated_at ? new Date(String(r.updated_at)).getTime() : 0;
  const imageUrl = (rawImg === '__inline__' || rawImg.startsWith('data:image/'))
    ? `/api/inventory/${encodeURIComponent(String(r.sku))}/image?v=${updatedTs}`
    : rawImg;
  return {
    id: `item-${r.id}`,
    sku: r.sku,
    name: r.name,
    category: r.category,
    unit: r.unit,
    description: r.description || '',
    imageUrl,
    location: formatLocation(r),
    rack: r.rack || '',
    shelf: r.shelf || '',
    box: r.box || '',
    stockVerified: Boolean(r.stock_verified),
    onHand: r.on_hand === null ? null : Number(r.on_hand),
    reserved: Number(r.reserved_qty || 0),
    minStock: reorder,
    reorderPoint: reorder,
    unitPrice: r.unit_price_inr === null || r.unit_price_inr === undefined ? null : Number(r.unit_price_inr),
    storefrontPublished: storeVisible,
    storefrontVisible: storeVisible,
    storePrice: storePriceVal,
    storefrontPrice: storePriceVal,
    assignedKit: r.assigned_kit_name || '',
    isCommon: Boolean(r.is_common),
    serialTracked: Boolean(r.serial_tracked),
    mpn: r.mpn || '',
    manufacturer: r.manufacturer || '',
    footprint: r.package_footprint || '',
    mountingType: r.mounting_type || 'THT',
    datasheetUrl: r.datasheet_url || '',
    isKit: Boolean(r.is_kit),
    kitTemplateId: r.kit_template_id || null
  };
}

function mapOrderRow(r: Record<string, unknown>) {
  const utr = String(r.upi_utr || '').trim();
  return {
    id: String(r.id),
    code: String(r.order_code || r.id),
    date: r.created_at ? new Date(String(r.created_at)).toISOString().slice(0, 10) : new Date().toISOString().slice(0, 10),
    customer: String(r.customer_name || ''),
    contact: String(r.customer_phone || r.customer_email || ''),
    email: String(r.customer_email || ''),
    phone: String(r.customer_phone || ''),
    org: String(r.organization || ''),
    address: String(r.shipping_address || ''),
    type: String(r.order_type || 'Direct Order'),
    paymentMethod: String(r.payment_method || 'UPI'),
    upiUtr: utr,
    paymentStatus: utr ? `UPI Submitted (UTR ${utr})` : 'Awaiting UPI Payment',
    status: String(r.status || 'Pending'),
    items: (r.items as unknown[]) || [],
    total: Number(r.total_inr || 0),
    stockDeducted: Boolean(r.stock_deducted)
  };
}

function mapUserRow(r: Record<string, unknown>) {
  return {
    id: Number(r.id),
    email: String(r.email || ''),
    name: String(r.name || ''),
    role: String(r.role || 'STAFF').toUpperCase(),
    active: r.active !== false,
    status: r.active === false ? 'Inactive' : 'Active',
    lastLoginAt: r.last_login_at ? new Date(String(r.last_login_at)).toISOString().slice(0, 16).replace('T', ' ') : null,
    createdAt: r.created_at ? new Date(String(r.created_at)).toISOString().slice(0, 10) : ''
  };
}

app.get('/api/bootstrap', authGuard, async (req, res) => {
  try {
    const user = (req as express.Request & { user?: { id: number; role: string } }).user!;
    const invQ = await pool.query(`SELECT ${INV_SELECT_COLS} FROM inventory_items ORDER BY id ASC`);
    const inventory = invQ.rows.map(mapInvRow);
    const [ledgerQ, serialQ, kitsQ, projQ, ordersQ, prQ, prepQ, quoteQ, usersQ, layoutQ] = await Promise.all([
      pool.query(`SELECT l.*, i.name AS item_name FROM stock_ledger l LEFT JOIN inventory_items i ON i.sku = l.sku ORDER BY l.created_at DESC LIMIT 200`),
      pool.query(`SELECT s.*, i.name AS item_name FROM serial_numbers s LEFT JOIN inventory_items i ON i.sku = s.sku ORDER BY s.id DESC`),
      pool.query('SELECT * FROM kit_templates ORDER BY id ASC'),
      pool.query('SELECT * FROM projects ORDER BY updated_at DESC'),
      pool.query('SELECT * FROM store_orders ORDER BY created_at DESC'),
      pool.query(`SELECT pr.*, i.name AS item_name FROM purchase_requests pr LEFT JOIN inventory_items i ON i.sku = pr.sku ORDER BY pr.created_at DESC`),
      pool.query(`SELECT po.*, ii.name AS input_name, oi.name AS output_name FROM prep_orders po LEFT JOIN inventory_items ii ON ii.sku = po.input_sku LEFT JOIN inventory_items oi ON oi.sku = po.output_sku ORDER BY po.created_at DESC`),
      pool.query('SELECT * FROM institutional_quotes ORDER BY created_at DESC'),
      String(user.role).toUpperCase() === 'ADMIN'
        ? pool.query('SELECT id, email, name, role, active, last_login_at, created_at FROM users ORDER BY id ASC')
        : Promise.resolve({ rows: [] as Record<string, unknown>[] }),
      pool.query(`SELECT value FROM app_settings WHERE key = 'storage_layout'`).catch(() => ({ rows: [] as Record<string, unknown>[] }))
    ]);
    res.json({
      mode: 'authenticated',
      role: String(user.role).toUpperCase(),
      inventory,
      stockLedger: ledgerQ.rows.map(r => ({
        id: `MOV-${r.id}`, ts: new Date(r.created_at).toISOString().slice(0, 16).replace('T', ' '),
        actor: r.actor, type: r.movement_type, sku: r.sku, itemName: r.item_name || r.sku,
        delta: Number(r.delta), before: Number(r.balance_before), after: Number(r.balance_after),
        ref: r.reference_code, note: r.note
      })),
      serials: serialQ.rows.map(r => ({
        id: r.id, serial: r.serial_code, sku: r.sku, itemName: r.item_name || r.sku,
        status: r.status, assignedTo: r.assigned_to, notes: r.notes,
        updatedAt: r.created_at ? new Date(r.created_at).toISOString().slice(0, 10) : ''
      })),
      kits: kitsQ.rows.map(r => r.payload),
      projects: projQ.rows.map(r => {
        const stageIdx = normalizeStageIndex(r.stage);
        return {
          id: r.id, code: r.code, name: r.name, client: r.client, origin: r.origin,
          projectType: r.project_type || 'prastuti',
          projectItems: Array.isArray(r.project_items) ? r.project_items : [],
          stockDeducted: Boolean(r.stock_deducted),
          stage: LIFECYCLE_STAGES[stageIdx], stageIndex: stageIdx,
          targetDate: r.target_date ? new Date(r.target_date).toISOString().slice(0, 10) : '',
          budgetINR: Number(r.budget_inr || 0), revenueINR: Number(r.revenue_inr || 0),
          budgetInr: Number(r.budget_inr || 0), revenueInr: Number(r.revenue_inr || 0),
          schools: r.schools || [], surveys: r.surveys || [], tasks: r.tasks || [],
          loans: r.loans || [], reservations: r.reservations || {},
          sourcingOverrides: r.sourcing_overrides || {}, expenses: r.expenses || [],
          printedStickers: Array.isArray(r.printed_stickers) ? {} : (r.printed_stickers || {})
        };
      }),
      storeOrders: ordersQ.rows.map(mapOrderRow),
      purchaseRequests: prQ.rows.map(r => ({
        id: r.id, sku: r.sku, itemName: r.item_name || r.sku, qty: Number(r.qty),
        mode: r.mode, purpose: r.purpose || '', supplier: r.supplier || '',
        estCost: Number(r.est_cost_inr || 0), status: r.status,
        createdAt: r.created_at ? new Date(r.created_at).toISOString().slice(0, 10) : ''
      })),
      prepOrders: prepQ.rows.map(r => ({
        id: r.id, process: r.process, inputSku: r.input_sku, inputName: r.input_name || r.input_sku,
        inputQty: Number(r.input_qty), outputSku: r.output_sku, outputName: r.output_name || r.output_sku,
        outputQty: Number(r.output_qty), projectRef: r.project_ref || 'Internal Stock Prep',
        status: r.status, createdAt: r.created_at ? new Date(r.created_at).toISOString().slice(0, 10) : ''
      })),
      institutionalQuotes: quoteQ.rows.map(r => ({
        id: r.id,
        date: r.created_at ? new Date(r.created_at).toISOString().slice(0, 10) : '',
        org: r.org,
        contact: r.contact,
        schoolsCount: Number(r.schools_count || 1),
        summary: r.summary || '',
        status: r.status || 'New',
        convertedProjectId: r.converted_project_id || null
      })),
      teamMembers: usersQ.rows.map(mapUserRow),
      storageLayout: (layoutQ.rows[0]?.value as Record<string, unknown> | undefined) || null
    });
  } catch (err) {
    res.status(500).json({ error: String(err) });
  }
});

// ==================== INVENTORY & LOCAL IMAGE UPLOADS ====================
app.get('/api/inventory', authGuard, async (_req, res) => {
  const { rows } = await pool.query(`SELECT ${INV_SELECT_COLS} FROM inventory_items ORDER BY id ASC`);
  res.json(rows.map(mapInvRow));
});

// Serve inline base64 images as binary with private long-term caching (keeps /api/bootstrap & /api/inventory tiny)
app.get('/api/inventory/:sku/image', authGuard, async (req, res) => {
  try {
    const { rows } = await pool.query('SELECT image_url FROM inventory_items WHERE sku = $1', [req.params.sku]);
    const raw = String(rows[0]?.image_url || '');
    const match = raw.match(/^data:(image\/(?:png|jpeg|jpg|webp));base64,(.+)$/i);
    if (!match) return res.status(404).end();
    const mime = match[1].toLowerCase() === 'image/jpg' ? 'image/jpeg' : match[1].toLowerCase();
    const buf = Buffer.from(match[2], 'base64');
    res.setHeader('Content-Type', mime);
    res.setHeader('Cache-Control', 'private, max-age=31536000, immutable');
    res.send(buf);
  } catch (err) {
    res.status(500).json({ error: String(err) });
  }
});

app.get('/api/storage-layout', authGuard, async (_req, res) => {
  try {
    const { rows } = await pool.query(`SELECT value FROM app_settings WHERE key = 'storage_layout'`);
    res.json({ layout: rows[0]?.value || null });
  } catch {
    res.json({ layout: null });
  }
});

app.put('/api/storage-layout', staffGuard, async (req, res) => {
  const raw = req.body?.layout;
  const units = Array.isArray(raw?.units) ? raw.units : null;
  if (!units || units.length > 40) {
    return res.status(400).json({ error: 'Provide a valid layout with up to 40 storage units.' });
  }
  const cleanUnits = units.map((u: Record<string, unknown>) => ({
    id: String(u.id || '').trim().toUpperCase().replace(/[^A-Z0-9-]/g, '').slice(0, 16),
    name: String(u.name || '').trim().slice(0, 60),
    kind: ['metal_rack', 'cubby', 'cabinet'].includes(String(u.kind)) ? String(u.kind) : 'metal_rack',
    rows: Math.max(1, Math.min(10, Math.floor(Number(u.rows) || 5))),
    cols: Math.max(1, Math.min(10, Math.floor(Number(u.cols) || 1))),
    hasTop: Boolean(u.hasTop),
    slotLabels: (u.slotLabels && typeof u.slotLabels === 'object' && !Array.isArray(u.slotLabels))
      ? Object.fromEntries(
          Object.entries(u.slotLabels as Record<string, unknown>)
            .slice(0, 120)
            .map(([k, v]) => [String(k).trim().slice(0, 16), String(v || '').trim().slice(0, 48)])
            .filter(([, v]) => v)
        )
      : {}
  })).filter((u: { id: string; name: string }) => u.id && u.name);
  if (!cleanUnits.length) return res.status(400).json({ error: 'At least one valid storage unit is required.' });
  const layout = { units: cleanUnits };
  try {
    await pool.query(
      `INSERT INTO app_settings (key, value, updated_at)
       VALUES ('storage_layout', $1::jsonb, NOW())
       ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()`,
      [JSON.stringify(layout)]
    );
    res.json({ ok: true, layout });
  } catch (err) {
    res.status(500).json({ error: String(err) });
  }
});

app.post('/api/inventory', staffGuard, async (req, res) => {
  const b = req.body || {};
  let sku = String(b.sku || '').trim();
  const name = String(b.name || '').trim();
  if (!name) return res.status(400).json({ error: 'Item name is required.' });
  const validatedImg = validateInlineImage(b.imageUrl);
  if (validatedImg === null) return res.status(400).json({ error: 'Image must be a PNG, JPEG, or WebP under 4 MB.' });
  const loc = parseLocationParts(b);
  const reorderPoint = Number(b.minStock ?? b.reorderPoint ?? 5);
  const storeVisible = Boolean(b.storefrontPublished ?? b.storefrontVisible);
  const storePrice = b.storePrice ?? b.storefrontPrice ?? null;
  const hasInitialOnHand = b.onHand !== undefined && b.onHand !== null && b.onHand !== '';
  const initialOnHand = hasInitialOnHand ? Math.max(0, Math.floor(Number(b.onHand))) : null;
  const stockVerified = initialOnHand !== null && !Number.isNaN(initialOnHand);
  const actor = (req as express.Request & { user?: { name: string } }).user?.name || 'Admin';

  const insertSql = `INSERT INTO inventory_items (
         sku, name, category, unit, description, image_url, rack, shelf, box,
         stock_verified, on_hand, reorder_point, unit_price_inr,
         storefront_visible, storefront_price_inr, assigned_kit_name, is_common, serial_tracked,
         mpn, manufacturer, package_footprint, mounting_type, datasheet_url
       )
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23) RETURNING ${INV_SELECT_COLS}`;
  const buildVals = (s: string) => [
    s, name, String(b.category || '').trim() || 'General', String(b.unit || '').trim() || 'pcs',
    String(b.description || ''), validatedImg,
    loc.rack, loc.shelf, loc.box,
    stockVerified, stockVerified ? initialOnHand : null,
    Number.isNaN(reorderPoint) ? 5 : reorderPoint,
    b.unitPrice === '' || b.unitPrice === undefined ? null : b.unitPrice,
    storeVisible, storePrice === '' || storePrice === undefined ? null : storePrice,
    String(b.assignedKit || ''), Boolean(b.isCommon), Boolean(b.serialTracked),
    String(b.mpn || ''), String(b.manufacturer || ''), String(b.footprint || ''),
    String(b.mountingType || 'THT'), String(b.datasheetUrl || '')
  ];

  // Fast path: when SKU is provided and no opening stock ledger entry is needed, run a single SQL round-trip.
  if (sku && !stockVerified) {
    try {
      const { rows } = await pool.query(insertSql, buildVals(sku));
      return res.status(201).json(mapInvRow(rows[0]));
    } catch (err: unknown) {
      const pgErr = err as { code?: string };
      if (pgErr?.code === '23505') {
        return res.status(409).json({ error: `SKU ${sku} already exists. Click Auto or leave SKU blank to generate the next one.` });
      }
      return res.status(400).json({ error: String(err) });
    }
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    if (!sku) {
      await client.query('SELECT pg_advisory_xact_lock(840323)');
      const { rows: seqRows } = await client.query(
        "SELECT COALESCE(MAX(SUBSTRING(sku FROM 4)::int), 0) + 1 AS next_num FROM inventory_items WHERE sku ~ '^EL-[0-9]+$'"
      );
      sku = `EL-${seqRows[0]?.next_num || 1}`;
    }
    const { rows } = await client.query(insertSql, buildVals(sku));
    if (stockVerified && initialOnHand !== null) {
      await client.query(
        'INSERT INTO stock_ledger (sku, movement_type, delta, balance_before, balance_after, reference_code, note, actor) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)',
        [sku, 'OPENING_STOCKTAKE', initialOnHand, 0, initialOnHand, 'ITEM-CREATE', 'Initial verified stock on item creation', actor]
      );
    }
    await client.query('COMMIT');
    res.status(201).json(mapInvRow(rows[0]));
  } catch (err: unknown) {
    await client.query('ROLLBACK');
    const pgErr = err as { code?: string };
    if (pgErr?.code === '23505') {
      return res.status(409).json({ error: `SKU ${sku} already exists. Click Auto or leave SKU blank to generate the next one.` });
    }
    res.status(400).json({ error: String(err) });
  } finally {
    client.release();
  }
});

app.put('/api/inventory/:sku', staffGuard, async (req, res) => {
  const b = req.body || {};
  const rawImgParam = b.imageUrl === undefined ? null : validateInlineImage(b.imageUrl);
  if (b.imageUrl !== undefined && rawImgParam === null) {
    return res.status(400).json({ error: 'Image must be a PNG, JPEG, or WebP under 4 MB.' });
  }
  const hasOnHand = b.onHand !== undefined && b.onHand !== null && b.onHand !== '';
  let parsedOnHand: number | null = null;
  if (hasOnHand) {
    const n = Number(b.onHand);
    if (!Number.isFinite(n) || n < 0) {
      return res.status(400).json({ error: 'On-Hand quantity must be a non-negative number.' });
    }
    parsedOnHand = Math.round(n);
  }
  const hasLoc = b.location !== undefined || b.rack !== undefined || b.shelf !== undefined || b.box !== undefined;
  const loc = parseLocationParts(b);
  const reorderVal = b.minStock ?? b.reorderPoint ?? null;
  const storeVisVal = b.storefrontPublished !== undefined ? b.storefrontPublished : b.storefrontVisible;
  const storePriceProvided = b.storePrice !== undefined || b.storefrontPrice !== undefined;
  const storePriceVal = b.storePrice !== undefined ? b.storePrice : b.storefrontPrice;
  const unitPriceProvided = b.unitPrice !== undefined;
  const actor = (req as express.Request & { user?: { name: string } }).user?.name || 'Admin';

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const curRes = await client.query(
      'SELECT name, on_hand, stock_verified FROM inventory_items WHERE sku = $1 FOR UPDATE',
      [req.params.sku]
    );
    if (!curRes.rows.length) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'SKU not found.' });
    }
    const prev = curRes.rows[0];
    const prevOnHand = prev.stock_verified ? Number(prev.on_hand ?? 0) : 0;

    const { rows } = await client.query(
      `UPDATE inventory_items
       SET name = COALESCE($2, name),
           category = COALESCE($3, category),
           unit = COALESCE($4, unit),
           description = COALESCE($5, description),
           image_url = CASE WHEN $6::text IS NULL OR $6::text LIKE '/api/inventory/%' THEN image_url ELSE $6::text END,
           rack = CASE WHEN $7::boolean THEN $8 ELSE rack END,
           shelf = CASE WHEN $7::boolean THEN $9 ELSE shelf END,
           box = CASE WHEN $7::boolean THEN $10 ELSE box END,
           reorder_point = COALESCE($11, reorder_point),
           unit_price_inr = CASE WHEN $12::boolean THEN $13::numeric ELSE unit_price_inr END,
           storefront_visible = COALESCE($14, storefront_visible),
           storefront_price_inr = CASE WHEN $15::boolean THEN $16::numeric ELSE storefront_price_inr END,
           assigned_kit_name = COALESCE($17, assigned_kit_name),
           is_common = COALESCE($18, is_common),
           serial_tracked = COALESCE($19, serial_tracked),
           mpn = COALESCE($20, mpn),
           manufacturer = COALESCE($21, manufacturer),
           package_footprint = COALESCE($22, package_footprint),
           mounting_type = COALESCE($23, mounting_type),
           datasheet_url = COALESCE($24, datasheet_url),
           on_hand = CASE WHEN $25::boolean THEN $26::int ELSE on_hand END,
           stock_verified = CASE WHEN $25::boolean THEN TRUE ELSE stock_verified END,
           updated_at = NOW()
       WHERE sku = $1 RETURNING ${INV_SELECT_COLS}`,
      [
        req.params.sku,
        b.name ?? null, b.category ?? null, b.unit ?? null,
        b.description ?? null, rawImgParam,
        hasLoc, loc.rack, loc.shelf, loc.box,
        reorderVal === null ? null : Number(reorderVal),
        unitPriceProvided, unitPriceProvided ? (b.unitPrice === '' ? null : b.unitPrice) : null,
        storeVisVal === undefined ? null : Boolean(storeVisVal),
        storePriceProvided, storePriceProvided ? (storePriceVal === '' ? null : storePriceVal) : null,
        b.assignedKit ?? null,
        b.isCommon === undefined ? null : Boolean(b.isCommon),
        b.serialTracked === undefined ? null : Boolean(b.serialTracked),
        b.mpn ?? null, b.manufacturer ?? null, b.footprint ?? null,
        b.mountingType ?? null, b.datasheetUrl ?? null,
        hasOnHand, parsedOnHand
      ]
    );

    let ledgerEntry: Record<string, unknown> | undefined;
    if (hasOnHand && parsedOnHand !== null && (!prev.stock_verified || parsedOnHand !== prevOnHand)) {
      const delta = parsedOnHand - prevOnHand;
      const mov = await client.query(
        'INSERT INTO stock_ledger (sku, movement_type, delta, balance_before, balance_after, reference_code, note, actor) VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *',
        [
          req.params.sku,
          'STOCKTAKE_SET',
          delta,
          prevOnHand,
          parsedOnHand,
          'EDIT-ITEM',
          prev.stock_verified ? 'On-Hand updated from Edit Item modal' : 'Initial On-Hand set from Edit Item modal',
          actor
        ]
      );
      const r = mov.rows[0];
      ledgerEntry = {
        id: `MOV-${r.id}`,
        ts: new Date(r.created_at).toISOString().slice(0, 16).replace('T', ' '),
        actor: r.actor,
        type: r.movement_type,
        sku: r.sku,
        itemName: rows[0].name || r.sku,
        delta: Number(r.delta),
        before: Number(r.balance_before),
        after: Number(r.balance_after),
        ref: r.reference_code,
        note: r.note
      };
    }

    await client.query('COMMIT');
    res.json({ ...mapInvRow(rows[0]), ...(ledgerEntry ? { ledgerEntry } : {}) });
  } catch (err) {
    await client.query('ROLLBACK');
    res.status(400).json({ error: String(err) });
  } finally {
    client.release();
  }
});

app.delete('/api/inventory/:sku', staffGuard, async (req, res) => {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('DELETE FROM stock_ledger WHERE sku = $1', [req.params.sku]);
    await client.query('DELETE FROM serial_numbers WHERE sku = $1', [req.params.sku]);
    await client.query('DELETE FROM purchase_requests WHERE sku = $1', [req.params.sku]);
    await client.query('DELETE FROM prep_orders WHERE input_sku = $1 OR output_sku = $1', [req.params.sku]);
    const r = await client.query('DELETE FROM inventory_items WHERE sku = $1', [req.params.sku]);
    if (!r.rowCount) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'SKU not found.' }); }
    await client.query('COMMIT');
    res.json({ ok: true });
  } catch (err) {
    await client.query('ROLLBACK');
    res.status(400).json({ error: String(err) });
  } finally {
    client.release();
  }
});

app.post('/api/inventory/import', staffGuard, async (req, res) => {
  const items = Array.isArray(req.body?.items) ? req.body.items : [];
  if (!items.length) return res.status(400).json({ error: 'Provide an items array.' });
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    let imported = 0;
    for (const it of items) {
      if (!it.sku || !it.name) continue;
      const loc = parseLocationParts(it);
      await client.query(
        `INSERT INTO inventory_items (sku, name, category, unit, description, image_url, rack, shelf, box)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
         ON CONFLICT (sku) DO UPDATE SET
           name = EXCLUDED.name, category = EXCLUDED.category, unit = EXCLUDED.unit,
           description = EXCLUDED.description, image_url = COALESCE(NULLIF(EXCLUDED.image_url, ''), inventory_items.image_url),
           rack = EXCLUDED.rack, shelf = EXCLUDED.shelf, box = EXCLUDED.box, updated_at = NOW()`,
        [it.sku, it.name, it.category || 'General', it.unit || 'pcs', it.description || '', it.imageUrl || '', loc.rack, loc.shelf, loc.box]
      );
      imported++;
    }
    await client.query('COMMIT');
    res.json({ ok: true, imported });
  } catch (err) {
    await client.query('ROLLBACK');
    res.status(500).json({ error: String(err) });
  } finally {
    client.release();
  }
});

// Atomic row-locked stock movement
app.post('/api/inventory/movements', staffGuard, async (req, res) => {
  const b = req.body || {};
  const sku = b.sku;
  const movementType = b.movementType || b.type || 'ADJUSTMENT';
  const delta = Number(b.delta);
  const referenceCode = b.referenceCode || b.ref || '';
  const note = b.note || '';
  if (!sku || Number.isNaN(delta)) return res.status(400).json({ error: 'Valid SKU and numeric delta are required.' });
  const actor = (req as express.Request & { user?: { name: string } }).user?.name || 'Admin';
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const cur = await client.query('SELECT name, on_hand FROM inventory_items WHERE sku = $1 FOR UPDATE', [sku]);
    if (!cur.rows.length) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'SKU not found.' }); }
    const before = cur.rows[0].on_hand ?? 0;
    const after = before + delta;
    if (after < 0) { await client.query('ROLLBACK'); return res.status(400).json({ error: `Insufficient stock for movement (have ${before}, requested delta ${delta}).` }); }
    await client.query('UPDATE inventory_items SET on_hand = $1, stock_verified = TRUE, updated_at = NOW() WHERE sku = $2', [after, sku]);
    const mov = await client.query(
      'INSERT INTO stock_ledger (sku, movement_type, delta, balance_before, balance_after, reference_code, note, actor) VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *',
      [sku, movementType, delta, before, after, referenceCode, note, actor]
    );
    await client.query('COMMIT');
    const r = mov.rows[0];
    res.status(201).json({
      id: `MOV-${r.id}`, ts: new Date(r.created_at).toISOString().slice(0, 16).replace('T', ' '),
      actor: r.actor, type: r.movement_type, sku: r.sku, itemName: cur.rows[0].name || r.sku,
      delta: Number(r.delta), before: Number(r.balance_before), after: Number(r.balance_after),
      ref: r.reference_code, note: r.note, onHand: after
    });
  } catch (err) {
    await client.query('ROLLBACK');
    res.status(500).json({ error: String(err) });
  } finally {
    client.release();
  }
});

// ==================== PURCHASE REQUESTS & IN-HOUSE PREP ====================
app.post('/api/purchase-requests', staffGuard, async (req, res) => {
  const b = req.body || {};
  if (!b.sku || !b.qty) return res.status(400).json({ error: 'SKU and quantity are required.' });
  const id = b.id || `PR-${Date.now()}`;
  try {
    const { rows } = await pool.query(
      `INSERT INTO purchase_requests (id, sku, qty, mode, purpose, supplier, est_cost_inr, status)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *`,
      [id, b.sku, Number(b.qty), b.mode || 'Project-Specific', b.purpose || '', b.supplier || '', Number(b.estCost || 0), b.status || 'Pending Approval']
    );
    res.status(201).json(rows[0]);
  } catch (err) {
    res.status(400).json({ error: String(err) });
  }
});

app.post('/api/purchase-requests/:id/approve', staffGuard, async (req, res) => {
  const { rows } = await pool.query('UPDATE purchase_requests SET status = $2 WHERE id = $1 RETURNING *', [req.params.id, 'Approved']);
  if (!rows.length) return res.status(404).json({ error: 'Purchase Request not found.' });
  res.json(rows[0]);
});

app.post('/api/purchase-requests/:id/receive', staffGuard, async (req, res) => {
  const actor = (req as express.Request & { user?: { name: string } }).user?.name || 'Admin';
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const prQ = await client.query('SELECT * FROM purchase_requests WHERE id = $1 FOR UPDATE', [req.params.id]);
    if (!prQ.rows.length) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'Purchase Request not found.' }); }
    const pr = prQ.rows[0];
    if (pr.status === 'Received') { await client.query('ROLLBACK'); return res.json(pr); }
    const invQ = await client.query('SELECT on_hand FROM inventory_items WHERE sku = $1 FOR UPDATE', [pr.sku]);
    if (!invQ.rows.length) throw new Error(`SKU ${pr.sku} not found.`);
    const before = invQ.rows[0].on_hand ?? 0;
    const after = before + Number(pr.qty);
    await client.query('UPDATE inventory_items SET on_hand = $1, stock_verified = TRUE, updated_at = NOW() WHERE sku = $2', [after, pr.sku]);
    await client.query(
      'INSERT INTO stock_ledger (sku, movement_type, delta, balance_before, balance_after, reference_code, note, actor) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)',
      [pr.sku, 'GOODS_RECEIPT', Number(pr.qty), before, after, pr.id, `Received from ${pr.supplier || 'Supplier'}`, actor]
    );
    const upd = await client.query('UPDATE purchase_requests SET status = $2 WHERE id = $1 RETURNING *', [pr.id, 'Received']);
    await client.query('COMMIT');
    res.json(upd.rows[0]);
  } catch (err) {
    await client.query('ROLLBACK');
    res.status(400).json({ error: String(err) });
  } finally {
    client.release();
  }
});

app.delete('/api/purchase-requests/:id', staffGuard, async (req, res) => {
  const { rows } = await pool.query('SELECT status FROM purchase_requests WHERE id = $1', [req.params.id]);
  if (!rows.length) return res.status(404).json({ error: 'Purchase request not found.' });
  if (rows[0].status === 'Received') {
    return res.status(409).json({ error: 'Cannot delete a received purchase request — goods are already in Stock Ledger.' });
  }
  await pool.query('DELETE FROM purchase_requests WHERE id = $1', [req.params.id]);
  res.json({ ok: true });
});

app.post('/api/prep-orders', staffGuard, async (req, res) => {
  const b = req.body || {};
  if (!b.process || !b.inputSku || !b.outputSku) return res.status(400).json({ error: 'Process, input SKU, and output SKU are required.' });
  const id = b.id || `PREP-${Date.now()}`;
  try {
    const { rows } = await pool.query(
      `INSERT INTO prep_orders (id, process, input_sku, input_qty, output_sku, output_qty, project_ref, status)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *`,
      [id, b.process, b.inputSku, Number(b.inputQty || 1), b.outputSku, Number(b.outputQty || 1), b.projectRef || 'Internal Stock Prep', b.status || 'Planned']
    );
    res.status(201).json(rows[0]);
  } catch (err) {
    res.status(400).json({ error: String(err) });
  }
});

app.post('/api/prep-orders/:id/complete', staffGuard, async (req, res) => {
  const actor = (req as express.Request & { user?: { name: string } }).user?.name || 'Admin';
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const poQ = await client.query('SELECT * FROM prep_orders WHERE id = $1 FOR UPDATE', [req.params.id]);
    if (!poQ.rows.length) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'Prep order not found.' }); }
    const po = poQ.rows[0];
    if (po.status === 'Completed') { await client.query('ROLLBACK'); return res.json(po); }
    const inQ = await client.query('SELECT on_hand FROM inventory_items WHERE sku = $1 FOR UPDATE', [po.input_sku]);
    if (!inQ.rows.length) throw new Error(`Input SKU ${po.input_sku} not found.`);
    const inBefore = inQ.rows[0].on_hand ?? 0;
    const inAfter = inBefore - Number(po.input_qty);
    if (inAfter < 0) throw new Error(`Insufficient input stock for ${po.input_sku} (have ${inBefore}, need ${po.input_qty}).`);
    await client.query('UPDATE inventory_items SET on_hand = $1, stock_verified = TRUE, updated_at = NOW() WHERE sku = $2', [inAfter, po.input_sku]);
    await client.query(
      'INSERT INTO stock_ledger (sku, movement_type, delta, balance_before, balance_after, reference_code, note, actor) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)',
      [po.input_sku, 'PREP_CONSUMPTION', -Number(po.input_qty), inBefore, inAfter, po.id, `${po.process} input consumed`, actor]
    );
    const outQ = await client.query('SELECT on_hand FROM inventory_items WHERE sku = $1 FOR UPDATE', [po.output_sku]);
    if (!outQ.rows.length) throw new Error(`Output SKU ${po.output_sku} not found.`);
    const outBefore = outQ.rows[0].on_hand ?? 0;
    const outAfter = outBefore + Number(po.output_qty);
    await client.query('UPDATE inventory_items SET on_hand = $1, stock_verified = TRUE, updated_at = NOW() WHERE sku = $2', [outAfter, po.output_sku]);
    await client.query(
      'INSERT INTO stock_ledger (sku, movement_type, delta, balance_before, balance_after, reference_code, note, actor) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)',
      [po.output_sku, 'PREP_OUTPUT', Number(po.output_qty), outBefore, outAfter, po.id, `${po.process} finished stock added`, actor]
    );
    const upd = await client.query('UPDATE prep_orders SET status = $2 WHERE id = $1 RETURNING *', [po.id, 'Completed']);
    await client.query('COMMIT');
    res.json(upd.rows[0]);
  } catch (err) {
    await client.query('ROLLBACK');
    res.status(400).json({ error: String(err) });
  } finally {
    client.release();
  }
});

app.delete('/api/prep-orders/:id', staffGuard, async (req, res) => {
  const { rows } = await pool.query('SELECT status FROM prep_orders WHERE id = $1', [req.params.id]);
  if (!rows.length) return res.status(404).json({ error: 'Prep order not found.' });
  if (rows[0].status === 'Completed') {
    return res.status(409).json({ error: 'Cannot delete a completed prep order — stock conversion is already in Stock Ledger.' });
  }
  await pool.query('DELETE FROM prep_orders WHERE id = $1', [req.params.id]);
  res.json({ ok: true });
});

// Local disk image upload (PNG/JPEG/WebP data URL -> /uploads/<uuid>.<ext>)
app.post('/api/uploads/image', staffGuard, async (req, res) => {
  const { dataUrl } = req.body || {};
  const match = String(dataUrl || '').match(/^data:image\/(png|jpeg|jpg|webp);base64,(.+)$/i);
  if (!match) return res.status(400).json({ error: 'Only PNG, JPEG, or WebP images are supported.' });
  const ext = match[1].toLowerCase() === 'jpeg' ? 'jpg' : match[1].toLowerCase();
  const buf = Buffer.from(match[2], 'base64');
  if (buf.length > 5 * 1024 * 1024) return res.status(413).json({ error: 'Image exceeds 5 MB limit.' });
  if (IS_VERCEL) {
    // Vercel's filesystem is ephemeral; return validated data URL so images persist in PostgreSQL.
    res.status(201).json({ url: String(dataUrl), storage: 'inline-db' });
    return;
  }
  const fileName = `${crypto.randomUUID()}.${ext}`;
  fs.writeFileSync(path.join(UPLOADS_DIR, fileName), buf);
  res.status(201).json({ url: `/uploads/${fileName}` });
});

// ==================== SERIAL NUMBERS ====================
app.get('/api/serials', authGuard, async (_req, res) => {
  const { rows } = await pool.query('SELECT * FROM serial_numbers ORDER BY id DESC');
  res.json(rows);
});

app.post('/api/serials', staffGuard, async (req, res) => {
  const { serial, sku, status, assignedTo, notes } = req.body || {};
  if (!serial || !sku) return res.status(400).json({ error: 'Serial code and SKU are required.' });
  try {
    const { rows } = await pool.query(
      'INSERT INTO serial_numbers (serial_code, sku, status, assigned_to, notes) VALUES ($1,$2,$3,$4,$5) RETURNING *',
      [serial, sku, status || 'In Stock', assignedTo || '', notes || '']
    );
    res.status(201).json(rows[0]);
  } catch (err) {
    res.status(400).json({ error: String(err) });
  }
});

app.patch('/api/serials/:id', staffGuard, async (req, res) => {
  const { status, assignedTo, notes } = req.body || {};
  const { rows } = await pool.query(
    'UPDATE serial_numbers SET status = COALESCE($2, status), assigned_to = COALESCE($3, assigned_to), notes = COALESCE($4, notes) WHERE serial_code = $1 OR CAST(id AS TEXT) = $1 RETURNING *',
    [req.params.id, status, assignedTo, notes]
  );
  if (!rows.length) return res.status(404).json({ error: 'Serial not found.' });
  res.json(rows[0]);
});

app.delete('/api/serials/:id', staffGuard, async (req, res) => {
  const r = await pool.query(
    'DELETE FROM serial_numbers WHERE serial_code = $1 OR CAST(id AS TEXT) = $1',
    [req.params.id]
  );
  if (!r.rowCount) return res.status(404).json({ error: 'Serial number not found.' });
  res.json({ ok: true });
});

// ==================== KITS & PROJECTS ====================
app.get('/api/kits', authGuard, async (_req, res) => {
  const { rows } = await pool.query('SELECT payload FROM kit_templates ORDER BY id ASC');
  res.json(rows.map(r => r.payload));
});

app.put('/api/kits/:id', staffGuard, async (req, res) => {
  const payload = req.body || {};
  const kitType = payload.kitType === 'prastuti' ? 'prastuti' : (payload.kitType === 'standard' ? 'standard' : (Array.isArray(payload.subjects) && payload.subjects.length ? 'prastuti' : 'standard'));
  const category = payload.category || (kitType === 'prastuti' ? 'Prastuti Kit' : 'Standard Kit');
  const { rows } = await pool.query(
    `INSERT INTO kit_templates (id, name, category, payload) VALUES ($1,$2,$3,$4)
     ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, category = EXCLUDED.category, payload = EXCLUDED.payload, updated_at = NOW()
     RETURNING payload`,
    [req.params.id, payload.name || req.params.id, category, JSON.stringify({ ...payload, kitType })]
  );
  res.json(rows[0].payload);
});

app.delete('/api/kits/:id', staffGuard, async (req, res) => {
  const r = await pool.query('DELETE FROM kit_templates WHERE id = $1', [req.params.id]);
  if (!r.rowCount) return res.status(404).json({ error: 'Kit not found.' });
  res.json({ ok: true });
});

// Atomic Kit Assembly: deducts all child BOM SKUs and credits +qty to finished kit SKU inside one locked transaction.
app.post('/api/kits/:id/assemble', staffGuard, async (req, res) => {
  const b = req.body || {};
  const qty = Math.floor(Number(b.qty));
  if (!Number.isFinite(qty) || qty < 1 || qty > 10000) {
    return res.status(400).json({ error: 'Assembly quantity must be between 1 and 10,000.' });
  }
  const actor = (req as express.Request & { user?: { name: string } }).user?.name || 'Admin';
  const note = String(b.note || '').trim();
  const requestedOutSku = String(b.outputSku || '').trim();
  const autoCreateOut = Boolean(b.autoCreateOutputSku);

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const kitQ = await client.query('SELECT id, name, payload FROM kit_templates WHERE id = $1 FOR UPDATE', [req.params.id]);
    if (!kitQ.rows.length) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'Kit template not found.' }); }
    const kit = kitQ.rows[0].payload || {};
    const kitName = String(kit.name || kitQ.rows[0].name || req.params.id);

    // Aggregate child BOM requirements
    const reqMap = new Map<string, number>();
    const rawItems = Array.isArray(b.lines) && b.lines.length
      ? b.lines
      : (Array.isArray(kit.items) ? kit.items : []);
    for (const m of rawItems) {
      const s = String(m?.sku || '').trim();
      const q = Math.floor(Number(m?.qty ?? m?.qtyPerKit ?? 0));
      if (!s || !Number.isFinite(q) || q <= 0) continue;
      reqMap.set(s, (reqMap.get(s) || 0) + q * qty);
    }
    if (!reqMap.size) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'This kit has no inventory items yet. Add components before assembling.' });
    }

    let outSku = requestedOutSku || String(kit.outputSku || '').trim();
    if (!outSku && autoCreateOut) {
      await client.query('SELECT pg_advisory_xact_lock(840323)');
      const { rows: seqRows } = await client.query(
        "SELECT COALESCE(MAX(SUBSTRING(sku FROM 4)::int), 0) + 1 AS next_num FROM inventory_items WHERE sku ~ '^EL-[0-9]+$'"
      );
      outSku = `EL-${seqRows[0]?.next_num || 1}`;
      await client.query(
        `INSERT INTO inventory_items (sku, name, category, unit, description, stock_verified, on_hand, reorder_point, is_kit, kit_template_id)
         VALUES ($1,$2,$3,'kit',$4,TRUE,0,5,TRUE,$5)`,
        [outSku, kitName, kit.kitType === 'prastuti' ? 'Prastuti Kits' : 'Finished Kits', `Assembled finished kit for ${kitName}`, req.params.id]
      );
    }
    if (!outSku) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'Link a Finished Kit SKU (or choose Auto-create) before assembling.' });
    }
    if (reqMap.has(outSku)) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: `Output SKU (${outSku}) cannot also be a component inside itself.` });
    }

    const allSkus = Array.from(new Set([...reqMap.keys(), outSku])).sort();
    const invQ = await client.query(
      `SELECT sku, name, on_hand, stock_verified FROM inventory_items WHERE sku = ANY($1::text[]) ORDER BY sku ASC FOR UPDATE`,
      [allSkus]
    );
    const invBySku = new Map(invQ.rows.map(r => [String(r.sku), r]));
    if (!invBySku.has(outSku)) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: `Finished Kit SKU ${outSku} not found in Inventory.` });
    }

    const shortages: Array<{ sku: string; name: string; need: number; have: number | null; verified: boolean }> = [];
    for (const [sku, need] of reqMap.entries()) {
      const row = invBySku.get(sku);
      if (!row) {
        shortages.push({ sku, name: sku, need, have: null, verified: false });
      } else if (!row.stock_verified || row.on_hand === null) {
        shortages.push({ sku, name: String(row.name), need, have: null, verified: false });
      } else if (Number(row.on_hand) < need) {
        shortages.push({ sku, name: String(row.name), need, have: Number(row.on_hand), verified: true });
      }
    }
    if (shortages.length) {
      await client.query('ROLLBACK');
      return res.status(409).json({
        error: `Cannot assemble ${qty}× ${kitName} — insufficient or unverified stock for ${shortages.length} item(s).`,
        shortages
      });
    }

    const ref = `ASM-${String(Date.now()).slice(-6)}`;
    const consumed: Array<{ sku: string; name: string; deducted: number; after: number }> = [];
    for (const [sku, need] of reqMap.entries()) {
      const row = invBySku.get(sku)!;
      const before = Number(row.on_hand);
      const after = before - need;
      await client.query(
        'UPDATE inventory_items SET on_hand = $1, stock_verified = TRUE, updated_at = NOW() WHERE sku = $2',
        [after, sku]
      );
      await client.query(
        'INSERT INTO stock_ledger (sku, movement_type, delta, balance_before, balance_after, reference_code, note, actor) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)',
        [sku, 'KIT_ASSEMBLE_CONSUME', -need, before, after, ref, note || `Assembled ${qty}× ${kitName}`, actor]
      );
      consumed.push({ sku, name: String(row.name), deducted: need, after });
    }

    const outRow = invBySku.get(outSku)!;
    const outBefore = outRow.on_hand === null ? 0 : Number(outRow.on_hand);
    const outAfter = outBefore + qty;
    await client.query(
      'UPDATE inventory_items SET on_hand = $1, stock_verified = TRUE, is_kit = TRUE, kit_template_id = $2, updated_at = NOW() WHERE sku = $3',
      [outAfter, req.params.id, outSku]
    );
    await client.query(
      'INSERT INTO stock_ledger (sku, movement_type, delta, balance_before, balance_after, reference_code, note, actor) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)',
      [outSku, 'KIT_ASSEMBLE_OUTPUT', qty, outBefore, outAfter, ref, note || `Assembled ${qty}× ${kitName}`, actor]
    );

    // Save linked outputSku back onto kit_templates payload for future assemblies
    if (kit.outputSku !== outSku) {
      const updatedPayload = { ...kit, outputSku: outSku };
      await client.query(
        'UPDATE kit_templates SET payload = $2, updated_at = NOW() WHERE id = $1',
        [req.params.id, JSON.stringify(updatedPayload)]
      );
    }

    await client.query('COMMIT');
    res.json({ ok: true, ref, qty, kitName, outputSku: outSku, outputAfter: outAfter, consumed });
  } catch (err) {
    await client.query('ROLLBACK');
    res.status(500).json({ error: String(err) });
  } finally {
    client.release();
  }
});

app.get('/api/projects', authGuard, async (_req, res) => {
  const { rows } = await pool.query('SELECT * FROM projects ORDER BY updated_at DESC');
  res.json(rows);
});

app.put('/api/projects/:id', staffGuard, async (req, res) => {
  const b = req.body || {};
  const stageIdx = b.stageIndex !== undefined
    ? Math.max(0, Math.min(LIFECYCLE_STAGES.length - 1, Number(b.stageIndex)))
    : normalizeStageIndex(b.stage);
  const stageName = LIFECYCLE_STAGES[stageIdx] || 'Planned';
  const projectType = ['prastuti', 'batch', 'client_order', 'internal'].includes(String(b.projectType))
    ? String(b.projectType)
    : 'prastuti';
  const budget = Number(b.budgetINR ?? b.budgetInr ?? 0);
  const revenue = Number(b.revenueINR ?? b.revenueInr ?? 0);
  const { rows } = await pool.query(
    `INSERT INTO projects (id, code, name, client, origin, project_type, project_items, stock_deducted, stage, target_date, budget_inr, revenue_inr, schools, surveys, tasks, loans, reservations, sourcing_overrides, expenses, printed_stickers)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)
     ON CONFLICT (id) DO UPDATE SET
       name = EXCLUDED.name, client = EXCLUDED.client, origin = EXCLUDED.origin,
       project_type = EXCLUDED.project_type, project_items = EXCLUDED.project_items,
       stage = EXCLUDED.stage,
       target_date = EXCLUDED.target_date, budget_inr = EXCLUDED.budget_inr, revenue_inr = EXCLUDED.revenue_inr,
       schools = EXCLUDED.schools, surveys = EXCLUDED.surveys, tasks = EXCLUDED.tasks,
       loans = EXCLUDED.loans, reservations = EXCLUDED.reservations,
       sourcing_overrides = EXCLUDED.sourcing_overrides, expenses = EXCLUDED.expenses,
       printed_stickers = EXCLUDED.printed_stickers, updated_at = NOW()
     RETURNING *`,
    [
      req.params.id, b.code || req.params.id, b.name || 'Untitled Project', b.client || 'Internal',
      b.origin || 'Customer', projectType, JSON.stringify(Array.isArray(b.projectItems) ? b.projectItems : []),
      Boolean(b.stockDeducted), stageName, b.targetDate || null,
      budget, revenue,
      JSON.stringify(b.schools || []), JSON.stringify(b.surveys || []), JSON.stringify(b.tasks || []),
      JSON.stringify(b.loans || []), JSON.stringify(b.reservations || {}),
      JSON.stringify(b.sourcingOverrides || {}), JSON.stringify(b.expenses || []),
      JSON.stringify(b.printedStickers || {})
    ]
  );
  res.json(rows[0]);
});

app.delete('/api/projects/:id', staffGuard, async (req, res) => {
  const r = await pool.query('DELETE FROM projects WHERE id = $1', [req.params.id]);
  if (!r.rowCount) return res.status(404).json({ error: 'Project not found.' });
  res.json({ ok: true });
});

// Atomic idempotent deduction of consolidated project demand lines (used for Batch / Client Order / Internal projects).
app.post('/api/projects/:id/deduct', staffGuard, async (req, res) => {
  const lines = Array.isArray(req.body?.lines) ? req.body.lines : [];
  if (!lines.length) return res.status(400).json({ error: 'No items to deduct.' });
  const actor = (req as express.Request & { user?: { name: string } }).user?.name || 'Admin';
  const reqMap = new Map<string, number>();
  for (const l of lines) {
    const sku = String(l?.sku || '').trim();
    const qty = Math.floor(Number(l?.qty || 0));
    if (sku && Number.isFinite(qty) && qty > 0) reqMap.set(sku, (reqMap.get(sku) || 0) + qty);
  }
  if (!reqMap.size) return res.status(400).json({ error: 'No valid quantities to deduct.' });

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const pQ = await client.query('SELECT id, code, name, stock_deducted FROM projects WHERE id = $1 FOR UPDATE', [req.params.id]);
    if (!pQ.rows.length) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'Project not found.' }); }
    const p = pQ.rows[0];
    if (p.stock_deducted) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'Stock has already been deducted for this project.' });
    }
    const skus = Array.from(reqMap.keys()).sort();
    const invQ = await client.query(
      'SELECT sku, name, on_hand, stock_verified FROM inventory_items WHERE sku = ANY($1::text[]) ORDER BY sku ASC FOR UPDATE',
      [skus]
    );
    const invBySku = new Map(invQ.rows.map(r => [String(r.sku), r]));
    const shortages: Array<{ sku: string; name: string; need: number; have: number | null; verified: boolean }> = [];
    for (const [sku, need] of reqMap.entries()) {
      const row = invBySku.get(sku);
      if (!row || !row.stock_verified || row.on_hand === null) {
        shortages.push({ sku, name: row ? String(row.name) : sku, need, have: null, verified: false });
      } else if (Number(row.on_hand) < need) {
        shortages.push({ sku, name: String(row.name), need, have: Number(row.on_hand), verified: true });
      }
    }
    if (shortages.length) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: `Cannot deduct stock — ${shortages.length} item(s) short or unverified.`, shortages });
    }
    for (const [sku, need] of reqMap.entries()) {
      const row = invBySku.get(sku)!;
      const before = Number(row.on_hand);
      const after = before - need;
      await client.query('UPDATE inventory_items SET on_hand = $1, updated_at = NOW() WHERE sku = $2', [after, sku]);
      await client.query(
        'INSERT INTO stock_ledger (sku, movement_type, delta, balance_before, balance_after, reference_code, note, actor) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)',
        [sku, 'PROJECT_DISPATCH', -need, before, after, String(p.code), `Project stock deduction: ${p.name}`, actor]
      );
    }
    await client.query(
      `UPDATE projects SET stock_deducted = TRUE, reservations = '{}'::jsonb, stage = 'Completed', updated_at = NOW() WHERE id = $1`,
      [req.params.id]
    );
    await client.query('COMMIT');
    res.json({ ok: true, deductedCount: reqMap.size });
  } catch (err) {
    await client.query('ROLLBACK');
    res.status(500).json({ error: String(err) });
  } finally {
    client.release();
  }
});

// ==================== PUBLIC STOREFRONT & ADMIN QUEUE ====================
app.get('/api/store/catalog', authGuard, async (_req, res) => {
  const { rows } = await pool.query(`SELECT ${INV_SELECT_COLS} FROM inventory_items WHERE storefront_visible = TRUE ORDER BY id ASC`);
  res.json(rows.map(mapInvRow));
});

app.get('/api/store/orders', authGuard, async (_req, res) => {
  const { rows } = await pool.query('SELECT * FROM store_orders ORDER BY created_at DESC');
  res.json(rows.map(mapOrderRow));
});

app.get('/api/store/orders/track', authGuard, async (req, res) => {
  const code = String(req.query.code || '').trim();
  if (!code) return res.status(400).json({ error: 'Order code is required.' });
  const { rows } = await pool.query(
    'SELECT id, order_code, status, upi_utr, total_inr, created_at FROM store_orders WHERE UPPER(order_code) = UPPER($1) OR UPPER(id) = UPPER($1) LIMIT 1',
    [code]
  );
  if (!rows.length) return res.status(404).json({ error: 'Order not found.' });
  const r = rows[0];
  res.json({
    id: r.order_code || r.id,
    status: r.status,
    total: Number(r.total_inr || 0),
    paymentStatus: r.upi_utr ? `UPI Submitted (UTR ${r.upi_utr})` : 'Awaiting UPI Payment'
  });
});

// Public checkout / quote submission (no admin login required)
app.post('/api/store/orders', staffGuard, async (req, res) => {
  const b = req.body || {};
  if (!b.customer || !Array.isArray(b.items) || !b.items.length) {
    return res.status(400).json({ error: 'Customer name and at least one item are required.' });
  }
  const id = b.id || `ord-${Date.now()}`;
  const code = b.code || b.id || `ORD-${new Date().getFullYear()}-${String(Date.now()).slice(-4)}`;
  try {
    const { rows } = await pool.query(
      `INSERT INTO store_orders (id, order_code, customer_name, customer_email, customer_phone, organization, shipping_address, order_type, payment_method, upi_utr, status, items, total_inr)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING *`,
      [
        id, code, b.customer, b.email || '', b.phone || b.contact || '', b.org || '', b.address || '',
        b.type || 'Direct Order', b.paymentMethod || 'UPI', b.upiUtr || '',
        b.status || 'Pending', JSON.stringify(b.items), Number(b.total || 0)
      ]
    );
    res.status(201).json(mapOrderRow(rows[0]));
  } catch (err) {
    res.status(400).json({ error: String(err) });
  }
});

app.post('/api/store/orders/:id/utr', staffGuard, async (req, res) => {
  const utr = String(req.body?.utr || '').trim();
  if (!utr) return res.status(400).json({ error: 'UTR reference is required.' });
  const { rows } = await pool.query(
    'UPDATE store_orders SET upi_utr = $2, updated_at = NOW() WHERE id = $1 OR order_code = $1 RETURNING *',
    [req.params.id, utr]
  );
  if (!rows.length) return res.status(404).json({ error: 'Order not found.' });
  res.json(mapOrderRow(rows[0]));
});

// Admin order status transition with atomic stock deduction on Dispatch
app.post('/api/store/orders/:id/status', staffGuard, async (req, res) => {
  const { status } = req.body || {};
  const actor = (req as express.Request & { user?: { name: string } }).user?.name || 'Admin';
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const ordQ = await client.query('SELECT * FROM store_orders WHERE id = $1 OR order_code = $1 FOR UPDATE', [req.params.id]);
    if (!ordQ.rows.length) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'Order not found.' }); }
    const ord = ordQ.rows[0];
    let deducted = Boolean(ord.stock_deducted);
    if (status === 'Dispatched' && !deducted) {
      const items: Array<{ sku: string; qty: number }> = ord.items || [];
      for (const line of items) {
        const cur = await client.query('SELECT on_hand FROM inventory_items WHERE sku = $1 FOR UPDATE', [line.sku]);
        if (!cur.rows.length) throw new Error(`SKU ${line.sku} not found.`);
        const before = cur.rows[0].on_hand ?? 0;
        const after = before - Number(line.qty);
        if (after < 0) throw new Error(`Insufficient stock for ${line.sku} (have ${before}, need ${line.qty}).`);
        await client.query('UPDATE inventory_items SET on_hand = $1, stock_verified = TRUE, updated_at = NOW() WHERE sku = $2', [after, line.sku]);
        await client.query(
          'INSERT INTO stock_ledger (sku, movement_type, delta, balance_before, balance_after, reference_code, note, actor) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)',
          [line.sku, 'STORE_DISPATCH', -Number(line.qty), before, after, ord.order_code, `Storefront order ${ord.order_code} dispatched`, actor]
        );
      }
      deducted = true;
    }
    const upd = await client.query(
      'UPDATE store_orders SET status = $2, stock_deducted = $3, updated_at = NOW() WHERE id = $1 RETURNING *',
      [ord.id, status, deducted]
    );
    await client.query('COMMIT');
    res.json(mapOrderRow(upd.rows[0]));
  } catch (err) {
    await client.query('ROLLBACK');
    res.status(400).json({ error: String(err) });
  } finally {
    client.release();
  }
});

app.delete('/api/store/orders/:id', staffGuard, async (req, res) => {
  const { rows } = await pool.query('SELECT status, stock_deducted FROM store_orders WHERE id = $1', [req.params.id]);
  if (!rows.length) return res.status(404).json({ error: 'Order not found.' });
  if (rows[0].stock_deducted || rows[0].status === 'Dispatched') {
    return res.status(409).json({ error: 'Cannot delete a dispatched order — stock has already been deducted.' });
  }
  await pool.query('DELETE FROM store_orders WHERE id = $1', [req.params.id]);
  res.json({ ok: true });
});

// ==================== INSTITUTIONAL BULK QUOTES ====================
function mapQuoteRow(r: Record<string, unknown>) {
  return {
    id: String(r.id),
    date: r.created_at ? new Date(String(r.created_at)).toISOString().slice(0, 10) : '',
    org: String(r.org || ''),
    contact: String(r.contact || ''),
    schoolsCount: Number(r.schools_count || 1),
    summary: String(r.summary || ''),
    status: String(r.status || 'New'),
    convertedProjectId: r.converted_project_id ? String(r.converted_project_id) : null
  };
}

app.get('/api/store/quotes', authGuard, async (_req, res) => {
  const { rows } = await pool.query('SELECT * FROM institutional_quotes ORDER BY created_at DESC');
  res.json(rows.map(mapQuoteRow));
});

app.post('/api/store/quotes', staffGuard, async (req, res) => {
  const b = req.body || {};
  const org = String(b.org || '').trim();
  const contact = String(b.contact || '').trim();
  const summary = String(b.summary || '').trim();
  const schoolsCount = Math.max(1, Math.round(Number(b.schoolsCount || 1)));
  if (!org || !contact || !summary) {
    return res.status(400).json({ error: 'Organization, contact, and requirements summary are required.' });
  }
  const id = `QT-${new Date().getFullYear()}-${String(Date.now()).slice(-5)}`;
  try {
    const { rows } = await pool.query(
      `INSERT INTO institutional_quotes (id, org, contact, schools_count, summary, status)
       VALUES ($1,$2,$3,$4,$5,'New') RETURNING *`,
      [id, org, contact, schoolsCount, summary]
    );
    res.status(201).json(mapQuoteRow(rows[0]));
  } catch (err) {
    res.status(400).json({ error: String(err) });
  }
});

app.post('/api/store/quotes/:id/convert', staffGuard, async (req, res) => {
  const projectId = String(req.body?.projectId || '').trim();
  if (!projectId) return res.status(400).json({ error: 'projectId is required.' });
  const { rows } = await pool.query(
    `UPDATE institutional_quotes SET status = 'Converted', converted_project_id = $2 WHERE id = $1 RETURNING *`,
    [req.params.id, projectId]
  );
  if (!rows.length) return res.status(404).json({ error: 'Quote not found.' });
  res.json(mapQuoteRow(rows[0]));
});

app.delete('/api/store/quotes/:id', staffGuard, async (req, res) => {
  const r = await pool.query('DELETE FROM institutional_quotes WHERE id = $1', [req.params.id]);
  if (!r.rowCount) return res.status(404).json({ error: 'Quote not found.' });
  res.json({ ok: true });
});

// ==================== USER MANAGEMENT (ADMIN ONLY) ====================
const ALLOWED_ROLES = ['ADMIN', 'STAFF', 'VIEWER'];

app.get('/api/users', adminGuard, async (_req, res) => {
  const { rows } = await pool.query('SELECT id, email, name, role, active, last_login_at, created_at FROM users ORDER BY id ASC');
  res.json(rows.map(mapUserRow));
});

app.post('/api/users', adminGuard, async (req, res) => {
  const b = req.body || {};
  const name = String(b.name || '').trim();
  const email = String(b.email || '').trim().toLowerCase();
  const role = String(b.role || 'STAFF').toUpperCase();
  const customPass = String(b.password || '').trim();
  if (!name || !email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ error: 'Valid name and email address are required.' });
  }
  if (!ALLOWED_ROLES.includes(role)) {
    return res.status(400).json({ error: 'Role must be ADMIN, STAFF, or VIEWER.' });
  }
  if (customPass && customPass.length < 8) {
    return res.status(400).json({ error: 'Password must be at least 8 characters.' });
  }
  const existing = await pool.query('SELECT id FROM users WHERE LOWER(email) = LOWER($1)', [email]);
  if (existing.rows.length) {
    return res.status(409).json({ error: 'A user with this email already exists.' });
  }
  const tempPassword = customPass || crypto.randomBytes(12).toString('base64url');
  const { rows } = await pool.query(
    `INSERT INTO users (email, name, role, active, password_hash)
     VALUES ($1, $2, $3, TRUE, $4)
     RETURNING id, email, name, role, active, last_login_at, created_at`,
    [email, name, role, hashPassword(tempPassword)]
  );
  res.status(201).json({ user: mapUserRow(rows[0]), temporaryPassword: customPass ? null : tempPassword });
});

app.patch('/api/users/:id', adminGuard, async (req, res) => {
  const targetId = Number(req.params.id);
  const actor = (req as express.Request & { user?: { id: number } }).user!;
  if (!Number.isInteger(targetId)) return res.status(400).json({ error: 'Invalid user ID.' });
  const curQ = await pool.query('SELECT * FROM users WHERE id = $1', [targetId]);
  if (!curQ.rows.length) return res.status(404).json({ error: 'User not found.' });
  const cur = curQ.rows[0];
  const b = req.body || {};
  const nextName = b.name !== undefined ? String(b.name).trim() : String(cur.name);
  const nextRole = b.role !== undefined ? String(b.role).toUpperCase() : String(cur.role).toUpperCase();
  const nextActive = b.active !== undefined ? Boolean(b.active) : cur.active !== false;
  if (!nextName) return res.status(400).json({ error: 'Name is required.' });
  if (!ALLOWED_ROLES.includes(nextRole)) return res.status(400).json({ error: 'Role must be ADMIN, STAFF, or VIEWER.' });
  if (targetId === actor.id && !nextActive) return res.status(400).json({ error: 'You cannot deactivate your own account.' });
  if (targetId === actor.id && nextRole !== 'ADMIN') return res.status(400).json({ error: 'You cannot remove your own ADMIN role.' });
  if (String(cur.role).toUpperCase() === 'ADMIN' && cur.active !== false && (nextRole !== 'ADMIN' || !nextActive)) {
    const cntQ = await pool.query(`SELECT COUNT(*)::int AS c FROM users WHERE UPPER(role) = 'ADMIN' AND active = TRUE`);
    if (cntQ.rows[0].c <= 1) return res.status(400).json({ error: 'At least one active ADMIN account is required.' });
  }
  const { rows } = await pool.query(
    `UPDATE users SET name = $2, role = $3, active = $4 WHERE id = $1
     RETURNING id, email, name, role, active, last_login_at, created_at`,
    [targetId, nextName, nextRole, nextActive]
  );
  if (!nextActive) await pool.query('DELETE FROM sessions WHERE user_id = $1', [targetId]);
  res.json({ user: mapUserRow(rows[0]) });
});

app.post('/api/users/:id/reset-password', adminGuard, async (req, res) => {
  const targetId = Number(req.params.id);
  if (!Number.isInteger(targetId)) return res.status(400).json({ error: 'Invalid user ID.' });
  const curQ = await pool.query('SELECT id FROM users WHERE id = $1', [targetId]);
  if (!curQ.rows.length) return res.status(404).json({ error: 'User not found.' });
  const customPass = String(req.body?.password || '').trim();
  if (customPass && customPass.length < 8) return res.status(400).json({ error: 'Password must be at least 8 characters.' });
  const tempPassword = customPass || crypto.randomBytes(12).toString('base64url');
  await pool.query('UPDATE users SET password_hash = $2 WHERE id = $1', [targetId, hashPassword(tempPassword)]);
  await pool.query('DELETE FROM sessions WHERE user_id = $1', [targetId]);
  res.json({ ok: true, temporaryPassword: customPass ? null : tempPassword });
});

app.delete('/api/users/:id', adminGuard, async (req, res) => {
  const targetId = Number(req.params.id);
  const actor = (req as express.Request & { user?: { id: number } }).user!;
  if (!Number.isInteger(targetId)) return res.status(400).json({ error: 'Invalid user ID.' });
  if (targetId === actor.id) return res.status(400).json({ error: 'You cannot delete your own account.' });
  const curQ = await pool.query('SELECT id, role, active FROM users WHERE id = $1', [targetId]);
  if (!curQ.rows.length) return res.status(404).json({ error: 'User not found.' });
  if (String(curQ.rows[0].role).toUpperCase() === 'ADMIN' && curQ.rows[0].active !== false) {
    const cntQ = await pool.query(`SELECT COUNT(*)::int AS c FROM users WHERE UPPER(role) = 'ADMIN' AND active = TRUE`);
    if (cntQ.rows[0].c <= 1) return res.status(400).json({ error: 'Cannot delete the last active ADMIN account.' });
  }
  await pool.query('DELETE FROM users WHERE id = $1', [targetId]);
  res.json({ ok: true });
});

// Serve Frontend SPA (never cache HTML shell so UI updates apply immediately)
app.use((req, res, next) => {
  if (req.method === 'GET' && (req.path === '/' || req.path.endsWith('.html'))) {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
  }
  next();
});
app.use(express.static(path.join(process.cwd(), 'public')));
app.get('*', (_req, res) => {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
  res.sendFile(path.join(process.cwd(), 'public/index.html'));
});

if (!IS_VERCEL) {
  app.listen(PORT, '127.0.0.1', () => {
    console.log(`Experimind Labs Platform v3 running at http://127.0.0.1:${PORT}`);
  });
}

export default app;
