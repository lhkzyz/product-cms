const express = require('express');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'cms-secret-2024';

// ===== DATABASE =====
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false
});

async function initDB() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      username VARCHAR(50) UNIQUE NOT NULL,
      password VARCHAR(255) NOT NULL,
      created_at TIMESTAMP DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS products (
      id SERIAL PRIMARY KEY,
      name VARCHAR(200) NOT NULL,
      description TEXT DEFAULT '',
      price DECIMAL(10,2) DEFAULT 0,
      category VARCHAR(100) DEFAULT '',
      image_url TEXT DEFAULT '',
      stock INTEGER DEFAULT 0,
      status VARCHAR(20) DEFAULT 'active',
      sort_order INTEGER DEFAULT 0,
      created_at TIMESTAMP DEFAULT NOW(),
      updated_at TIMESTAMP DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS categories (
      id SERIAL PRIMARY KEY,
      name VARCHAR(100) UNIQUE NOT NULL,
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);

  // Default admin account
  const exists = await pool.query("SELECT id FROM users WHERE username = 'admin'");
  if (exists.rows.length === 0) {
    const hash = await bcrypt.hash('admin123', 10);
    await pool.query("INSERT INTO users (username, password) VALUES ('admin', $1)", [hash]);
    console.log('✅ Default admin created: admin / admin123');
  }
}

// ===== MIDDLEWARE =====
app.use(express.json({ limit: '10mb' }));
app.use(express.static(path.join(__dirname, 'public')));

function auth(req, res, next) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    return res.status(401).json({ error: '未登录，请先登录' });
  }
  try {
    req.user = jwt.verify(header.slice(7), JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: '登录已过期，请重新登录' });
  }
}

function asyncHandler(fn) {
  return (req, res, next) => fn(req, res, next).catch(err => {
    console.error(err);
    res.status(500).json({ error: '服务器错误: ' + err.message });
  });
}

// ===== AUTH ROUTES =====
app.post('/api/login', asyncHandler(async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: '请输入用户名和密码' });

  const result = await pool.query('SELECT * FROM users WHERE username = $1', [username]);
  const user = result.rows[0];
  if (!user || !(await bcrypt.compare(password, user.password))) {
    return res.status(401).json({ error: '用户名或密码错误' });
  }
  const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '7d' });
  res.json({ token, username: user.username });
}));

app.put('/api/password', auth, asyncHandler(async (req, res) => {
  const { oldPassword, newPassword } = req.body;
  const result = await pool.query('SELECT * FROM users WHERE id = $1', [req.user.id]);
  const user = result.rows[0];
  if (!(await bcrypt.compare(oldPassword, user.password))) {
    return res.status(400).json({ error: '原密码错误' });
  }
  const hash = await bcrypt.hash(newPassword, 10);
  await pool.query('UPDATE users SET password = $1 WHERE id = $2', [hash, req.user.id]);
  res.json({ success: true });
}));

// ===== STATS =====
app.get('/api/stats', auth, asyncHandler(async (req, res) => {
  const [total, active, inactive, categories] = await Promise.all([
    pool.query('SELECT COUNT(*) FROM products'),
    pool.query("SELECT COUNT(*) FROM products WHERE status = 'active'"),
    pool.query("SELECT COUNT(*) FROM products WHERE status = 'inactive'"),
    pool.query('SELECT COUNT(DISTINCT category) FROM products WHERE category != \'\''),
  ]);
  res.json({
    total: parseInt(total.rows[0].count),
    active: parseInt(active.rows[0].count),
    inactive: parseInt(inactive.rows[0].count),
    categories: parseInt(categories.rows[0].count),
  });
}));

// ===== PRODUCT ROUTES =====
app.get('/api/products', auth, asyncHandler(async (req, res) => {
  const { search, category, status, page = 1, limit = 20 } = req.query;
  const offset = (parseInt(page) - 1) * parseInt(limit);
  const params = [];
  const conditions = [];

  if (search) {
    params.push(`%${search}%`);
    conditions.push(`(name ILIKE $${params.length} OR description ILIKE $${params.length})`);
  }
  if (category) {
    params.push(category);
    conditions.push(`category = $${params.length}`);
  }
  if (status) {
    params.push(status);
    conditions.push(`status = $${params.length}`);
  }

  const where = conditions.length ? 'WHERE ' + conditions.join(' AND ') : '';
  const countResult = await pool.query(`SELECT COUNT(*) FROM products ${where}`, params);
  const total = parseInt(countResult.rows[0].count);

  params.push(parseInt(limit), offset);
  const result = await pool.query(
    `SELECT * FROM products ${where} ORDER BY sort_order ASC, created_at DESC LIMIT $${params.length - 1} OFFSET $${params.length}`,
    params
  );
  res.json({ data: result.rows, total, page: parseInt(page), limit: parseInt(limit) });
}));

app.get('/api/products/:id', auth, asyncHandler(async (req, res) => {
  const result = await pool.query('SELECT * FROM products WHERE id = $1', [req.params.id]);
  if (!result.rows[0]) return res.status(404).json({ error: '产品不存在' });
  res.json(result.rows[0]);
}));

app.post('/api/products', auth, asyncHandler(async (req, res) => {
  const { name, description, price, category, image_url, stock, status, sort_order } = req.body;
  if (!name) return res.status(400).json({ error: '产品名称不能为空' });

  const result = await pool.query(
    'INSERT INTO products (name, description, price, category, image_url, stock, status, sort_order) VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *',
    [name, description || '', price || 0, category || '', image_url || '', stock || 0, status || 'active', sort_order || 0]
  );

  // Auto-add category
  if (category) {
    await pool.query('INSERT INTO categories (name) VALUES ($1) ON CONFLICT (name) DO NOTHING', [category]);
  }
  res.status(201).json(result.rows[0]);
}));

app.put('/api/products/:id', auth, asyncHandler(async (req, res) => {
  const { name, description, price, category, image_url, stock, status, sort_order } = req.body;
  if (!name) return res.status(400).json({ error: '产品名称不能为空' });

  const result = await pool.query(
    'UPDATE products SET name=$1,description=$2,price=$3,category=$4,image_url=$5,stock=$6,status=$7,sort_order=$8,updated_at=NOW() WHERE id=$9 RETURNING *',
    [name, description || '', price || 0, category || '', image_url || '', stock || 0, status || 'active', sort_order || 0, req.params.id]
  );
  if (!result.rows[0]) return res.status(404).json({ error: '产品不存在' });

  if (category) {
    await pool.query('INSERT INTO categories (name) VALUES ($1) ON CONFLICT (name) DO NOTHING', [category]);
  }
  res.json(result.rows[0]);
}));

app.delete('/api/products/:id', auth, asyncHandler(async (req, res) => {
  const result = await pool.query('DELETE FROM products WHERE id = $1 RETURNING id', [req.params.id]);
  if (!result.rows[0]) return res.status(404).json({ error: '产品不存在' });
  res.json({ success: true });
}));

// Batch operations
app.post('/api/products/batch/status', auth, asyncHandler(async (req, res) => {
  const { ids, status } = req.body;
  await pool.query('UPDATE products SET status=$1 WHERE id = ANY($2)', [status, ids]);
  res.json({ success: true });
}));

app.post('/api/products/batch/delete', auth, asyncHandler(async (req, res) => {
  const { ids } = req.body;
  await pool.query('DELETE FROM products WHERE id = ANY($1)', [ids]);
  res.json({ success: true });
}));

// ===== CATEGORIES =====
app.get('/api/categories', auth, asyncHandler(async (req, res) => {
  const result = await pool.query('SELECT DISTINCT category as name FROM products WHERE category != \'\' ORDER BY category');
  res.json(result.rows.map(r => r.name));
}));

// ===== PUBLIC API (no auth) =====
app.get('/api/public/products', asyncHandler(async (req, res) => {
  const { category, limit = 50 } = req.query;
  const params = ['active'];
  let query = 'SELECT id,name,description,price,category,image_url,stock FROM products WHERE status=$1';
  if (category) {
    params.push(category);
    query += ` AND category=$${params.length}`;
  }
  params.push(parseInt(limit));
  query += ` ORDER BY sort_order ASC, created_at DESC LIMIT $${params.length}`;
  const result = await pool.query(query, params);
  res.json(result.rows);
}));

// ===== START =====
initDB()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`🚀 Product CMS running on http://localhost:${PORT}`);
      console.log(`📦 Default login: admin / admin123`);
    });
  })
  .catch(err => {
    console.error('❌ Database init failed:', err);
    process.exit(1);
  });
