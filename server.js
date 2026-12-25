
require("dotenv").config();

const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");

const app = express();

app.use(cors({
  origin: process.env.FRONTEND_URL || "*"
}));

app.use(express.json());

const PORT = process.env.PORT || 10000;

if (!process.env.DATABASE_URL) {
  console.error("DATABASE_URL is missing");
  process.exit(1);
}

if (!process.env.JWT_SECRET) {
  console.error("JWT_SECRET is missing");
  process.exit(1);
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL.includes("localhost")
    ? false
    : { rejectUnauthorized: false }
});

async function initializeDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      full_name VARCHAR(120) NOT NULL,
      email VARCHAR(255) UNIQUE NOT NULL,
      phone VARCHAR(40),
      country VARCHAR(100),
      password_hash TEXT NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS trading_accounts (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      account_type VARCHAR(20) NOT NULL,
      balance NUMERIC(18,2) NOT NULL DEFAULT 0,
      currency VARCHAR(10) NOT NULL DEFAULT 'USD',
      status VARCHAR(30) NOT NULL DEFAULT 'active',
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      UNIQUE(user_id, account_type)
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS demo_fund_transactions (
      id SERIAL PRIMARY KEY,
      account_id INTEGER REFERENCES trading_accounts(id),
      amount NUMERIC(18,2) NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS trade_orders (
      id SERIAL PRIMARY KEY,
      account_id INTEGER REFERENCES trading_accounts(id),
      symbol VARCHAR(30) NOT NULL,
      side VARCHAR(10) NOT NULL,
      volume NUMERIC(12,2) NOT NULL,
      status VARCHAR(20) NOT NULL DEFAULT 'preview',
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
  `);

  console.log("Database tables initialized");
}

function createToken(user, account) {
  return jwt.sign(
    {
      userId: user.id,
      accountId: account.id,
      accountType: account.account_type
    },
    process.env.JWT_SECRET,
    { expiresIn: "12h" }
  );
}

function authenticate(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ")
    ? header.slice(7)
    : "";

  if (!token) {
    return res.status(401).json({
      message: "Authentication required"
    });
  }

  try {
    req.auth = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch (error) {
    return res.status(401).json({
      message: "Invalid or expired login session"
    });
  }
}

function requireDemo(req, res, next) {
  if (req.auth.accountType !== "demo") {
    return res.status(403).json({
      message: "This action is only available for demo accounts"
    });
  }
  next();
}

function requireReal(req, res, next) {
  if (req.auth.accountType !== "real") {
    return res.status(403).json({
      message: "Real account access required"
    });
  }
  next();
}

app.get("/", (req, res) => {
  res.json({
    name: "VANTAGE FX Backend",
    status: "online",
    version: "1.0.0"
  });
});

app.get("/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");

    res.json({
      server: "online",
      database: "connected"
    });
  } catch (error) {
    res.status(500).json({
      server: "online",
      database: "disconnected"
    });
  }
});

/*
REGISTER
Creates a demo or real account.
Real accounts begin with zero balance and pending verification.
*/

app.post("/auth/register", async (req, res) => {
  const {
    name,
    fullName,
    email,
    password,
    phone,
    country,
    accountType
  } = req.body;

  const full_name = String(name || fullName || "").trim();
  const normalizedEmail = String(email || "").trim().toLowerCase();
  const type = String(accountType || "demo").toLowerCase();

  if (!full_name || !normalizedEmail || !password) {
    return res.status(400).json({
      message: "Name, email and password are required"
    });
  }

  if (password.length < 8) {
    return res.status(400).json({
      message: "Password must be at least 8 characters"
    });
  }

  if (!["demo", "real"].includes(type)) {
    return res.status(400).json({
      message: "Invalid account type"
    });
  }

  try {
    const passwordHash = await bcrypt.hash(password, 12);

    const result = await pool.query(
      `INSERT INTO users
       (full_name, email, phone, country, password_hash)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING id, full_name, email, phone, country`,
      [
        full_name,
        normalizedEmail,
        phone || null,
        country || null,
        passwordHash
      ]
    );

    const user = result.rows[0];

    const initialBalance = type === "demo" ? 10000 : 0;
    const accountStatus = type === "demo" ? "active" : "pending_verification";

    const accountResult = await pool.query(
      `INSERT INTO trading_accounts
       (user_id, account_type, balance, status)
       VALUES ($1, $2, $3, $4)
       RETURNING id, account_type, balance, currency, status`,
      [user.id, type, initialBalance, accountStatus]
    );

    const account = accountResult.rows[0];

    res.status(201).json({
      message: type === "demo"
        ? "Demo account created successfully"
        : "Real account registered. Verification is required.",
      user,
      account
    });

  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({
        message: "An account with this email already exists"
      });
    }

    console.error("Registration error:", error.message);

    res.status(500).json({
      message: "Registration failed"
    });
  }
});

/*
LOGIN
Email, password and account type are checked.
*/

app.post("/auth/login", async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  const type = String(req.body.accountType || "demo").toLowerCase();

  if (!email || !password) {
    return res.status(400).json({
      message: "Email and password are required"
    });
  }

  if (!["demo", "real"].includes(type)) {
    return res.status(400).json({
      message: "Invalid account type"
    });
  }

  try {
    const userResult = await pool.query(
      `SELECT id, full_name, email, phone, country, password_hash
       FROM users WHERE email = $1`,
      [email]
    );

    if (!userResult.rows.length) {
      return res.status(401).json({
        message: "Invalid email or password"
      });
    }

    const user = userResult.rows[0];

    const passwordMatch = await bcrypt.compare(
      password,
      user.password_hash
    );

    if (!passwordMatch) {
      return res.status(401).json({
        message: "Invalid email or password"
      });
    }

    const accountResult = await pool.query(
      `SELECT id, account_type, balance, currency, status
       FROM trading_accounts
       WHERE user_id = $1 AND account_type = $2`,
      [user.id, type]
    );

    if (!accountResult.rows.length) {
      return res.status(404).json({
        message: `No ${type} account exists for this user`
      });
    }

    const account = accountResult.rows[0];

    if (type === "real" && account.status !== "active") {
      return res.status(403).json({
        message: "Real account is awaiting verification and activation"
      });
    }

    const token = createToken(user, account);

    delete user.password_hash;

    res.json({
      message: "Login successful",
      token,
      user,
      account
    });

  } catch (error) {
    console.error("Login error:", error.message);

    res.status(500).json({
      message: "Login failed"
    });
  }
});

/*
ACCOUNT BALANCE
Real account balance is read from database only.
*/

app.get("/account/balance", authenticate, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT balance, currency, status
       FROM trading_accounts
       WHERE id = $1 AND user_id = $2`,
      [req.auth.accountId, req.auth.userId]
    );

    if (!result.rows.length) {
      return res.status(404).json({
        message: "Trading account not found"
      });
    }

    const account = result.rows[0];

    res.json({
      balance: Number(account.balance),
      equity: Number(account.balance),
      currency: account.currency,
      status: account.status,
      accountType: req.auth.accountType
    });

  } catch (error) {
    console.error("Balance error:", error.message);

    res.status(500).json({
      message: "Unable to retrieve account balance"
    });
  }
});

/*
DEMO FUNDS
Only demo accounts can add virtual funds.
Real accounts cannot use this endpoint.
*/

app.post(
  "/account/demo/add-funds",
  authenticate,
  requireDemo,
  async (req, res) => {
    const amount = Number(req.body.amount);

    if (!Number.isFinite(amount) || amount <= 0 || amount > 10000000) {
      return res.status(400).json({
        message: "Enter a valid virtual funding amount"
      });
    }

    const client = await pool.connect();

    try {
      await client.query("BEGIN");

      const result = await client.query(
        `UPDATE trading_accounts
         SET balance = balance + $1
         WHERE id = $2 AND user_id = $3 AND account_type = 'demo'
         RETURNING id, balance, currency`,
        [amount, req.auth.accountId, req.auth.userId]
      );

      if (!result.rows.length) {
        await client.query("ROLLBACK");

        return res.status(404).json({
          message: "Demo account not found"
        });
      }

      await client.query(
        `INSERT INTO demo_fund_transactions (account_id, amount)
         VALUES ($1, $2)`,
        [req.auth.accountId, amount]
      );

      await client.query("COMMIT");

      res.json({
        message: "Virtual funds added successfully",
        balance: Number(result.rows[0].balance),
        currency: result.rows[0].currency
      });

    } catch (error) {
      await client.query("ROLLBACK");

      console.error("Demo funding error:", error.message);

      res.status(500).json({
        message: "Unable to add virtual funds"
      });
    } finally {
      client.release();
    }
  }
);

/*
ACCOUNT PROFILE
*/

app.get("/account/profile", authenticate, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT u.id, u.full_name, u.email, u.phone, u.country,
              a.account_type, a.balance, a.currency, a.status
       FROM users u
       JOIN trading_accounts a ON a.user_id = u.id
       WHERE u.id = $1 AND a.id = $2`,
      [req.auth.userId, req.auth.accountId]
    );

    if (!result.rows.length) {
      return res.status(404).json({
        message: "Profile not found"
      });
    }

    const profile = result.rows[0];
    profile.balance = Number(profile.balance);

    res.json(profile);

  } catch (error) {
    res.status(500).json({
      message: "Unable to load profile"
    });
  }
});

/*
DEMO ORDER PREVIEW
This endpoint stores simulated orders only.
It does not execute real market orders.
*/

app.post(
  "/orders",
  authenticate,
  requireDemo,
  async (req, res) => {
    const symbol = String(req.body.symbol || "").trim().toUpperCase();
    const side = String(req.body.side || "").trim().toUpperCase();
    const volume = Number(req.body.volume);

    if (!symbol || !["BUY", "SELL"].includes(side)) {
      return res.status(400).json({
        message: "Valid symbol and BUY or SELL side required"
      });
    }

    if (!Number.isFinite(volume) || volume < 0.01 || volume > 100) {
      return res.status(400).json({
        message: "Invalid order volume"
      });
    }

    try {
      const result = await pool.query(
        `INSERT INTO trade_orders
         (account_id, symbol, side, volume, status)
         VALUES ($1, $2, $3, $4, 'preview')
         RETURNING id, symbol, side, volume, status, created_at`,
        [req.auth.accountId, symbol, side, volume]
      );

      res.status(201).json({
        message: "Demo order saved",
        order: result.rows[0]
      });

    } catch (error) {
      console.error("Order error:", error.message);

      res.status(500).json({
        message: "Unable to save demo order"
      });
    }
  }
);

/*
ORDER HISTORY
*/

app.get("/orders", authenticate, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, symbol, side, volume, status, created_at
       FROM trade_orders
       WHERE account_id = $1
       ORDER BY created_at DESC`,
      [req.auth.accountId]
    );

    res.json({
      orders: result.rows
    });

  } catch (error) {
    res.status(500).json({
      message: "Unable to load orders"
    });
  }
});

/*
IMPORTANT:
No public endpoint can directly edit real account balance.
Real deposits require a verified broker/payment integration.
*/

app.listen(PORT, async () => {
  try {
    await initializeDatabase();

    console.log(`VANTAGE FX backend running on port ${PORT}`);
  } catch (error) {
    console.error("Database startup failed:", error.message);
    process.exit(1);
  }
});
