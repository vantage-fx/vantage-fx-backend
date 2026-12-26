
const serverless = require("serverless-http");
const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");

const app = express();

// ========================================
// CORS CONFIGURATION
// ========================================

const corsOptions = {
  origin: [
    "https://vantage-fx.github.io",
    "https://vantage-fx-backend.netlify.app"
  ],
  methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
  allowedHeaders: ["Content-Type", "Authorization"],
  optionsSuccessStatus: 204
};

// ========================================
// MIDDLEWARE
// ========================================

app.use(cors(corsOptions));
app.options("*", cors(corsOptions));
app.use(express.json());

// Normalize Netlify API paths
app.use((req, res, next) => {
  if (req.url.startsWith("/api/")) {
    req.url = req.url.substring(4);
  } else if (req.url === "/api") {
    req.url = "/";
  }
  next();
});

// ========================================
// DATABASE CONNECTION
// ========================================

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

// ========================================
// AUTHENTICATION MIDDLEWARE
// ========================================

function authenticate(req, res, next) {
  const authHeader = req.headers.authorization || "";

  const token = authHeader.startsWith("Bearer ")
    ? authHeader.slice(7)
    : "";

  if (!token) {
    return res.status(401).json({
      message: "Login required"
    });
  }

  try {
    req.auth = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({
      message: "Invalid or expired token"
    });
  }
}

// Demo account restriction
function requireDemo(req, res, next) {
  if (req.auth.accountType !== "demo") {
    return res.status(403).json({
      message: "Demo account only"
    });
  }

  next();
}

// ========================================
// API HOME
// ========================================

app.get("/", (req, res) => {
  res.json({
    name: "VANTAGE FX API",
    status: "online",
    marketData: "Twelve Data"
  });
});

// ========================================
// HEALTH CHECK
// ========================================

app.get("/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");

    res.json({
      server: "online",
      database: "connected"
    });
  } catch (error) {
    console.error("Health check error:", error.message);

    res.status(500).json({
      server: "online",
      database: "disconnected"
    });
  }
});

// ========================================
// REGISTER ACCOUNT
// ========================================

app.post("/auth/register", async (req, res) => {
  const body = req.body || {};

  const name = body.name;
  const email = body.email;
  const password = body.password;
  const phone = body.phone;
  const country = body.country;
  const accountType = body.accountType || "demo";

  const fullName = String(name || "").trim();
  const normalizedEmail = String(email || "").trim().toLowerCase();

  if (!fullName || !normalizedEmail || !password) {
    return res.status(400).json({
      message: "Name, email and password required"
    });
  }

  if (typeof password !== "string" || password.length < 8) {
    return res.status(400).json({
      message: "Password must be at least 8 characters"
    });
  }

  if (!["demo", "real"].includes(accountType)) {
    return res.status(400).json({
      message: "Invalid account type"
    });
  }

  let client;

  try {
    client = await pool.connect();

    await client.query("BEGIN");

    const passwordHash = await bcrypt.hash(password, 12);

    const userResult = await client.query(
      `INSERT INTO users
       (full_name, email, phone, country, password_hash)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING id, full_name, email`,
      [
        fullName,
        normalizedEmail,
        phone || null,
        country || null,
        passwordHash
      ]
    );

    const user = userResult.rows[0];

    const balance = accountType === "demo" ? 10000 : 0;

    const status = accountType === "demo"
      ? "active"
      : "pending_verification";

    const accountResult = await client.query(
      `INSERT INTO trading_accounts
       (user_id, account_type, balance, status)
       VALUES ($1, $2, $3, $4)
       RETURNING id, account_type, balance, currency, status`,
      [
        user.id,
        accountType,
        balance,
        status
      ]
    );

    await client.query("COMMIT");

    return res.status(201).json({
      message: "Account created",
      token: jwt.sign(
        {
          userId: user.id,
          accountId: accountResult.rows[0].id,
          accountType: accountType
        },
        process.env.JWT_SECRET,
        { expiresIn: "12h" }
      ),
      user,
      account: accountResult.rows[0]
    });

  } catch (error) {
    if (client) {
      try {
        await client.query("ROLLBACK");
      } catch (rollbackError) {
        console.error("Rollback error:", rollbackError.message);
      }
    }

    console.error("Registration error:", error.message);

    if (error.code === "23505") {
      return res.status(409).json({
        message: "Email already registered"
      });
    }

    return res.status(500).json({
      message: "Registration failed"
    });

  } finally {
    if (client) {
      client.release();
    }
  }
});

// ========================================
// LOGIN
// ========================================

app.post("/auth/login", async (req, res) => {
  const body = req.body || {};

  const email = String(body.email || "").trim().toLowerCase();
  const password = String(body.password || "");
  const accountType = String(body.accountType || "demo");

  if (!["demo", "real"].includes(accountType)) {
    return res.status(400).json({
      message: "Invalid account type"
    });
  }

  try {
    const userResult = await pool.query(
      `SELECT id, full_name, email, password_hash
       FROM users
       WHERE email = $1`,
      [email]
    );

    if (!userResult.rows.length) {
      return res.status(401).json({
        message: "Invalid email or password"
      });
    }

    const user = userResult.rows[0];

    const validPassword = await bcrypt.compare(
      password,
      user.password_hash
    );

    if (!validPassword) {
      return res.status(401).json({
        message: "Invalid email or password"
      });
    }

    const accountResult = await pool.query(
      `SELECT id, account_type, balance, currency, status
       FROM trading_accounts
       WHERE user_id = $1 AND account_type = $2`,
      [user.id, accountType]
    );

    if (!accountResult.rows.length) {
      return res.status(404).json({
        message: "Trading account not found"
      });
    }

    const account = accountResult.rows[0];

    if (accountType === "real" && account.status !== "active") {
      return res.status(403).json({
        message: "Real account pending verification"
      });
    }

    const token = jwt.sign(
      {
        userId: user.id,
        accountId: account.id,
        accountType: account.account_type
      },
      process.env.JWT_SECRET,
      { expiresIn: "12h" }
    );

    delete user.password_hash;

    return res.json({
      message: "Login successful",
      token,
      user,
      account
    });

  } catch (error) {
    console.error("Login error:", error.message);

    return res.status(500).json({
      message: "Login failed"
    });
  }
});

// ========================================
// GET ACCOUNT BALANCE
// ========================================

app.get("/account/balance", authenticate, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT balance, currency, status
       FROM trading_accounts
       WHERE id = $1 AND user_id = $2`,
      [
        req.auth.accountId,
        req.auth.userId
      ]
    );

    if (!result.rows.length) {
      return res.status(404).json({
        message: "Account not found"
      });
    }

    const account = result.rows[0];

    return res.json({
      balance: Number(account.balance),
      equity: Number(account.balance),
      currency: account.currency,
      status: account.status,
      accountType: req.auth.accountType
    });

  } catch (error) {
    console.error("Balance error:", error.message);

    return res.status(500).json({
      message: "Balance retrieval failed"
    });
  }
});

// ========================================
// ADD DEMO FUNDS
// ========================================

app.post(
  "/account/demo/add-funds",
  authenticate,
  requireDemo,
  async (req, res) => {
    const body = req.body || {};
    const amount = Number(body.amount);

    if (
      !Number.isFinite(amount) ||
      amount <= 0 ||
      amount > 10000000
    ) {
      return res.status(400).json({
        message: "Invalid amount"
      });
    }

    try {
      const result = await pool.query(
        `UPDATE trading_accounts
         SET balance = balance + $1
         WHERE id = $2
         AND user_id = $3
         AND account_type = 'demo'
         RETURNING balance, currency`,
        [
          amount,
          req.auth.accountId,
          req.auth.userId
        ]
      );

      if (!result.rows.length) {
        return res.status(404).json({
          message: "Demo account not found"
        });
      }

      return res.json({
        message: "Demo funds added",
        balance: Number(result.rows[0].balance),
        currency: result.rows[0].currency
      });

    } catch (error) {
      console.error("Add demo funds error:", error.message);

      return res.status(500).json({
        message: "Unable to add demo funds"
      });
    }
  }
);

// ========================================
// TWELVE DATA MARKET CONFIGURATION
// ========================================

// Only symbols explicitly allowed here can be requested.
// Provider availability depends on your Twelve Data plan.

const MARKET_SYMBOLS = {
  "EUR/USD": "EUR/USD",
  "GBP/USD": "GBP/USD",
  "USD/JPY": "USD/JPY",
  "USD/CHF": "USD/CHF",
  "AUD/USD": "AUD/USD",
  "NZD/USD": "NZD/USD",
  "USD/CAD": "USD/CAD",
  "EUR/GBP": "EUR/GBP",
  "EUR/JPY": "EUR/JPY",
  "GBP/JPY": "GBP/JPY",
  "AUD/JPY": "AUD/JPY",
  "CAD/JPY": "CAD/JPY",
  "XAU/USD": "XAU/USD",
  "XAG/USD": "XAG/USD",
  "BTC/USD": "BTC/USD",
  "ETH/USD": "ETH/USD"
};

const MARKET_INTERVALS = [
  "1min",
  "5min",
  "15min",
  "30min",
  "1h",
  "4h",
  "1day"
];

// ========================================
// TWELVE DATA REQUEST HELPER
// ========================================

async function twelveDataRequest(endpoint, params) {
  const apiKey = process.env.TWELVEDATA_API_KEY;

  if (!apiKey) {
    throw new Error("Market API key is not configured");
  }

  const url = new URL(
    `https://api.twelvedata.com/${endpoint}`
  );

  Object.entries(params).forEach(([key, value]) => {
    url.searchParams.set(key, String(value));
  });

  // API key stays server-side and is not sent to frontend
  url.searchParams.set("apikey", apiKey);

  const response = await fetch(url.toString());

  const data = await response.json();

  if (!response.ok || data.status === "error" || data.code) {
    console.error("Twelve Data response error:", data.message || data.code);

    throw new Error(
      data.message || "Market provider request failed"
    );
  }

  return data;
}

// ========================================
// MARKET PRICE ENDPOINT
// GET /api/market/price?symbol=EUR/USD
// ========================================

app.get("/market/price", async (req, res) => {
  try {
    const symbol = String(req.query.symbol || "").toUpperCase();

    const providerSymbol = MARKET_SYMBOLS[symbol];

    if (!providerSymbol) {
      return res.status(400).json({
        message: "Unsupported market symbol",
        supportedSymbols: Object.keys(MARKET_SYMBOLS)
      });
    }

    const data = await twelveDataRequest("price", {
      symbol: providerSymbol
    });

    const price = Number(data.price);

    if (!Number.isFinite(price) || price <= 0) {
      return res.status(502).json({
        message: "Provider returned an invalid price"
      });
    }

    return res.json({
      symbol,
      price,
      source: "Twelve Data",
      fetchedAt: new Date().toISOString()
    });

  } catch (error) {
    console.error("Market price error:", error.message);

    return res.status(502).json({
      message: "Unable to fetch market price. Check provider symbol availability and API quota."
    });
  }
});

// ========================================
// MARKET TIME SERIES / CHART CANDLES
// GET /api/market/time-series?symbol=EUR/USD&interval=15min
// ========================================

app.get("/market/time-series", async (req, res) => {
  try {
    const symbol = String(req.query.symbol || "").toUpperCase();
    const interval = String(req.query.interval || "15min");

    const providerSymbol = MARKET_SYMBOLS[symbol];

    if (!providerSymbol) {
      return res.status(400).json({
        message: "Unsupported market symbol",
        supportedSymbols: Object.keys(MARKET_SYMBOLS)
      });
    }

    if (!MARKET_INTERVALS.includes(interval)) {
      return res.status(400).json({
        message: "Unsupported chart interval",
        supportedIntervals: MARKET_INTERVALS
      });
    }

    const data = await twelveDataRequest("time_series", {
      symbol: providerSymbol,
      interval,
      outputsize: 100
    });

    if (!Array.isArray(data.values)) {
      return res.status(502).json({
        message: "Provider returned no chart candles"
      });
    }

    const candles = data.values.map(candle => ({
      time: candle.datetime,
      open: Number(candle.open),
      high: Number(candle.high),
      low: Number(candle.low),
      close: Number(candle.close)
    }));

    return res.json({
      symbol,
      interval,
      candles,
      source: "Twelve Data",
      fetchedAt: new Date().toISOString()
    });

  } catch (error) {
    console.error("Market chart error:", error.message);

    return res.status(502).json({
      message: "Unable to fetch chart data. Check provider symbol availability and API quota."
    });
  }
});

// ========================================
// NETLIFY FUNCTION HANDLER
// ========================================

module.exports.handler = serverless(app);
