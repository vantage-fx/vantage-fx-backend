
const serverless = require("serverless-http");
const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");

const app = express();

// CORS configuration
const corsOptions = {
  origin: [
    "https://vantage-fx.github.io",
    "https://vantage-fx-backend.netlify.app"
  ],
  methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
  allowedHeaders: ["Content-Type", "Authorization"],
  optionsSuccessStatus: 204
};

// Middleware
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

// Database connection
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

// Authentication middleware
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

// API home
app.get("/", (req, res) => {
  res.json({
    name: "VANTAGE FX API",
    status: "online"
  });
});

// Health check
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

// Register account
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
      message: "Registration failed",
      error: error.message
    });

  } finally {
    if (client) {
      client.release();
    }
  }
});

// Login
app.post("/auth/login", async (req, res) => {
  const body = req.body || {};

  const email = String(body.email || "").trim().toLowerCase();
  const password = String(body.password || "");
  const accountType = String(body.accountType || "demo");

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

// Get account balance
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

// Add demo funds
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

// Netlify function handler
module.exports.handler = serverless(app);
