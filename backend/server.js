
import express from "express";
import cors from "cors";
import dotenv from "dotenv";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import db from "./database.js";

dotenv.config();

const app = express();
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET;

if (!JWT_SECRET) {
  throw new Error("JWT_SECRET is missing from .env");
}

app.use(cors());
app.use(express.json({ limit: "10kb" }));

// AUTHENTICATION

function authenticateToken(req, res, next) {
  const authHeader = req.headers.authorization;

  const token = authHeader?.startsWith("Bearer ")
    ? authHeader.slice(7)
    : null;

  if (!token) {
    return res.status(401).json({
      success: false,
      message: "Authentication required"
    });
  }

  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({
      success: false,
      message: "Invalid or expired token"
    });
  }
}

// URL ANALYSIS

function analyzeUrl(input) {
  if (
    typeof input !== "string" ||
    !input.trim() ||
    input.length > 2048
  ) {
    return null;
  }

  let parsed;

  try {
    const cleaned = input.trim();

    parsed = new URL(
      /^https?:\/\//i.test(cleaned)
        ? cleaned
        : `https://${cleaned}`
    );
  } catch {
    return null;
  }

  if (!["http:", "https:"].includes(parsed.protocol)) {
    return null;
  }

  const host = parsed.hostname.toLowerCase();
  const fullUrl = parsed.href.toLowerCase();

  const ipv4Pattern =
    /^(?:\d{1,3}\.){3}\d{1,3}$/;

  const isIPv4 = ipv4Pattern.test(host);

  if (
    !host ||
    (!host.includes(".") && !host.includes(":")) ||
    host.length > 253 ||
    /\s/.test(host)
  ) {
    return null;
  }

  let score = 0;
  const reasons = [];

  function addRisk(points, reason) {
    score += points;
    reasons.push(reason);
  }

  // HTTPS CHECK

  if (parsed.protocol !== "https:") {
    addRisk(15, "Website does not use HTTPS.");
  }

  // ENCODED DOMAIN CHECK

  if (host.includes("xn--")) {
    addRisk(
      25,
      "Domain contains encoded international characters."
    );
  }

  // IP ADDRESS CHECK

  if (isIPv4) {
    addRisk(
      25,
      "Website uses an IP address instead of a domain name."
    );
  }

  // EMBEDDED LOGIN INFORMATION

  if (parsed.username || parsed.password) {
    addRisk(
      30,
      "URL contains embedded login information."
    );
  }

  // SUBDOMAIN CHECK
  // IP addresses are excluded from this rule.

  const dotCount = (host.match(/\./g) || []).length;

  if (!isIPv4 && dotCount >= 4) {
    addRisk(
      15,
      "Website contains an unusually long subdomain structure."
    );
  }

  // DOMAIN LENGTH

  if (!isIPv4 && host.length > 50) {
    addRisk(10, "Domain name is unusually long.");
  }

  // SUSPICIOUS KEYWORDS

  const suspiciousWords = [
    "login",
    "verify",
    "account",
    "secure",
    "password",
    "wallet",
    "update",
    "signin",
    "banking",
    "confirm",
    "support"
  ];

  const matchedWords = suspiciousWords.filter(word =>
    fullUrl.includes(word)
  );

  if (matchedWords.length > 0) {
    addRisk(
      Math.min(matchedWords.length * 5, 20),
      `Suspicious keywords detected: ${matchedWords.join(", ")}.`
    );
  }

  // URL LENGTH

  if (fullUrl.length > 200) {
    addRisk(10, "URL is unusually long.");
  }

  // SHORTENER CHECK

  const shorteners = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "shorturl.at"
  ];

  if (shorteners.includes(host)) {
    addRisk(
      15,
      "URL uses a link-shortening service."
    );
  }

  // HYPHEN CHECK

  const hyphenCount = (host.match(/-/g) || []).length;

  if (!isIPv4 && hyphenCount >= 3) {
    addRisk(
      10,
      "Domain contains an unusually high number of hyphens."
    );
  }

  // MULTIPLE SUBDOMAINS
  // IP addresses are excluded.

  if (!isIPv4 && dotCount >= 3 && !host.includes("xn--")) {
    addRisk(
      5,
      "Domain has several subdomain levels."
    );
  }

  // QUERY STRING CHECK

  if (parsed.search.length > 100) {
    addRisk(
      5,
      "URL contains an unusually long query string."
    );
  }

  // FINAL SCORE

  score = Math.min(score, 100);

  let status = "Low Risk";
  let riskLevel = "Low";

  if (score >= 75) {
    status = "Critical Risk";
    riskLevel = "Critical";
  } else if (score >= 50) {
    status = "High Risk";
    riskLevel = "High";
  } else if (score >= 25) {
    status = "Medium Risk";
    riskLevel = "Medium";
  }

  if (reasons.length === 0) {
    reasons.push(
      "No suspicious indicators were detected by the basic checks."
    );
  }

  return {
    url: parsed.href,
    status,
    riskLevel,
    riskScore: score,
    reasons,
    checkedAt: new Date().toISOString(),
    disclaimer:
      "This is an automated heuristic assessment. A low risk score does not guarantee that a website is safe."
  };
}

// HOME

app.get("/", (req, res) => {
  res.json({
    success: true,
    message: "CHECK ME FIRST backend is running"
  });
});

// HEALTH

app.get("/api/health", (req, res) => {
  res.json({
    success: true,
    message: "Backend is healthy"
  });
});

// REGISTER

app.post("/api/register", async (req, res) => {
  try {
    const { username, email, password } = req.body;

    if (
      typeof username !== "string" ||
      typeof email !== "string" ||
      typeof password !== "string"
    ) {
      return res.status(400).json({
        success: false,
        message: "All fields are required"
      });
    }

    const cleanUsername = username.trim();
    const cleanEmail = email.trim().toLowerCase();

    if (cleanUsername.length < 3 || cleanUsername.length > 30) {
      return res.status(400).json({
        success: false,
        message: "Username must be 3-30 characters"
      });
    }

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      return res.status(400).json({
        success: false,
        message: "Enter a valid email address"
      });
    }

    if (password.length < 8 || password.length > 72) {
      return res.status(400).json({
        success: false,
        message: "Password must be 8-72 characters"
      });
    }

    const existingUser = db.prepare(
      "SELECT id FROM users WHERE email = ?"
    ).get(cleanEmail);

    if (existingUser) {
      return res.status(409).json({
        success: false,
        message: "Email already registered"
      });
    }

    const passwordHash = await bcrypt.hash(password, 12);

    const result = db.prepare(`
      INSERT INTO users (username, email, password_hash)
      VALUES (?, ?, ?)
    `).run(cleanUsername, cleanEmail, passwordHash);

    const user = {
      id: Number(result.lastInsertRowid),
      username: cleanUsername,
      email: cleanEmail
    };

    const token = jwt.sign(
      { id: user.id },
      JWT_SECRET,
      { expiresIn: "1h" }
    );

    res.status(201).json({
      success: true,
      message: "Account created successfully",
      token,
      user
    });

  } catch (error) {
    console.error("Registration error:", error.message);

    res.status(500).json({
      success: false,
      message: "Registration failed"
    });
  }
});

// LOGIN

app.post("/api/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    if (
      typeof email !== "string" ||
      typeof password !== "string" ||
      !email.trim() ||
      !password
    ) {
      return res.status(400).json({
        success: false,
        message: "Email and password are required"
      });
    }

    const cleanEmail = email.trim().toLowerCase();

    const user = db.prepare(
      "SELECT * FROM users WHERE email = ?"
    ).get(cleanEmail);

    if (!user) {
      return res.status(401).json({
        success: false,
        message: "Invalid email or password"
      });
    }

    const validPassword = await bcrypt.compare(
      password,
      user.password_hash
    );

    if (!validPassword) {
      return res.status(401).json({
        success: false,
        message: "Invalid email or password"
      });
    }

    const token = jwt.sign(
      { id: user.id },
      JWT_SECRET,
      { expiresIn: "1h" }
    );

    res.json({
      success: true,
      message: "Login successful",
      token,
      user: {
        id: user.id,
        username: user.username,
        email: user.email
      }
    });

  } catch (error) {
    console.error("Login error:", error.message);

    res.status(500).json({
      success: false,
      message: "Login failed"
    });
  }
});

// CURRENT USER

app.get("/api/me", authenticateToken, (req, res) => {
  const user = db.prepare(`
    SELECT id, username, email
    FROM users
    WHERE id = ?
  `).get(req.user.id);

  if (!user) {
    return res.status(404).json({
      success: false,
      message: "User not found"
    });
  }

  res.json({
    success: true,
    user
  });
});

// SCAN URL

app.post("/api/scan", authenticateToken, (req, res) => {
  try {
    const { url } = req.body;

    if (
      typeof url !== "string" ||
      !url.trim() ||
      url.length > 2048
    ) {
      return res.status(400).json({
        success: false,
        message: "Enter a valid URL"
      });
    }

    const result = analyzeUrl(url);

    if (!result) {
      return res.status(400).json({
        success: false,
        message: "Invalid website URL"
      });
    }

    db.prepare(`
      INSERT INTO scan_history
      (user_id, target, scan_status, risk_score, reasons)
      VALUES (?, ?, ?, ?, ?)
    `).run(
      req.user.id,
      result.url,
      result.status,
      result.riskScore,
      JSON.stringify(result.reasons)
    );

    res.json({
      success: true,
      message: "URL analysis completed",
      result
    });

  } catch (error) {
    console.error("Scan error:", error.message);

    res.status(500).json({
      success: false,
      message: "URL analysis failed"
    });
  }
});

// SCAN HISTORY

app.get("/api/history", authenticateToken, (req, res) => {
  try {
    const records = db.prepare(`
      SELECT id, target, scan_status, risk_score, reasons, created_at
      FROM scan_history
      WHERE user_id = ?
      ORDER BY id DESC
    `).all(req.user.id);

    const history = records.map(record => ({
      ...record,
      reasons: JSON.parse(record.reasons || "[]")
    }));

    res.json({
      success: true,
      history
    });

  } catch (error) {
    console.error("History error:", error.message);

    res.status(500).json({
      success: false,
      message: "Could not load scan history"
    });
  }
});

// START SERVER

app.listen(PORT, () => {
  console.log("--------------------------------");
  console.log("CHECK ME FIRST BACKEND");
  console.log(`Server running at http://localhost:${PORT}`);
  console.log("--------------------------------");
});
