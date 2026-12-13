
import Database from "better-sqlite3";
import path from "path";
import { fileURLToPath } from "url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const db = new Database(
  path.join(__dirname, "checkmefirst.db")
);

db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS scan_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    target TEXT NOT NULL,
    scan_status TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
  );
`);

// Add new columns to existing databases if needed.
const columns = db.prepare(
  "PRAGMA table_info(scan_history)"
).all();

if (!columns.some(column => column.name === "risk_score")) {
  db.exec(
    "ALTER TABLE scan_history ADD COLUMN risk_score INTEGER DEFAULT 0"
  );
}

if (!columns.some(column => column.name === "reasons")) {
  db.exec(
    "ALTER TABLE scan_history ADD COLUMN reasons TEXT DEFAULT '[]'"
  );
}

console.log("CHECK ME FIRST DATABASE CONNECTED");

export default db;
