const path = require("path");
const initSqlJs = require("sql.js");
const bcrypt = require("bcryptjs");

const SEED_USER_EMAIL = "student@example.com";
const SEED_USER_PASSWORD = "Passw0rd!"; // demo-only seed password, hashed below before storage

let dbPromise = null;

async function getDb() {
  if (dbPromise) return dbPromise;

  dbPromise = (async () => {
    const wasmPath = path.join(path.dirname(require.resolve("sql.js")), "sql-wasm.wasm");
    const SQL = await initSqlJs({ locateFile: () => wasmPath });
    const db = new SQL.Database();

    db.run(`
      CREATE TABLE users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL
      );
    `);

    const passwordHash = bcrypt.hashSync(SEED_USER_PASSWORD, 10);
    // Parameterized insert: user-controlled values are bound as parameters,
    // never concatenated into the SQL string.
    db.run("INSERT INTO users (email, password_hash) VALUES (?, ?)", [
      SEED_USER_EMAIL,
      passwordHash,
    ]);

    return db;
  })();

  return dbPromise;
}

// Looks up a user by email using a parameterized query. Because the email
// value is bound as a placeholder parameter (never string-concatenated into
// the SQL text), input like "' OR '1'='1' --" is treated as a literal email
// string to match, not as executable SQL.
async function findUserByEmail(email) {
  const db = await getDb();
  const stmt = db.prepare("SELECT id, email, password_hash FROM users WHERE email = ?");
  stmt.bind([email]);
  let user = null;
  if (stmt.step()) {
    user = stmt.getAsObject();
  }
  stmt.free();
  return user;
}

module.exports = { getDb, findUserByEmail };
