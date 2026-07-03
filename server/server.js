const path = require("path");
const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");

const { findUserByEmail } = require("./db");

const app = express();
const PORT = process.env.PORT || 3000;

// Security headers, including a Content-Security-Policy that blocks inline
// scripts. This is defense-in-depth against XSS even if a malicious string
// somehow made it into a rendered page.
app.use(helmet());

app.use(express.json());
app.use(express.static(path.join(__dirname, "..", "public")));

// Throttle login attempts per IP to slow down brute-force / credential
// stuffing attacks against the authentication endpoint.
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: { success: false, message: "Too many login attempts. Please try again later." },
});

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function validateCredentials(email, password) {
  if (typeof email !== "string" || typeof password !== "string") {
    return "Email and password are required.";
  }
  if (email.trim().length === 0 || password.length === 0) {
    return "Email and password cannot be empty.";
  }
  if (!EMAIL_REGEX.test(email)) {
    return "Please enter a valid email address.";
  }
  if (password.length < 8) {
    return "Password must be at least 8 characters long.";
  }
  return null;
}

app.post("/api/login", loginLimiter, async (req, res) => {
  const { email, password } = req.body || {};

  // Server-side validation: the client-side checks in script.js can always be
  // bypassed (disabled JS, direct API calls), so every rule is re-enforced here.
  const validationError = validateCredentials(email, password);
  if (validationError) {
    return res.status(400).json({ success: false, message: validationError });
  }

  try {
    const user = await findUserByEmail(email);

    // Same generic message whether the email doesn't exist or the password is
    // wrong, so the endpoint can't be used to enumerate registered accounts.
    const genericFailure = { success: false, message: "Invalid email or password." };

    if (!user) {
      return res.status(401).json(genericFailure);
    }

    const passwordMatches = bcrypt.compareSync(password, user.password_hash);
    if (!passwordMatches) {
      return res.status(401).json(genericFailure);
    }

    return res.status(200).json({ success: true, message: "Login successful." });
  } catch (err) {
    return res.status(500).json({ success: false, message: "Internal server error." });
  }
});

app.listen(PORT, () => {
  console.log(`Secure login demo running at http://localhost:${PORT}`);
});
