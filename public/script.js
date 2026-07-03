const form = document.getElementById("login-form");
const emailInput = document.getElementById("email");
const passwordInput = document.getElementById("password");
const emailError = document.getElementById("email-error");
const passwordError = document.getElementById("password-error");
const formStatus = document.getElementById("form-status");

// Client-side validation is a UX convenience only -- it can be bypassed by
// disabling JS or calling the API directly, so the server re-checks
// everything in server/server.js. Never trust this layer for security.
function validateForm(email, password) {
  let isValid = true;
  emailError.textContent = "";
  passwordError.textContent = "";
  emailInput.classList.remove("invalid");
  passwordInput.classList.remove("invalid");

  if (email.trim().length === 0) {
    emailError.textContent = "Email is required.";
    emailInput.classList.add("invalid");
    isValid = false;
  } else if (!email.includes("@")) {
    emailError.textContent = "Email must contain an '@' symbol.";
    emailInput.classList.add("invalid");
    isValid = false;
  }

  if (password.length === 0) {
    passwordError.textContent = "Password is required.";
    passwordInput.classList.add("invalid");
    isValid = false;
  } else if (password.length < 8) {
    passwordError.textContent = "Password must be at least 8 characters long.";
    passwordInput.classList.add("invalid");
    isValid = false;
  }

  return isValid;
}

function setStatus(message, kind) {
  // textContent (not innerHTML) so any characters returned from the server
  // are always rendered as plain text, never parsed as HTML/script.
  formStatus.textContent = message;
  formStatus.className = `status ${kind}`;
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  setStatus("", "");

  const email = emailInput.value;
  const password = passwordInput.value;

  if (!validateForm(email, password)) {
    return;
  }

  try {
    const response = await fetch("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password }),
    });
    const data = await response.json();
    setStatus(data.message, data.success ? "success" : "failure");
  } catch (err) {
    setStatus("Unable to reach the server. Please try again.", "failure");
  }
});
