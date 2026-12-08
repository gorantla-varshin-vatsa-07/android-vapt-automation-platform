// Cloud mode sign-in. The Firebase JS SDK signs the user in and returns a short-lived ID token;
// the server verifies it and sets an HttpOnly session cookie. Credentials never touch our server
// except as Firebase-issued tokens, and nothing here is trusted by the backend without verification.
// The Firebase web config (apiKey, authDomain, projectId) is public by design, not a secret.
import { initializeApp } from "https://www.gstatic.com/firebasejs/13.0.0/firebase-app.js";
import {
  getAuth, signInWithEmailAndPassword, signInWithPopup, GoogleAuthProvider, signOut, inMemoryPersistence,
  setPersistence,
} from "https://www.gstatic.com/firebasejs/13.0.0/firebase-auth.js";

const config = JSON.parse(document.getElementById("firebase-config").textContent);
const auth = getAuth(initializeApp(config));
const errorBox = document.getElementById("auth-error");

function showError(message) {
  errorBox.textContent = message;
  errorBox.hidden = false;
}

function safeNext(value) {
  return value && value.startsWith("/") && !value.startsWith("//") ? value : "/";
}

async function startSession(credential, next) {
  const idToken = await credential.user.getIdToken(true);
  const response = await fetch("/auth/session", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "same-origin",
    body: JSON.stringify({ idToken }),
  });
  // The server session is authoritative; drop the client-side Firebase session.
  await signOut(auth);
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(body.detail || "Sign-in was refused.");
  }
  window.location.assign(safeNext(next));
}

await setPersistence(auth, inMemoryPersistence);

const form = document.getElementById("password-form");
if (form) {
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    errorBox.hidden = true;
    const data = new FormData(form);
    try {
      const credential = await signInWithEmailAndPassword(auth, data.get("email"), data.get("password"));
      await startSession(credential, form.dataset.next);
    } catch (err) {
      showError(err && err.code ? "Sign-in failed. Check your e-mail and password." : String(err.message || err));
    }
  });
}

const google = document.getElementById("google-signin");
if (google) {
  google.addEventListener("click", async () => {
    errorBox.hidden = true;
    try {
      const credential = await signInWithPopup(auth, new GoogleAuthProvider());
      await startSession(credential, google.dataset.next);
    } catch (err) {
      showError(err && err.code ? "Google sign-in failed." : String(err.message || err));
    }
  });
}
