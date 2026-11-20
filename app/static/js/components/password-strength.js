/**
 * Password strength meter.
 *
 * The rules mirror the server's rules in app/schemas/auth.py, so the user sees problems
 * while typing. The SERVER still checks everything: client-side checks are only a
 * convenience, because anyone can bypass JavaScript.
 */

export function evaluatePassword(password, username = "") {
  const rules = {
    length: password.length >= 10,
    letter: /[A-Za-z]/.test(password),
    number: /\d/.test(password),
    username: !username || !password.toLowerCase().includes(username.toLowerCase()),
  };
  let score = 0;
  if (password.length > 0) {
    score = Object.values(rules).filter(Boolean).length - 1;
    if (rules.length && password.length >= 14 && /[^A-Za-z0-9]/.test(password)) score += 1;
    score = Math.max(1, Math.min(4, score));
  }
  const valid = Object.values(rules).every(Boolean);
  return { rules, score, valid };
}

/**
 * Connect a meter (.strength element) to a password input.
 * getUsername: a function returning the current username, to check rule 4.
 */
export function attachStrengthMeter(input, getUsername = () => "") {
  const meter = document.querySelector(`[data-strength-for="${input.id}"]`);
  const update = () => {
    const { rules, score } = evaluatePassword(input.value, getUsername());
    if (!meter) return;
    meter.dataset.score = String(score);
    Object.entries(rules).forEach(([name, met]) => {
      const item = meter.querySelector(`[data-rule="${name}"]`);
      if (item) item.classList.toggle("is-met", met && input.value.length > 0);
    });
  };
  input.addEventListener("input", update);
  return update;
}
