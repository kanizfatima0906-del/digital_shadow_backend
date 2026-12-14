export function validateRegistration(body = {}) {
  const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  const name = typeof body.name === 'string' ? body.name.trim() : '';
  const email = typeof body.email === 'string' ? body.email.trim() : '';
  const password = typeof body.password === 'string' ? body.password : '';

  if (name.length < 2) return { valid: false, message: 'Enter your full name' };
  if (!emailPattern.test(email)) return { valid: false, message: 'Enter a valid email address' };
  if (password.length < 8) return { valid: false, message: 'Password must be at least 8 characters' };
  if (!/[a-z]/i.test(password) || !/\d/.test(password)) {
    return { valid: false, message: 'Password must include a letter and a number' };
  }
  return { valid: true };
}
