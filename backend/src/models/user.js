const crypto = require('crypto');
const mongoose = require('mongoose');

const UserSchema = new mongoose.Schema({
  username: {
    type: String,
    required: true,
    unique: true,
    trim: true
  },
  email: {
    type: String,
    required: true,
    unique: true,
    lowercase: true,
    trim: true
  },
  password_hash: {
    type: String,
    required: true
  },
  role: {
    type: String,
    enum: ['admin', 'analyst'],
    default: 'analyst'
  },
  last_login: {
    type: Date,
    default: null
  }
}, { timestamps: true });

UserSchema.methods.setPassword = function(plainPassword) {
  if (typeof plainPassword !== 'string' || plainPassword.length < 8) {
    throw new Error('Password must be at least 8 characters');
  }
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(plainPassword, salt, 64).toString('hex');
  this.password_hash = `${salt}:${derived}`;
};

UserSchema.methods.verifyPassword = function(plainPassword) {
  if (typeof plainPassword !== 'string' || !this.password_hash) {
    return false;
  }
  const parts = this.password_hash.split(':');
  if (parts.length !== 2) {
    return false;
  }
  const [salt, storedHex] = parts;
  const derived = crypto.scryptSync(plainPassword, salt, 64);
  const storedBuf = Buffer.from(storedHex, 'hex');
  if (derived.length !== storedBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(derived, storedBuf);
};

/**
 * Seed a default administrator account on first server startup if no users exist.
 * Credentials are read from ADMIN_EMAIL / ADMIN_PASSWORD or development defaults.
 */
UserSchema.statics.ensureDefaultAdmin = async function() {
  const existingCount = await this.countDocuments({});
  if (existingCount > 0) {
    return null;
  }
  const email = (process.env.ADMIN_EMAIL || 'admin@cloudids.local').toLowerCase().trim();
  const username = process.env.ADMIN_USERNAME || 'admin';
  const password = process.env.ADMIN_PASSWORD || 'Admin@12345';

  const admin = new this({
    username,
    email,
    role: 'admin'
  });
  admin.setPassword(password);
  await admin.save();
  console.log(`[Auth] Seeded initial admin user (${email})`);
  return admin;
};

module.exports = mongoose.model('User', UserSchema);
