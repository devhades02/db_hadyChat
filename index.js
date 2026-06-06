// index.js — Hady Chat API v2.0
// by devhades02 (hadyvips)

const express  = require('express');
const mongoose = require('mongoose');
const jwt      = require('jsonwebtoken');
const bcrypt   = require('bcryptjs');
const crypto   = require('crypto');
const multer   = require('multer');

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 8 * 1024 * 1024 } // 8 MB max
});

const app = express();
app.use(express.json());

// =====================================================================================
// CONFIGURACIÓN — edita aquí
// =====================================================================================
const MONGODB_URI    = process.env.MONGODB_URI    || 'mongodb+srv://hadyVip:hadydbatlas@cluster0.ph1mdzc.mongodb.net/linksDB?retryWrites=true&w=majority';
const JWT_SECRET     = process.env.JWT_SECRET     || 'HadyChat_2026_Secret_Key';
const RESEND_API_KEY = process.env.RESEND_API_KEY || 're_Avh771Dv_PAfzchhGNT8zhas5Y5f9Atki';
const EMAIL_FROM     = process.env.EMAIL_FROM     || 'onboarding@resend.dev';
const CDN_UPLOAD_URL = 'https://cdn.dix.lat/upload';
// =====================================================================================

// ── LOGGING ──────────────────────────────────────────────────────────────────────────
app.use((req, res, next) => {
  const start = Date.now();
  res.on('finish', () => {
    const ms    = Date.now() - start;
    const color = res.statusCode >= 500 ? '❌' : res.statusCode >= 400 ? '⚠️' : '✅';
    console.log(`${color} [${new Date().toISOString()}] ${req.method} ${req.originalUrl} → ${res.statusCode} (${ms}ms)`);
  });
  next();
});

// ── CORS ─────────────────────────────────────────────────────────────────────────────
app.use((req, res, next) => {
  res.header('Access-Control-Allow-Origin', '*');
  res.header('Access-Control-Allow-Headers', 'Authorization, Content-Type');
  res.header('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
  if (req.method === 'OPTIONS') return res.sendStatus(200);
  next();
});

// ── MONGODB ───────────────────────────────────────────────────────────────────────────
mongoose.connect(MONGODB_URI)
  .then(() => console.log('✅ Conectado a MongoDB Atlas'))
  .catch(err => console.error('❌ Fallo de conexión MongoDB:', err));

// ── MODELOS ───────────────────────────────────────────────────────────────────────────

const userSchema = new mongoose.Schema({
  email:        { type: String, required: true, unique: true, lowercase: true, trim: true },
  username:     { type: String, required: true, unique: true, trim: true, minlength: 3, maxlength: 30 },
  displayName:  { type: String, default: '' },
  bio:          { type: String, default: '', maxlength: 200 },
  photo:        { type: String, default: '' },
  password:     { type: String, required: true },
  verified:     { type: Boolean, default: true },
  online:       { type: Boolean, default: false },
  lastSeen:     { type: Date, default: Date.now },
  role:         { type: String, enum: ['user', 'admin'], default: 'user' },
  banned:       { type: Boolean, default: false },
  bannedReason: { type: String, default: '' },
  settings: {
    showLastSeen:      { type: Boolean, default: true },
    allowMessagesFrom: { type: String, enum: ['everyone', 'nobody'], default: 'everyone' },
    notifications:     { type: Boolean, default: true }
  },
  createdAt: { type: Date, default: Date.now }
});
userSchema.index({ username: 1 });
userSchema.index({ email: 1 });

const otpSchema = new mongoose.Schema({
  email:     { type: String, required: true, lowercase: true, trim: true },
  code:      { type: String, required: true },
  purpose:   { type: String, enum: ['register', 'logout', 'delete', 'reset'], required: true },
  expiresAt: { type: Date, required: true }
});
otpSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 }); // TTL auto cleanup

const tokenBlacklistSchema = new mongoose.Schema({
  token:     { type: String, required: true, unique: true },
  expiresAt: { type: Date, required: true }
});
tokenBlacklistSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

const chatSchema = new mongoose.Schema({
  participants: [{ type: mongoose.Schema.Types.ObjectId, ref: 'User' }],
  lastMessage: {
    content:   { type: String, default: '' },
    sender:    { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    timestamp: { type: Date }
  },
  updatedAt: { type: Date, default: Date.now }
});
chatSchema.index({ participants: 1 });
chatSchema.index({ updatedAt: -1 });

const messageSchema = new mongoose.Schema({
  chatId:    { type: mongoose.Schema.Types.ObjectId, ref: 'Chat', required: true },
  sender:    { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  content:   { type: String, required: true },
  type:      { type: String, enum: ['text', 'image', 'file'], default: 'text' },
  timestamp: { type: Date, default: Date.now },
  readBy:    [{ type: mongoose.Schema.Types.ObjectId, ref: 'User' }],
  deleted:   { type: Boolean, default: false }
});
messageSchema.index({ chatId: 1, timestamp: -1 });

const reportSchema = new mongoose.Schema({
  reporter:  { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  reported:  { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  reason:    { type: String, required: true, maxlength: 500 },
  status:    { type: String, enum: ['pending', 'reviewed', 'dismissed'], default: 'pending' },
  createdAt: { type: Date, default: Date.now }
});

const User           = mongoose.model('User',           userSchema);
const OTP            = mongoose.model('OTP',            otpSchema);
const TokenBlacklist = mongoose.model('TokenBlacklist', tokenBlacklistSchema);
const Chat           = mongoose.model('Chat',           chatSchema);
const Message        = mongoose.model('Message',        messageSchema);
const Report         = mongoose.model('Report',         reportSchema);

// ── HELPERS ───────────────────────────────────────────────────────────────────────────

/**
 * Envía email vía Resend. Lanza error si falla.
 */
async function sendEmail({ to, subject, html }) {
  const response = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      'Authorization': `Bearer ${RESEND_API_KEY}`,
      'Content-Type':  'application/json'
    },
    body: JSON.stringify({ from: EMAIL_FROM, to, subject, html })
  });
  if (!response.ok) {
    const err = await response.json().catch(() => ({}));
    throw new Error(`Resend error ${response.status}: ${err.message || response.statusText}`);
  }
  return response.json();
}

/**
 * Genera y guarda un OTP de 6 dígitos para un email + propósito.
 * Elimina OTPs anteriores del mismo tipo antes de crear uno nuevo.
 */
async function createOTP(email, purpose) {
  await OTP.deleteMany({ email: email.toLowerCase().trim(), purpose });
  const code      = crypto.randomInt(100000, 999999).toString();
  const expiresAt = new Date(Date.now() + 5 * 60 * 1000); // 5 min
  await OTP.create({ email: email.toLowerCase().trim(), code, purpose, expiresAt });
  return code;
}

/**
 * Valida un OTP. Retorna el documento si es válido. Lanza error descriptivo si no.
 */
async function validateOTP(email, code, purpose) {
  const record = await OTP.findOne({ email: email.toLowerCase().trim(), code, purpose });
  if (!record)          throw Object.assign(new Error('OTP inválido'),  { status: 400 });
  if (new Date() > record.expiresAt) {
    await OTP.deleteOne({ _id: record._id });
    throw Object.assign(new Error('OTP expirado'), { status: 400 });
  }
  return record;
}

/**
 * Sube un buffer de imagen a la CDN y retorna la URL pública.
 */
async function uploadToCDN(buffer, originalname) {
  // Construir FormData con el buffer manualmente (compatible con Node 18+)
  const { FormData, Blob } = await import('node-fetch').catch(() => globalThis);
  let fd;
  try {
    // Node 18+ tiene FormData y Blob nativos
    const blob = new Blob([buffer]);
    fd = new FormData();
    fd.append('file', blob, originalname || 'upload.jpg');
  } catch {
    // Fallback: usar form-data si está disponible
    const FormDataPkg = require('form-data');
    fd = new FormDataPkg();
    fd.append('file', buffer, { filename: originalname || 'upload.jpg' });
  }

  const response = await fetch(CDN_UPLOAD_URL, { method: 'POST', body: fd });
  if (!response.ok) throw new Error(`CDN respondió ${response.status}`);
  const data = await response.json();
  const url  = data?.data?.url || data?.url;
  if (!url) throw new Error('CDN no retornó URL');
  return url;
}

/** Objeto seguro del usuario (sin password) */
function safeUser(user) {
  const u = user.toObject ? user.toObject() : { ...user };
  delete u.password;
  return u;
}

// ── MIDDLEWARE AUTH ────────────────────────────────────────────────────────────────────
const authenticate = async (req, res, next) => {
  const authHeader = req.headers.authorization;
  if (!authHeader?.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Token no proporcionado' });
  }
  const token = authHeader.split(' ')[1];
  try {
    const decoded     = jwt.verify(token, JWT_SECRET);
    const blacklisted = await TokenBlacklist.exists({ token });
    if (blacklisted) return res.status(401).json({ error: 'Token revocado. Inicia sesión de nuevo.' });

    const user = await User.findById(decoded.id);
    if (!user)       return res.status(401).json({ error: 'Usuario no encontrado' });
    if (user.banned) return res.status(403).json({ error: `Cuenta suspendida. Motivo: ${user.bannedReason || 'no especificado'}` });

    req.user  = user;
    req.token = token;
    next();
  } catch {
    return res.status(401).json({ error: 'Token inválido o expirado' });
  }
};

/** Middleware: solo admins */
const requireAdmin = (req, res, next) => {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Acceso restringido a administradores' });
  }
  next();
};

// ══════════════════════════════════════════════════════════════════════════════════════
// ENDPOINTS — AUTENTICACIÓN
// ══════════════════════════════════════════════════════════════════════════════════════

/**
 * POST /auth/send-otp
 * Envía código OTP al email para registro.
 * Body: { email }
 */
app.post('/auth/send-otp', async (req, res, next) => {
  try {
    const { email } = req.body;
    if (!email) return res.status(400).json({ error: 'Email requerido' });

    // Verificar si el email ya está registrado
    const exists = await User.exists({ email: email.toLowerCase().trim() });
    if (exists) return res.status(409).json({ error: 'Este email ya está registrado. Usa /auth/login' });

    const code = await createOTP(email, 'register');
    await sendEmail({
      to:      email.toLowerCase().trim(),
      subject: '🔐 Tu código de verificación — Hady Chat',
      html: `
        <div style="font-family:sans-serif;max-width:480px;margin:0 auto;background:#0f0f1a;color:#e0e0e0;padding:32px;border-radius:16px;border:1px solid #00f0ff33;">
          <h2 style="color:#00f0ff;margin-bottom:8px;">Hady Chat</h2>
          <p>Tu código de verificación para registrarte es:</p>
          <div style="font-size:3rem;font-weight:bold;letter-spacing:12px;color:#00f0ff;text-align:center;padding:24px 0;">${code}</div>
          <p style="color:#888;font-size:0.85rem;">Expira en <strong>5 minutos</strong>. No lo compartas con nadie.</p>
        </div>
      `
    });

    console.log(`📨 OTP registro → ${email}`);
    res.json({ message: 'OTP enviado al email' });
  } catch (err) { next(err); }
});

/**
 * POST /auth/register
 * Registra un nuevo usuario con OTP verificado.
 * Body: { email, otp, username, password }
 */
app.post('/auth/register', async (req, res, next) => {
  try {
    const { email, otp, username, password } = req.body;
    if (!email || !otp || !username || !password)
      return res.status(400).json({ error: 'email, otp, username y password son requeridos' });
    if (password.length < 6)
      return res.status(400).json({ error: 'La contraseña debe tener mínimo 6 caracteres' });
    if (!/^[a-zA-Z0-9_.-]{3,30}$/.test(username.trim()))
      return res.status(400).json({ error: 'Username inválido (3-30 chars, solo letras, números, _ . -)' });

    const emailClean    = email.toLowerCase().trim();
    const usernameClean = username.trim().toLowerCase();

    // Validar OTP primero
    const otpRecord = await validateOTP(emailClean, otp, 'register');

    // Verificar unicidad
    if (await User.exists({ email: emailClean }))
      return res.status(409).json({ error: 'Email ya registrado' });
    if (await User.exists({ username: usernameClean }))
      return res.status(409).json({ error: 'Username ya en uso' });

    const hashedPassword = await bcrypt.hash(password, 12);
    const user = await User.create({
      email:    emailClean,
      username: usernameClean,
      password: hashedPassword,
      verified: true,
      lastSeen: new Date()
    });

    await OTP.deleteOne({ _id: otpRecord._id });
    const token = jwt.sign({ id: user._id }, JWT_SECRET, { expiresIn: '7d' });

    console.log(`🎉 Nuevo usuario: ${user.username} (${user.email})`);
    res.status(201).json({ user: safeUser(user), token });
  } catch (err) { next(err); }
});

/**
 * POST /auth/login
 * Inicia sesión con email + contraseña.
 * Body: { email, password }
 */
app.post('/auth/login', async (req, res, next) => {
  try {
    const { email, password } = req.body;
    if (!email || !password)
      return res.status(400).json({ error: 'Email y contraseña son requeridos' });

    const user = await User.findOne({ email: email.toLowerCase().trim() });
    if (!user)       return res.status(401).json({ error: 'Credenciales inválidas' });
    if (user.banned) return res.status(403).json({ error: `Cuenta suspendida: ${user.bannedReason || 'contacta al soporte'}` });

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) return res.status(401).json({ error: 'Credenciales inválidas' });

    user.online   = true;
    user.lastSeen = new Date();
    await user.save();

    const token = jwt.sign({ id: user._id }, JWT_SECRET, { expiresIn: '7d' });
    console.log(`🔑 Login: ${user.username}`);
    res.json({ user: safeUser(user), token });
  } catch (err) { next(err); }
});

/**
 * GET /auth/me
 * Devuelve el perfil del usuario autenticado.
 */
app.get('/auth/me', authenticate, (req, res) => {
  res.json({ user: safeUser(req.user) });
});

/**
 * POST /auth/send-logout-otp
 * Envía OTP para confirmar cierre de sesión.
 */
app.post('/auth/send-logout-otp', authenticate, async (req, res, next) => {
  try {
    const code = await createOTP(req.user.email, 'logout');
    await sendEmail({
      to:      req.user.email,
      subject: '🚪 Código para cerrar sesión — Hady Chat',
      html: `<p>Código para cerrar sesión: <strong style="font-size:2rem;letter-spacing:8px;">${code}</strong>. Expira en 5 min.</p>`
    });
    res.json({ message: 'OTP de cierre de sesión enviado' });
  } catch (err) { next(err); }
});

/**
 * POST /auth/logout
 * Cierra sesión invalidando el token actual.
 * Body: { otp }
 */
app.post('/auth/logout', authenticate, async (req, res, next) => {
  try {
    const { otp } = req.body;
    if (!otp) return res.status(400).json({ error: 'OTP requerido' });

    const otpRecord = await validateOTP(req.user.email, otp, 'logout');

    const decoded = jwt.decode(req.token);
    await TokenBlacklist.create({ token: req.token, expiresAt: new Date(decoded.exp * 1000) });

    req.user.online   = false;
    req.user.lastSeen = new Date();
    await req.user.save();
    await OTP.deleteOne({ _id: otpRecord._id });

    console.log(`👋 Logout: ${req.user.username}`);
    res.json({ message: 'Sesión cerrada correctamente' });
  } catch (err) { next(err); }
});

/**
 * POST /auth/send-reset-otp
 * Envía OTP para recuperar/cambiar contraseña.
 * Body: { email }
 */
app.post('/auth/send-reset-otp', async (req, res, next) => {
  try {
    const { email } = req.body;
    if (!email) return res.status(400).json({ error: 'Email requerido' });

    const user = await User.findOne({ email: email.toLowerCase().trim() });
    if (!user) return res.status(404).json({ error: 'No existe una cuenta con ese email' });

    const code = await createOTP(email, 'reset');
    await sendEmail({
      to:      email.toLowerCase().trim(),
      subject: '🔑 Restablecer contraseña — Hady Chat',
      html: `<p>Código para restablecer tu contraseña: <strong style="font-size:2rem;letter-spacing:8px;">${code}</strong>. Expira en 5 min.</p>`
    });
    res.json({ message: 'OTP de recuperación enviado' });
  } catch (err) { next(err); }
});

/**
 * POST /auth/reset-password
 * Cambia la contraseña usando OTP.
 * Body: { email, otp, newPassword }
 */
app.post('/auth/reset-password', async (req, res, next) => {
  try {
    const { email, otp, newPassword } = req.body;
    if (!email || !otp || !newPassword)
      return res.status(400).json({ error: 'email, otp y newPassword son requeridos' });
    if (newPassword.length < 6)
      return res.status(400).json({ error: 'La nueva contraseña debe tener mínimo 6 caracteres' });

    const emailClean = email.toLowerCase().trim();
    const otpRecord  = await validateOTP(emailClean, otp, 'reset');
    const user       = await User.findOne({ email: emailClean });
    if (!user) return res.status(404).json({ error: 'Usuario no encontrado' });

    user.password = await bcrypt.hash(newPassword, 12);
    await user.save();
    await OTP.deleteOne({ _id: otpRecord._id });

    console.log(`🔑 Contraseña restablecida: ${user.username}`);
    res.json({ message: 'Contraseña actualizada correctamente. Inicia sesión de nuevo.' });
  } catch (err) { next(err); }
});

/**
 * POST /auth/send-delete-otp
 * Envía OTP para eliminar cuenta.
 */
app.post('/auth/send-delete-otp', authenticate, async (req, res, next) => {
  try {
    const code = await createOTP(req.user.email, 'delete');
    await sendEmail({
      to:      req.user.email,
      subject: '⚠️ Eliminar cuenta — Hady Chat',
      html: `<p>Código para <strong>eliminar tu cuenta permanentemente</strong>: <strong style="font-size:2rem;letter-spacing:8px;">${code}</strong>. Expira en 5 min.</p>`
    });
    res.json({ message: 'OTP de eliminación enviado' });
  } catch (err) { next(err); }
});

/**
 * DELETE /auth/delete-account
 * Elimina la cuenta del usuario autenticado.
 * Body: { password, otp }
 */
app.delete('/auth/delete-account', authenticate, async (req, res, next) => {
  try {
    const { password, otp } = req.body;
    if (!password || !otp)
      return res.status(400).json({ error: 'Contraseña y OTP son requeridos' });

    const user    = await User.findById(req.user._id);
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) return res.status(401).json({ error: 'Contraseña incorrecta' });

    const otpRecord = await validateOTP(user.email, otp, 'delete');

    // Limpiar todos los datos del usuario
    const chats   = await Chat.find({ participants: user._id });
    const chatIds = chats.map(c => c._id);
    await Message.deleteMany({ chatId: { $in: chatIds } });
    await Chat.deleteMany({ _id: { $in: chatIds } });
    await OTP.deleteMany({ email: user.email });
    await TokenBlacklist.deleteMany({ token: req.token });
    await Report.deleteMany({ $or: [{ reporter: user._id }, { reported: user._id }] });
    await User.deleteOne({ _id: user._id });

    console.log(`🗑️ Cuenta eliminada: ${user.email}`);
    res.json({ message: 'Cuenta eliminada permanentemente' });
  } catch (err) { next(err); }
});

// ══════════════════════════════════════════════════════════════════════════════════════
// ENDPOINTS — USUARIO
// ══════════════════════════════════════════════════════════════════════════════════════

/**
 * GET /users/search?q=texto&limit=20
 * Busca usuarios por username o displayName.
 */
app.get('/users/search', authenticate, async (req, res, next) => {
  try {
    const q     = (req.query.q || '').trim();
    const limit = Math.min(parseInt(req.query.limit) || 20, 50);
    if (q.length < 2) return res.status(400).json({ error: 'Escribe al menos 2 caracteres' });

    const regex = new RegExp(q, 'i');
    const users = await User.find({
      $or: [{ username: regex }, { displayName: regex }],
      banned: false,
      _id:    { $ne: req.user._id }
    })
      .select('username displayName photo online lastSeen settings')
      .limit(limit);

    res.json({ users, total: users.length });
  } catch (err) { next(err); }
});

/**
 * GET /user/:username
 * Perfil público de un usuario.
 */
app.get('/user/:username', async (req, res, next) => {
  try {
    const user = await User.findOne({ username: req.params.username.toLowerCase() })
      .select('-password');
    if (!user || user.banned) return res.status(404).json({ error: 'Usuario no encontrado' });

    res.json({
      user: {
        _id:         user._id,
        username:    user.username,
        displayName: user.displayName,
        bio:         user.bio,
        photo:       user.photo,
        online:      user.online,
        lastSeen:    user.settings.showLastSeen ? user.lastSeen : null,
        role:        user.role,
        createdAt:   user.createdAt
      }
    });
  } catch (err) { next(err); }
});

/**
 * POST /user/update-profile
 * Actualiza displayName, bio, photo (URL directa).
 * Body: { displayName?, bio?, photo? }
 */
app.post('/user/update-profile', authenticate, async (req, res, next) => {
  try {
    const { displayName, bio, photo } = req.body;
    const user = req.user;

    if (displayName !== undefined) user.displayName = String(displayName).slice(0, 60);
    if (bio         !== undefined) user.bio         = String(bio).slice(0, 200);
    if (photo       !== undefined) user.photo       = String(photo);

    await user.save();
    console.log(`✏️ Perfil actualizado: ${user.username}`);
    res.json({ user: safeUser(user) });
  } catch (err) { next(err); }
});

/**
 * POST /user/update-settings
 * Actualiza preferencias de privacidad.
 * Body: { showLastSeen?, allowMessagesFrom?, notifications? }
 */
app.post('/user/update-settings', authenticate, async (req, res, next) => {
  try {
    const { showLastSeen, allowMessagesFrom, notifications } = req.body;
    const user = req.user;

    if (showLastSeen      !== undefined) user.settings.showLastSeen      = Boolean(showLastSeen);
    if (notifications     !== undefined) user.settings.notifications     = Boolean(notifications);
    if (allowMessagesFrom !== undefined) {
      if (!['everyone', 'nobody'].includes(allowMessagesFrom))
        return res.status(400).json({ error: 'allowMessagesFrom debe ser "everyone" o "nobody"' });
      user.settings.allowMessagesFrom = allowMessagesFrom;
    }

    user.markModified('settings');
    await user.save();
    res.json({ settings: user.settings });
  } catch (err) { next(err); }
});

/**
 * POST /user/change-password
 * Cambia contraseña estando autenticado.
 * Body: { currentPassword, newPassword }
 */
app.post('/user/change-password', authenticate, async (req, res, next) => {
  try {
    const { currentPassword, newPassword } = req.body;
    if (!currentPassword || !newPassword)
      return res.status(400).json({ error: 'currentPassword y newPassword requeridos' });
    if (newPassword.length < 6)
      return res.status(400).json({ error: 'La nueva contraseña debe tener mínimo 6 caracteres' });

    const user    = await User.findById(req.user._id);
    const isMatch = await bcrypt.compare(currentPassword, user.password);
    if (!isMatch) return res.status(401).json({ error: 'Contraseña actual incorrecta' });

    user.password = await bcrypt.hash(newPassword, 12);
    await user.save();
    res.json({ message: 'Contraseña actualizada. Vuelve a iniciar sesión.' });
  } catch (err) { next(err); }
});

/**
 * POST /user/upload-photo
 * Sube foto de perfil a CDN.
 * Form: file (image)
 */
app.post('/user/upload-photo', authenticate, upload.single('file'), async (req, res, next) => {
  try {
    if (!req.file) return res.status(400).json({ error: 'Archivo de imagen requerido (campo: file)' });
    if (!req.file.mimetype.startsWith('image/'))
      return res.status(400).json({ error: 'Solo se permiten imágenes' });

    const url = await uploadToCDN(req.file.buffer, req.file.originalname);
    req.user.photo = url;
    await req.user.save();

    console.log(`📷 Foto subida: ${req.user.username} → ${url}`);
    res.json({ user: safeUser(req.user), photoUrl: url });
  } catch (err) { next(err); }
});

/**
 * POST /user/report
 * Reporta a un usuario.
 * Body: { username, reason }
 */
app.post('/user/report', authenticate, async (req, res, next) => {
  try {
    const { username, reason } = req.body;
    if (!username || !reason)
      return res.status(400).json({ error: 'username y reason son requeridos' });

    const reported = await User.findOne({ username: username.toLowerCase() });
    if (!reported) return res.status(404).json({ error: 'Usuario no encontrado' });
    if (reported._id.equals(req.user._id))
      return res.status(400).json({ error: 'No puedes reportarte a ti mismo' });

    await Report.create({ reporter: req.user._id, reported: reported._id, reason });
    res.json({ message: 'Reporte enviado correctamente' });
  } catch (err) { next(err); }
});

// ══════════════════════════════════════════════════════════════════════════════════════
// ENDPOINTS — CHATS Y MENSAJES
// ══════════════════════════════════════════════════════════════════════════════════════

/**
 * POST /chats
 * Crea o recupera un chat 1:1 con otro usuario.
 * Body: { username }
 */
app.post('/chats', authenticate, async (req, res, next) => {
  try {
    const { username } = req.body;
    if (!username) return res.status(400).json({ error: 'username requerido' });

    const other = await User.findOne({ username: username.toLowerCase() });
    if (!other)        return res.status(404).json({ error: 'Usuario no encontrado' });
    if (other.banned)  return res.status(400).json({ error: 'No puedes chatear con un usuario baneado' });
    if (other._id.equals(req.user._id))
      return res.status(400).json({ error: 'No puedes chatear contigo mismo' });
    if (other.settings.allowMessagesFrom === 'nobody' && other.role !== 'admin')
      return res.status(403).json({ error: 'Este usuario no recibe mensajes' });

    const ids  = [req.user._id, other._id].map(String).sort();
    let chat   = await Chat.findOne({ participants: { $all: ids, $size: 2 } })
      .populate('participants', 'username displayName photo online lastSeen settings');

    if (!chat) {
      chat = await Chat.create({ participants: [req.user._id, other._id] });
      chat = await Chat.findById(chat._id)
        .populate('participants', 'username displayName photo online lastSeen settings');
      console.log(`💬 Nuevo chat: ${req.user.username} ↔ ${other.username}`);
    }

    res.json({ chat });
  } catch (err) { next(err); }
});

/**
 * GET /chats
 * Lista los chats del usuario autenticado.
 */
app.get('/chats', authenticate, async (req, res, next) => {
  try {
    const chats = await Chat.find({ participants: req.user._id })
      .populate('participants', 'username displayName photo online lastSeen settings')
      .populate('lastMessage.sender', 'username')
      .sort({ updatedAt: -1 });

    res.json({ chats, total: chats.length });
  } catch (err) { next(err); }
});

/**
 * DELETE /chats/:chatId
 * Elimina un chat y todos sus mensajes.
 */
app.delete('/chats/:chatId', authenticate, async (req, res, next) => {
  try {
    const chat = await Chat.findById(req.params.chatId);
    if (!chat) return res.status(404).json({ error: 'Chat no encontrado' });
    if (!chat.participants.some(p => p.equals(req.user._id)))
      return res.status(403).json({ error: 'No tienes acceso a este chat' });

    await Message.deleteMany({ chatId: chat._id });
    await Chat.deleteOne({ _id: chat._id });
    res.json({ message: 'Chat eliminado' });
  } catch (err) { next(err); }
});

/**
 * POST /chats/:chatId/messages
 * Envía un mensaje de texto al chat.
 * Body: { content, type? }
 */
app.post('/chats/:chatId/messages', authenticate, async (req, res, next) => {
  try {
    const { content, type = 'text' } = req.body;
    if (!content) return res.status(400).json({ error: 'content requerido' });

    const chat = await Chat.findById(req.params.chatId);
    if (!chat) return res.status(404).json({ error: 'Chat no encontrado' });
    if (!chat.participants.some(p => p.equals(req.user._id)))
      return res.status(403).json({ error: 'No perteneces a este chat' });

    const message = await Message.create({
      chatId:  chat._id,
      sender:  req.user._id,
      content: String(content).slice(0, 4000),
      type
    });

    chat.lastMessage = { content: message.content, sender: req.user._id, timestamp: message.timestamp };
    chat.updatedAt   = new Date();
    await chat.save();

    const populated = await message.populate('sender', 'username displayName photo');
    res.status(201).json({ message: populated });
  } catch (err) { next(err); }
});

/**
 * GET /chats/:chatId/messages?limit=50&before=ISO
 * Obtiene mensajes con paginación inversa.
 */
app.get('/chats/:chatId/messages', authenticate, async (req, res, next) => {
  try {
    const chat = await Chat.findById(req.params.chatId);
    if (!chat) return res.status(404).json({ error: 'Chat no encontrado' });
    if (!chat.participants.some(p => p.equals(req.user._id)))
      return res.status(403).json({ error: 'No perteneces a este chat' });

    const limit  = Math.min(parseInt(req.query.limit) || 50, 100);
    const before = req.query.before;
    const query  = { chatId: chat._id, deleted: false };
    if (before) query.timestamp = { $lt: new Date(before) };

    const messages = await Message.find(query)
      .sort({ timestamp: -1 })
      .limit(limit)
      .populate('sender', 'username displayName photo');

    res.json({ messages: messages.reverse(), hasMore: messages.length === limit });
  } catch (err) { next(err); }
});

/**
 * DELETE /chats/:chatId/messages/:messageId
 * Elimina (soft delete) un mensaje propio.
 */
app.delete('/chats/:chatId/messages/:messageId', authenticate, async (req, res, next) => {
  try {
    const message = await Message.findOne({
      _id:    req.params.messageId,
      chatId: req.params.chatId
    });
    if (!message) return res.status(404).json({ error: 'Mensaje no encontrado' });
    if (!message.sender.equals(req.user._id) && req.user.role !== 'admin')
      return res.status(403).json({ error: 'No puedes eliminar este mensaje' });

    message.deleted = true;
    message.content = '[Mensaje eliminado]';
    await message.save();
    res.json({ message: 'Mensaje eliminado' });
  } catch (err) { next(err); }
});

/**
 * PUT /chats/:chatId/read
 * Marca todos los mensajes del chat como leídos.
 */
app.put('/chats/:chatId/read', authenticate, async (req, res, next) => {
  try {
    const chat = await Chat.findById(req.params.chatId);
    if (!chat) return res.status(404).json({ error: 'Chat no encontrado' });
    if (!chat.participants.some(p => p.equals(req.user._id)))
      return res.status(403).json({ error: 'No perteneces a este chat' });

    const result = await Message.updateMany(
      { chatId: chat._id, readBy: { $ne: req.user._id } },
      { $addToSet: { readBy: req.user._id } }
    );
    res.json({ message: 'Mensajes marcados como leídos', updated: result.modifiedCount });
  } catch (err) { next(err); }
});

/**
 * GET /chats/:chatId/unread
 * Cuenta mensajes no leídos en un chat.
 */
app.get('/chats/:chatId/unread', authenticate, async (req, res, next) => {
  try {
    const chat = await Chat.findById(req.params.chatId);
    if (!chat) return res.status(404).json({ error: 'Chat no encontrado' });
    if (!chat.participants.some(p => p.equals(req.user._id)))
      return res.status(403).json({ error: 'No perteneces a este chat' });

    const count = await Message.countDocuments({
      chatId:  chat._id,
      sender:  { $ne: req.user._id },
      readBy:  { $ne: req.user._id },
      deleted: false
    });
    res.json({ unread: count });
  } catch (err) { next(err); }
});

/**
 * POST /chats/:chatId/messages/:messageId/upload
 * Sube una imagen como mensaje (CDN).
 * Form: file (image)
 */
app.post('/chats/:chatId/messages/:messageId/upload', authenticate, upload.single('file'), async (req, res, next) => {
  try {
    if (!req.file) return res.status(400).json({ error: 'Archivo requerido' });

    const chat = await Chat.findById(req.params.chatId);
    if (!chat || !chat.participants.some(p => p.equals(req.user._id)))
      return res.status(403).json({ error: 'Sin acceso a este chat' });

    const url     = await uploadToCDN(req.file.buffer, req.file.originalname);
    const message = await Message.create({
      chatId:  chat._id,
      sender:  req.user._id,
      content: url,
      type:    'image'
    });

    chat.lastMessage = { content: '📷 Imagen', sender: req.user._id, timestamp: message.timestamp };
    chat.updatedAt   = new Date();
    await chat.save();

    const populated = await message.populate('sender', 'username displayName photo');
    res.status(201).json({ message: populated, url });
  } catch (err) { next(err); }
});

// ══════════════════════════════════════════════════════════════════════════════════════
// ENDPOINTS — ADMIN
// ══════════════════════════════════════════════════════════════════════════════════════

/**
 * GET /admin/stats
 * Estadísticas generales de la plataforma.
 */
app.get('/admin/stats', authenticate, requireAdmin, async (req, res, next) => {
  try {
    const [totalUsers, activeUsers, totalChats, totalMessages, pendingReports, bannedUsers] = await Promise.all([
      User.countDocuments(),
      User.countDocuments({ online: true }),
      Chat.countDocuments(),
      Message.countDocuments({ deleted: false }),
      Report.countDocuments({ status: 'pending' }),
      User.countDocuments({ banned: true })
    ]);

    // Registros últimos 7 días
    const sevenDaysAgo = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000);
    const newUsers = await User.countDocuments({ createdAt: { $gte: sevenDaysAgo } });

    res.json({
      stats: {
        totalUsers, activeUsers, totalChats, totalMessages,
        pendingReports, bannedUsers, newUsersLast7Days: newUsers
      }
    });
  } catch (err) { next(err); }
});

/**
 * GET /admin/users?page=1&limit=20&search=texto
 * Lista todos los usuarios (paginado).
 */
app.get('/admin/users', authenticate, requireAdmin, async (req, res, next) => {
  try {
    const page   = Math.max(parseInt(req.query.page)  || 1, 1);
    const limit  = Math.min(parseInt(req.query.limit)  || 20, 100);
    const search = (req.query.search || '').trim();
    const skip   = (page - 1) * limit;

    const filter = search
      ? { $or: [{ username: new RegExp(search, 'i') }, { email: new RegExp(search, 'i') }] }
      : {};

    const [users, total] = await Promise.all([
      User.find(filter).select('-password').sort({ createdAt: -1 }).skip(skip).limit(limit),
      User.countDocuments(filter)
    ]);

    res.json({ users, total, page, pages: Math.ceil(total / limit) });
  } catch (err) { next(err); }
});

/**
 * PATCH /admin/users/:userId/ban
 * Banea o desbanea un usuario.
 * Body: { banned: true|false, reason? }
 */
app.patch('/admin/users/:userId/ban', authenticate, requireAdmin, async (req, res, next) => {
  try {
    const { banned, reason } = req.body;
    if (banned === undefined) return res.status(400).json({ error: 'banned (boolean) requerido' });

    const user = await User.findById(req.params.userId);
    if (!user) return res.status(404).json({ error: 'Usuario no encontrado' });
    if (user._id.equals(req.user._id))
      return res.status(400).json({ error: 'No puedes banearte a ti mismo' });
    if (user.role === 'admin')
      return res.status(403).json({ error: 'No puedes banear a otro admin' });

    user.banned       = Boolean(banned);
    user.bannedReason = banned ? (reason || 'Violación de términos') : '';
    await user.save();

    console.log(`🔨 ${banned ? 'Baneado' : 'Desbaneado'}: ${user.username} por ${req.user.username}`);
    res.json({ message: `Usuario ${banned ? 'baneado' : 'desbaneado'}`, user: safeUser(user) });
  } catch (err) { next(err); }
});

/**
 * PATCH /admin/users/:userId/role
 * Cambia el rol de un usuario (user/admin).
 * Body: { role: "user"|"admin" }
 */
app.patch('/admin/users/:userId/role', authenticate, requireAdmin, async (req, res, next) => {
  try {
    const { role } = req.body;
    if (!['user', 'admin'].includes(role))
      return res.status(400).json({ error: 'role debe ser "user" o "admin"' });

    const user = await User.findById(req.params.userId);
    if (!user) return res.status(404).json({ error: 'Usuario no encontrado' });
    if (user._id.equals(req.user._id))
      return res.status(400).json({ error: 'No puedes cambiar tu propio rol' });

    user.role = role;
    await user.save();

    console.log(`👑 Rol cambiado: ${user.username} → ${role} (por ${req.user.username})`);
    res.json({ message: `Rol actualizado a ${role}`, user: safeUser(user) });
  } catch (err) { next(err); }
});

/**
 * DELETE /admin/users/:userId
 * Elimina un usuario y todos sus datos.
 */
app.delete('/admin/users/:userId', authenticate, requireAdmin, async (req, res, next) => {
  try {
    const user = await User.findById(req.params.userId);
    if (!user) return res.status(404).json({ error: 'Usuario no encontrado' });
    if (user._id.equals(req.user._id))
      return res.status(400).json({ error: 'No puedes eliminarte a ti mismo' });
    if (user.role === 'admin')
      return res.status(403).json({ error: 'No puedes eliminar a otro admin' });

    const chats   = await Chat.find({ participants: user._id });
    const chatIds = chats.map(c => c._id);
    await Message.deleteMany({ chatId: { $in: chatIds } });
    await Chat.deleteMany({ _id: { $in: chatIds } });
    await OTP.deleteMany({ email: user.email });
    await Report.deleteMany({ $or: [{ reporter: user._id }, { reported: user._id }] });
    await User.deleteOne({ _id: user._id });

    console.log(`🗑️ Admin eliminó usuario: ${user.email}`);
    res.json({ message: 'Usuario eliminado permanentemente' });
  } catch (err) { next(err); }
});

/**
 * GET /admin/reports?status=pending
 * Lista reportes de usuarios.
 */
app.get('/admin/reports', authenticate, requireAdmin, async (req, res, next) => {
  try {
    const status = req.query.status || 'pending';
    const filter = ['pending', 'reviewed', 'dismissed'].includes(status) ? { status } : {};

    const reports = await Report.find(filter)
      .populate('reporter', 'username email')
      .populate('reported', 'username email banned')
      .sort({ createdAt: -1 })
      .limit(100);

    res.json({ reports, total: reports.length });
  } catch (err) { next(err); }
});

/**
 * PATCH /admin/reports/:reportId
 * Actualiza el estado de un reporte.
 * Body: { status: "reviewed"|"dismissed" }
 */
app.patch('/admin/reports/:reportId', authenticate, requireAdmin, async (req, res, next) => {
  try {
    const { status } = req.body;
    if (!['reviewed', 'dismissed'].includes(status))
      return res.status(400).json({ error: 'status debe ser "reviewed" o "dismissed"' });

    const report = await Report.findByIdAndUpdate(
      req.params.reportId, { status }, { new: true }
    ).populate('reporter reported', 'username');

    if (!report) return res.status(404).json({ error: 'Reporte no encontrado' });
    res.json({ report });
  } catch (err) { next(err); }
});

/**
 * GET /admin/promote-first
 * Promueve el primer usuario de la DB a admin (solo si no hay ningún admin).
 * ⚠️  Endpoint de bootstrap — úsalo una sola vez y luego deshabilítalo.
 */
app.post('/admin/promote-first', async (req, res, next) => {
  try {
    const adminCount = await User.countDocuments({ role: 'admin' });
    if (adminCount > 0)
      return res.status(403).json({ error: 'Ya existe un admin. Usa PATCH /admin/users/:id/role' });

    const { email } = req.body;
    if (!email) return res.status(400).json({ error: 'email requerido' });

    const user = await User.findOne({ email: email.toLowerCase().trim() });
    if (!user) return res.status(404).json({ error: 'Usuario no encontrado' });

    user.role = 'admin';
    await user.save();

    console.log(`👑 Primer admin creado: ${user.username}`);
    res.json({ message: `${user.username} es ahora admin`, user: safeUser(user) });
  } catch (err) { next(err); }
});

// ══════════════════════════════════════════════════════════════════════════════════════
// PÁGINA /test — PLAYGROUND CYBERPUNK
// ══════════════════════════════════════════════════════════════════════════════════════
app.get('/test', (req, res) => {
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.send(`<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Hady Chat API v2 — Playground</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Orbitron:wght@400;700;900&display=swap" rel="stylesheet">
<style>
  :root {
    --bg:      #050510;
    --surface: rgba(0,240,255,0.04);
    --border:  rgba(0,240,255,0.18);
    --cyan:    #00f0ff;
    --pink:    #ff2d6f;
    --green:   #00ff88;
    --yellow:  #ffe600;
    --text:    #c8e6ea;
    --muted:   #5a7a82;
    --mono:    'Share Tech Mono', monospace;
    --display: 'Orbitron', sans-serif;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html { scroll-behavior: smooth; }
  body {
    font-family: var(--mono);
    background: var(--bg);
    color: var(--text);
    min-height: 100vh;
    overflow-x: hidden;
  }
  /* Grid scanlines */
  body::before {
    content: '';
    position: fixed; inset: 0;
    background: repeating-linear-gradient(
      0deg,
      transparent,
      transparent 2px,
      rgba(0,240,255,0.015) 2px,
      rgba(0,240,255,0.015) 4px
    );
    pointer-events: none; z-index: 999;
  }

  /* ── HEADER ── */
  .header {
    padding: 2rem 2rem 1rem;
    border-bottom: 1px solid var(--border);
    display: flex; flex-wrap: wrap; align-items: center; gap: 1rem;
    background: linear-gradient(180deg, rgba(0,240,255,0.06) 0%, transparent 100%);
  }
  .logo {
    font-family: var(--display);
    font-size: clamp(1.2rem, 4vw, 2rem);
    font-weight: 900;
    color: var(--cyan);
    text-shadow: 0 0 20px var(--cyan), 0 0 40px rgba(0,240,255,0.4);
    letter-spacing: 3px;
  }
  .logo span { color: var(--pink); }
  .badge {
    background: var(--pink);
    color: #fff;
    font-size: 0.7rem;
    padding: 2px 8px;
    border-radius: 4px;
    font-family: var(--display);
    font-weight: 700;
    letter-spacing: 2px;
    box-shadow: 0 0 12px rgba(255,45,111,0.5);
  }

  /* ── TOKEN BAR ── */
  .token-bar {
    margin: 1rem 2rem;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 1rem 1.5rem;
    display: flex; flex-wrap: wrap; align-items: center; gap: 0.75rem;
  }
  .token-bar label { color: var(--cyan); font-size: 0.8rem; letter-spacing: 2px; }
  .token-bar input {
    flex: 1; min-width: 200px;
    background: rgba(0,0,0,0.4);
    border: 1px solid var(--border);
    border-radius: 6px;
    color: var(--green);
    font-family: var(--mono);
    font-size: 0.8rem;
    padding: 0.4rem 0.75rem;
  }
  .token-bar input:focus { outline: none; border-color: var(--cyan); box-shadow: 0 0 8px rgba(0,240,255,0.3); }

  /* ── LAYOUT ── */
  .layout {
    display: flex; min-height: calc(100vh - 160px);
  }
  .sidebar {
    width: 220px; flex-shrink: 0;
    border-right: 1px solid var(--border);
    padding: 1rem 0;
    position: sticky; top: 0; height: 100vh; overflow-y: auto;
  }
  .sidebar-group { margin-bottom: 0.5rem; }
  .sidebar-group-label {
    font-family: var(--display);
    font-size: 0.55rem;
    letter-spacing: 3px;
    color: var(--muted);
    padding: 0.5rem 1.2rem 0.25rem;
    text-transform: uppercase;
  }
  .sidebar a {
    display: block;
    color: var(--muted);
    text-decoration: none;
    font-size: 0.75rem;
    padding: 0.3rem 1.2rem;
    border-left: 2px solid transparent;
    transition: all 0.15s;
  }
  .sidebar a:hover { color: var(--cyan); border-left-color: var(--cyan); background: rgba(0,240,255,0.04); }
  .sidebar a.active { color: var(--cyan); border-left-color: var(--cyan); }

  /* ── MAIN CONTENT ── */
  .main { flex: 1; padding: 1.5rem 2rem; max-width: 900px; }

  .section-title {
    font-family: var(--display);
    font-size: 0.7rem;
    letter-spacing: 4px;
    color: var(--cyan);
    text-transform: uppercase;
    margin: 2rem 0 1rem;
    display: flex; align-items: center; gap: 0.75rem;
  }
  .section-title::after {
    content: ''; flex: 1; height: 1px;
    background: linear-gradient(90deg, var(--border), transparent);
  }

  /* ── ENDPOINT CARD ── */
  .ep {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    margin-bottom: 0.75rem;
    overflow: hidden;
    transition: border-color 0.2s;
  }
  .ep:hover { border-color: rgba(0,240,255,0.35); }
  .ep-head {
    display: flex; align-items: center; gap: 0.75rem;
    padding: 0.75rem 1rem;
    cursor: pointer;
    user-select: none;
  }
  .ep-head:hover { background: rgba(0,240,255,0.03); }
  .method {
    font-family: var(--display);
    font-size: 0.6rem;
    font-weight: 700;
    letter-spacing: 1px;
    padding: 3px 8px;
    border-radius: 4px;
    min-width: 54px;
    text-align: center;
  }
  .GET    { background: rgba(0,100,255,0.25); color: #6db3ff; border: 1px solid #1a4fa0; }
  .POST   { background: rgba(0,200,120,0.2);  color: var(--green); border: 1px solid #0a6040; }
  .PUT    { background: rgba(255,200,0,0.15); color: var(--yellow); border: 1px solid #7a6000; }
  .PATCH  { background: rgba(255,130,0,0.18); color: #ffaa44; border: 1px solid #7a4000; }
  .DELETE { background: rgba(255,45,111,0.2); color: var(--pink); border: 1px solid #7a1040; }
  .ep-path { font-size: 0.85rem; color: var(--text); flex: 1; }
  .ep-desc { font-size: 0.7rem; color: var(--muted); text-align: right; }
  .ep-lock { font-size: 0.7rem; color: var(--yellow); }
  .ep-arrow { color: var(--muted); font-size: 0.7rem; transition: transform 0.2s; }
  .ep.open .ep-arrow { transform: rotate(90deg); }

  .ep-body { display: none; padding: 1rem; border-top: 1px solid var(--border); }
  .ep.open .ep-body { display: block; }

  /* ── TABS ── */
  .tabs { display: flex; gap: 0; margin-bottom: 1rem; }
  .tab-btn {
    background: none;
    border: 1px solid var(--border);
    border-right: none;
    color: var(--muted);
    font-family: var(--mono);
    font-size: 0.72rem;
    padding: 0.4rem 1rem;
    cursor: pointer;
    transition: all 0.15s;
    letter-spacing: 1px;
  }
  .tab-btn:first-child { border-radius: 6px 0 0 6px; }
  .tab-btn:last-child  { border-radius: 0 6px 6px 0; border-right: 1px solid var(--border); }
  .tab-btn.active      { background: rgba(0,240,255,0.1); color: var(--cyan); border-color: var(--cyan); }
  .tab-panel { display: none; }
  .tab-panel.active { display: block; }

  /* ── FORM ── */
  .field { margin-bottom: 0.75rem; }
  .field label { display: block; font-size: 0.72rem; color: var(--cyan); margin-bottom: 0.3rem; letter-spacing: 1px; }
  .field input, .field select, .field textarea {
    width: 100%;
    background: rgba(0,0,0,0.45);
    border: 1px solid var(--border);
    border-radius: 6px;
    color: var(--text);
    font-family: var(--mono);
    font-size: 0.82rem;
    padding: 0.45rem 0.75rem;
  }
  .field input:focus, .field select:focus, .field textarea:focus {
    outline: none;
    border-color: var(--cyan);
    box-shadow: 0 0 10px rgba(0,240,255,0.2);
  }
  .field input[type=file] { padding: 0.3rem; }
  .field select option { background: #0a0a1a; }
  .field textarea { resize: vertical; min-height: 60px; }
  .field small { color: var(--muted); font-size: 0.68rem; display: block; margin-top: 0.2rem; }

  /* ── BUTTONS ── */
  .btn {
    font-family: var(--mono);
    font-size: 0.8rem;
    padding: 0.5rem 1.4rem;
    border-radius: 6px;
    border: none;
    cursor: pointer;
    transition: all 0.15s;
    letter-spacing: 1px;
  }
  .btn-run {
    background: var(--cyan);
    color: #000;
    font-weight: bold;
    box-shadow: 0 0 14px rgba(0,240,255,0.35);
  }
  .btn-run:hover { box-shadow: 0 0 24px rgba(0,240,255,0.6); transform: translateY(-1px); }
  .btn-danger  { background: var(--pink); color: #fff; box-shadow: 0 0 12px rgba(255,45,111,0.35); }
  .btn-outline { background: transparent; border: 1px solid var(--border); color: var(--muted); }
  .btn-outline:hover { border-color: var(--cyan); color: var(--cyan); }
  .btn-sm { padding: 0.3rem 0.8rem; font-size: 0.72rem; }

  /* ── CODE BLOCK ── */
  .code-block {
    background: #070714;
    border: 1px solid rgba(0,240,255,0.1);
    border-radius: 8px;
    padding: 1rem;
    font-size: 0.78rem;
    line-height: 1.6;
    overflow-x: auto;
    white-space: pre;
    color: #a8c8d0;
    position: relative;
  }
  .code-block .comment { color: #3a5a60; }
  .code-block .key     { color: var(--cyan); }
  .code-block .str     { color: var(--green); }
  .code-block .num     { color: var(--yellow); }
  .copy-btn {
    position: absolute; top: 0.5rem; right: 0.5rem;
    background: rgba(0,240,255,0.1); border: 1px solid var(--border);
    color: var(--cyan); font-family: var(--mono); font-size: 0.65rem;
    padding: 2px 8px; border-radius: 4px; cursor: pointer;
  }
  .copy-btn:hover { background: rgba(0,240,255,0.2); }

  /* ── RESPONSE ── */
  .response-wrap { margin-top: 0.75rem; }
  .response-header { display: flex; align-items: center; gap: 0.5rem; margin-bottom: 0.4rem; }
  .status-badge {
    font-size: 0.65rem; font-family: var(--display);
    padding: 2px 8px; border-radius: 4px; font-weight: 700;
  }
  .s2xx { background: rgba(0,255,136,0.15); color: var(--green); border: 1px solid #0a6040; }
  .s4xx { background: rgba(255,200,0,0.15); color: var(--yellow); border: 1px solid #7a6000; }
  .s5xx { background: rgba(255,45,111,0.2); color: var(--pink); border: 1px solid #7a1040; }
  .response-body {
    background: #04040e;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 1rem;
    font-size: 0.78rem;
    line-height: 1.6;
    overflow: auto;
    max-height: 280px;
    white-space: pre-wrap;
    word-break: break-all;
  }
  .loading { color: var(--cyan); font-size: 0.8rem; animation: blink 1s infinite; }
  @keyframes blink { 0%,100%{opacity:1} 50%{opacity:0.3} }

  /* ── FOOTER ── */
  .footer {
    text-align: center;
    color: var(--muted);
    font-size: 0.7rem;
    padding: 2rem;
    border-top: 1px solid var(--border);
    letter-spacing: 2px;
  }
  .footer span { color: var(--cyan); }

  /* ── MISC ── */
  .actions { display: flex; gap: 0.5rem; flex-wrap: wrap; margin-top: 0.75rem; }
  .note {
    background: rgba(255,230,0,0.07);
    border-left: 3px solid var(--yellow);
    padding: 0.5rem 0.75rem;
    font-size: 0.75rem;
    color: #c0a860;
    margin-bottom: 0.75rem;
    border-radius: 0 6px 6px 0;
  }
  .admin-note {
    background: rgba(255,45,111,0.07);
    border-left: 3px solid var(--pink);
    padding: 0.5rem 0.75rem;
    font-size: 0.75rem;
    color: #c04060;
    margin-bottom: 0.75rem;
    border-radius: 0 6px 6px 0;
  }
  @media (max-width: 700px) {
    .sidebar { display: none; }
    .main { padding: 1rem; }
    .header { padding: 1rem; }
    .token-bar { margin: 0.75rem 1rem; }
  }
</style>
</head>
<body>

<div class="header">
  <div>
    <div class="logo">HADY<span>CHAT</span> API</div>
    <div style="font-size:0.7rem;color:var(--muted);letter-spacing:2px;margin-top:4px;">PLAYGROUND // v2.0 // devhades02</div>
  </div>
  <span class="badge">ONLINE</span>
  <div style="margin-left:auto;font-size:0.7rem;color:var(--muted);" id="serverTime">⏱ --:--:--</div>
</div>

<!-- TOKEN BAR -->
<div class="token-bar">
  <label>JWT TOKEN ›</label>
  <input type="text" id="tokenInput" placeholder="Pega tu token aquí tras login/register...">
  <button class="btn btn-run btn-sm" onclick="setToken()">GUARDAR</button>
  <button class="btn btn-outline btn-sm" onclick="clearToken()">LIMPIAR</button>
  <span id="tokenStatus" style="font-size:0.7rem;color:var(--muted);">— sin token</span>
</div>

<div class="layout">
  <!-- SIDEBAR -->
  <nav class="sidebar">
    <div class="sidebar-group">
      <div class="sidebar-group-label">Auth</div>
      <a href="#sec-auth">send-otp</a>
      <a href="#sec-auth">register</a>
      <a href="#sec-auth">login</a>
      <a href="#sec-auth">me</a>
      <a href="#sec-auth">logout</a>
      <a href="#sec-auth">reset-password</a>
      <a href="#sec-auth">delete-account</a>
    </div>
    <div class="sidebar-group">
      <div class="sidebar-group-label">Usuario</div>
      <a href="#sec-user">search</a>
      <a href="#sec-user">perfil público</a>
      <a href="#sec-user">update-profile</a>
      <a href="#sec-user">update-settings</a>
      <a href="#sec-user">change-password</a>
      <a href="#sec-user">upload-photo</a>
      <a href="#sec-user">report</a>
    </div>
    <div class="sidebar-group">
      <div class="sidebar-group-label">Chats</div>
      <a href="#sec-chats">listar chats</a>
      <a href="#sec-chats">crear chat</a>
      <a href="#sec-chats">eliminar chat</a>
      <a href="#sec-chats">enviar mensaje</a>
      <a href="#sec-chats">obtener mensajes</a>
      <a href="#sec-chats">eliminar mensaje</a>
      <a href="#sec-chats">marcar leído</a>
      <a href="#sec-chats">no leídos</a>
    </div>
    <div class="sidebar-group">
      <div class="sidebar-group-label">Admin</div>
      <a href="#sec-admin">stats</a>
      <a href="#sec-admin">listar users</a>
      <a href="#sec-admin">ban/unban</a>
      <a href="#sec-admin">cambiar rol</a>
      <a href="#sec-admin">eliminar user</a>
      <a href="#sec-admin">reportes</a>
      <a href="#sec-admin">primer admin</a>
    </div>
  </nav>

  <!-- MAIN -->
  <main class="main">

    <!-- ══ AUTENTICACIÓN ══ -->
    <div class="section-title" id="sec-auth">🔐 AUTENTICACIÓN</div>

    ${ep('POST', '/auth/send-otp', 'Enviar OTP de registro', false, `
      <div class="tabs">
        <button class="tab-btn active" onclick="switchTab(this,'try')">TRY IT</button>
        <button class="tab-btn" onclick="switchTab(this,'example')">EJEMPLO</button>
      </div>
      <div class="tab-panel active" data-tab="try">
        <div class="field"><label>EMAIL</label><input type="email" id="sendOtpEmail" placeholder="usuario@gmail.com"></div>
        <div class="actions"><button class="btn btn-run" onclick="call('POST','/auth/send-otp',{email:v('sendOtpEmail')},false,'sendOtp')">ENVIAR OTP →</button></div>
      </div>
      <div class="tab-panel" data-tab="example">
        <div class="code-block"><button class="copy-btn" onclick="copyCode(this)">COPY</button><span class="comment">// Paso 1: solicitar OTP para registrarse</span>
fetch('/auth/send-otp', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ <span class="key">email</span>: <span class="str">'usuario@gmail.com'</span> })
})
.then(r => r.json())
.then(console.log);
<span class="comment">// Respuesta: { message: 'OTP enviado al email' }</span></div>
      </div>
      <div class="response-wrap" id="resp-sendOtp"></div>
    `)}

    ${ep('POST', '/auth/register', 'Registrar nuevo usuario con OTP', false, `
      <div class="tabs">
        <button class="tab-btn active" onclick="switchTab(this,'try')">TRY IT</button>
        <button class="tab-btn" onclick="switchTab(this,'example')">EJEMPLO</button>
      </div>
      <div class="tab-panel active" data-tab="try">
        <div class="field"><label>EMAIL</label><input type="email" id="regEmail" placeholder="usuario@gmail.com"></div>
        <div class="field"><label>OTP (6 dígitos del email)</label><input type="text" id="regOtp" placeholder="123456" maxlength="6"></div>
        <div class="field"><label>USERNAME (3-30 chars)</label><input type="text" id="regUsername" placeholder="devhades02"><small>Solo letras, números, _ . -</small></div>
        <div class="field"><label>PASSWORD (mín 6 chars)</label><input type="password" id="regPassword" placeholder="••••••••"></div>
        <div class="actions">
          <button class="btn btn-run" onclick="callRegister()">REGISTRAR →</button>
        </div>
      </div>
      <div class="tab-panel" data-tab="example">
        <div class="code-block"><button class="copy-btn" onclick="copyCode(this)">COPY</button><span class="comment">// Paso 2: registrarse con el OTP recibido</span>
fetch('/auth/register', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    <span class="key">email</span>:    <span class="str">'usuario@gmail.com'</span>,
    <span class="key">otp</span>:      <span class="str">'123456'</span>,
    <span class="key">username</span>: <span class="str">'devhades02'</span>,
    <span class="key">password</span>: <span class="str">'miPassword123'</span>
  })
})
.then(r => r.json())
.then(data => {
  <span class="comment">// Guarda el token para futuras requests</span>
  localStorage.setItem('token', data.token);
});</div>
      </div>
      <div class="response-wrap" id="resp-register"></div>
    `)}

    ${ep('POST', '/auth/login', 'Iniciar sesión', false, `
      <div class="tabs">
        <button class="tab-btn active" onclick="switchTab(this,'try')">TRY IT</button>
        <button class="tab-btn" onclick="switchTab(this,'example')">EJEMPLO</button>
      </div>
      <div class="tab-panel active" data-tab="try">
        <div class="field"><label>EMAIL</label><input type="email" id="loginEmail" placeholder="usuario@gmail.com"></div>
        <div class="field"><label>PASSWORD</label><input type="password" id="loginPassword" placeholder="••••••••"></div>
        <div class="actions"><button class="btn btn-run" onclick="callLogin()">LOGIN →</button></div>
      </div>
      <div class="tab-panel" data-tab="example">
        <div class="code-block"><button class="copy-btn" onclick="copyCode(this)">COPY</button>fetch('/auth/login', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    <span class="key">email</span>:    <span class="str">'usuario@gmail.com'</span>,
    <span class="key">password</span>: <span class="str">'miPassword123'</span>
  })
})
.then(r => r.json())
.then(data => {
  <span class="comment">// { user: {...}, token: 'eyJ...' }</span>
  localStorage.setItem('token', data.token);
});</div>
      </div>
      <div class="response-wrap" id="resp-login"></div>
    `)}

    ${ep('GET', '/auth/me', 'Mi perfil (requiere token)', true, `
      <div class="tabs">
        <button class="tab-btn active" onclick="switchTab(this,'try')">TRY IT</button>
        <button class="tab-btn" onclick="switchTab(this,'example')">EJEMPLO</button>
      </div>
      <div class="tab-panel active" data-tab="try">
        <p style="font-size:0.78rem;color:var(--muted);margin-bottom:0.75rem;">Usa el token guardado arriba.</p>
        <div class="actions"><button class="btn btn-run" onclick="call('GET','/auth/me',null,true,'me')">GET ME →</button></div>
      </div>
      <div class="tab-panel" data-tab="example">
        <div class="code-block"><button class="copy-btn" onclick="copyCode(this)">COPY</button>fetch('/auth/me', {
  headers: { <span class="key">Authorization</span>: <span class="str">'Bearer '</span> + token }
})
.then(r => r.json())
.then(data => console.log(data.user));</div>
      </div>
      <div class="response-wrap" id="resp-me"></div>
    `)}

    ${ep('POST', '/auth/send-logout-otp', 'Enviar OTP de cierre de sesión', true, `
      <div class="tabs">
        <button class="tab-btn active" onclick="switchTab(this,'try')">TRY IT</button>
        <button class="tab-btn" onclick="switchTab(this,'example')">EJEMPLO</button>
      </div>
      <div class="tab-panel active" data-tab="try">
        <div class="actions"><button class="btn btn-run" onclick="call('POST','/auth/send-logout-otp',{},true,'sendLogoutOtp')">ENVIAR OTP →</button></div>
      </div>
      <div class="tab-panel" data-tab="example">
        <div class="code-block"><button class="copy-btn" onclick="copyCode(this)">COPY</button>fetch('/auth/send-logout-otp', {
  method: 'POST',
  headers: { <span class="key">Authorization</span>: <span class="str">'Bearer '</span> + token }
}).then(r => r.json()).then(console.log);</div>
      </div>
      <div class="response-wrap" id="resp-sendLogoutOtp"></div>
    `)}

    ${ep('POST', '/auth/logout', 'Cerrar sesión (invalida token)', true, `
      <div class="tabs">
        <button class="tab-btn active" onclick="switchTab(this,'try')">TRY IT</button>
        <button class="tab-btn" onclick="switchTab(this,'example')">EJEMPLO</button>
      </div>
      <div class="tab-panel active" data-tab="try">
        <div class="field"><label>OTP (recibido en email)</label><input type="text" id="logoutOtp" placeholder="654321" maxlength="6"></div>
        <div class="actions"><button class="btn btn-danger" onclick="callLogout()">CERRAR SESIÓN</button></div>
      </div>
      <div class="tab-panel" data-tab="example">
        <div class="code-block"><button class="copy-btn" onclick="copyCode(this)">COPY</button>fetch('/auth/logout', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    <span class="key">Authorization</span>: <span class="str">'Bearer '</span> + token
  },
  body: JSON.stringify({ <span class="key">otp</span>: <span class="str">'654321'</span> })
}).then(r => r.json()).then(data => {
  <span class="comment">// Token revocado — borra el guardado</span>
  localStorage.removeItem('token');
});</div>
      </div>
      <div class="response-wrap" id="resp-logout"></div>
    `)}

    ${ep('POST', '/auth/send-reset-otp', 'Enviar OTP de recuperación de contraseña', false, `
      <div class="tabs">
        <button class="tab-btn active" onclick="switchTab(this,'try')">TRY IT</button>
        <button class="tab-btn" onclick="switchTab(this,'example')">EJEMPLO</button>
      </div>
      <div class="tab-panel active" data-tab="try">
        <div class="field"><label>EMAIL</label><input type="email" id="resetEmail" placeholder="usuario@gmail.com"></div>
        <div class="actions"><button class="btn btn-run" onclick="call('POST','/auth/send-reset-otp',{email:v('resetEmail')},false,'sendResetOtp')">ENVIAR OTP →</button></div>
      </div>
      <div class="tab-panel" data-tab="example">
        <div class="code-block"><button class="copy-btn" onclick="copyCode(this)">COPY</button>fetch('/auth/send-reset-otp', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ <span class="key">email</span>: <span class="str">'usuario@gmail.com'</span> })
}).then(r => r.json()).then(console.log);</div>
      </div>
      <div class="response-wrap" id="resp-sendResetOtp"></div>
    `)}

    ${ep('POST', '/auth/reset-password', 'Restablecer contraseña con OTP', false, `
      <div class="tabs">
        <button class="tab-btn active" onclick="switchTab(this,'try')">TRY IT</button>
        <button class="tab-btn" onclick="switchTab(this,'example')">EJEMPLO</button>
      </div>
      <div class="tab-panel active" data-tab="try">
        <div class="field"><label>EMAIL</label><input type="email" id="rpEmail" placeholder="usuario@gmail.com"></div>
        <div class="field"><label>OTP</label><input type="text" id="rpOtp" placeholder="123456" maxlength="6"></div>
        <div class="field"><label>NUEVA CONTRASEÑA</label><input type="password" id="rpNewPass" placeholder="••••••••"></div>
        <div class="actions"><button class="btn btn-run" onclick="call('POST','/auth/reset-password',{email:v('rpEmail'),otp:v('rpOtp'),newPassword:v('rpNewPass')},false,'resetPassword')">RESTABLECER →</button></div>
      </div>
      <div class="tab-panel" data-tab="example">
        <div class="code-block"><button class="copy-btn" onclick="copyCode(this)">COPY</button>fetch('/auth/reset-password', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    <span class="key">email</span>:       <span class="str">'usuario@gmail.com'</span>,
    <span class="key">otp</span>:         <span class="str">'123456'</span>,
    <span class="key">newPassword</span>: <span class="str">'nuevaPass123'</span>
  })
}).then(r => r.json()).then(console.log);</div>
      </div>
      <div class="response-wrap" id="resp-resetPassword"></div>
    `)}

    ${ep('POST', '/auth/send-delete-otp', 'Enviar OTP de eliminación', true, `
      <div class="tabs">
        <button class="tab-btn active" onclick="switchTab(this,'try')">TRY IT</button>
        <button class="tab-btn" onclick="switchTab(this,'example')">EJEMPLO</button>
      </div>
      <div class="tab-panel active" data-tab="try">
        <div class="actions"><button class="btn btn-danger" onclick="call('POST','/auth/send-delete-otp',{},true,'sendDeleteOtp')">ENVIAR OTP ⚠</button></div>
      </div>
      <div class="tab-panel" data-tab="example">
        <div class="code-block"><button class="copy-btn" onclick="copyCode(this)">COPY</button>fetch('/auth/send-delete-otp', {
  method: 'POST',
  headers: { <span class="key">Authorization</span>: <span class="str">'Bearer '</span> + token }
}).then(r => r.json()).then(console.log);</div>
      </div>
      <div class="response-wrap" id="resp-sendDeleteOtp"></div>
    `)}

    ${ep('DELETE', '/auth/delete-account', 'Eliminar cuenta permanentemente', true, `
      <div class="admin-note">⚠️ Esta acción es irreversible. Requiere contraseña + OTP.</div>
      <div class="tabs">
        <button class="tab-btn active" onclick="switchTab(this,'try')">TRY IT</button>
        <button class="tab-btn" onclick="switchTab(this,'example')">EJEMPLO</button>
      </div>
      <div class="tab-panel active" data-tab="try">
        <div class="field"><label>CONTRASEÑA ACTUAL</label><input type="password" id="delPass" placeholder="••••••••"></div>
        <div class="field"><label>OTP</label><input type="text" id="delOtp" placeholder="123456" maxlength="6"></div>
        <div class="actions"><button class="btn btn-danger" onclick="call('DELETE','/auth/delete-account',{password:v('delPass'),otp:v('delOtp')},true,'deleteAccount')">ELIMINAR CUENTA 🗑</button></div>
      </div>
      <div class="tab-panel" data-tab="example">
        <div class="code-block"><button class="copy-btn" onclick="copyCode(this)">COPY</button>fetch('/auth/delete-account', {
  method: 'DELETE',
  headers: {
    'Content-Type': 'application/json',
    <span class="key">Authorization</span>: <span class="str">'Bearer '</span> + token
  },
  body: JSON.stringify({ <span class="key">password</span>: <span class="str">'miPass'</span>, <span class="key">otp</span>: <span class="str">'123456'</span> })
}).then(r => r.json()).then(console.log);</div>
      </div>
      <div class="response-wrap" id="resp-deleteAccount"></div>
    `)}

    <!-- ══ USUARIO ══ -->
    <div class="section-title" id="sec-user">👤 USUARIO</div>

    ${ep('GET', '/users/search?q=texto', 'Buscar usuarios', true, `
      <div class="tabs">
        <button class="tab-btn active" onclick="switchTab(this,'try')">TRY IT</button>
        <button class="tab-btn" onclick="switchTab(this,'example')">EJEMPLO</button>
      </div>
      <div class="tab-panel active" data-tab="try">
        <div class="field"><label>BÚSQUEDA (mín 2 chars)</label><input type="text" id="searchQ" placeholder="hady"></div>
        <div class="field"><label>LÍMITE</label><input type="number" id="searchLimit" value="20" min="1" max="50"></div>
        <div class="actions"><button class="btn btn-run" onclick="call('GET','/users/search?q='+v('searchQ')+'&limit='+v('searchLimit'),null,true,'searchUsers')">BUSCAR →</button></div>
      </div>
      <div class="tab-panel" data-tab="example">
        <div class="code-block"><button class="copy-btn" onclick="copyCode(this)">COPY</button>fetch('/users/search?q=hady&limit=20', {
  headers: { <span class="key">Authorization</span>: <span class="str">'Bearer '</span> + token }
})
.then(r => r.json())
.then(data => console.log(data.users)); <span class="comment">// Array de usuarios</span></div>
      </div>
      <div class="response-wrap" id="resp-searchUsers"></div>
    `)}

    ${ep('GET', '/user/:username', 'Perfil público de usuario', false, `
      <div class="tabs">
        <button class="tab-btn active" onclick="switchTab(this,'try')">TRY IT</button>
        <button class="tab-btn" onclick="switchTab(this,'example')">EJEMPLO</button>
      </div>
      <div class="tab-panel active" data-tab="try">
        <div class="field"><label>USERNAME</label><input type="text" id="pubUsername" placeholder="devhades02"></div>
        <div class="actions"><button class="btn btn-run" onclick="call('GET','/user/'+v('pubUsername'),null,false,'getUser')">VER PERFIL →</button></div>
      </div>
      <div class="tab-panel" data-tab="example">
        <div class="code-block"><button class="copy-btn" onclick="copyCode(this)">COPY</button>fetch('/user/devhades02')
.then(r => r.json())
.then(data => console.log(data.user));</div>
      </div>
      <div class="response-wrap" id="resp-getUser"></div>
    `)}

    ${ep('POST', '/user/update-profile', 'Actualizar perfil', true, `
      <div class="tabs">
        <button class="tab-btn active" onclick="switchTab(this,'try')">TRY IT</button>
        <button class="tab-btn" onclick="switchTab(this,'example')">EJEMPLO</button>
      </div>
      <div class="tab-panel active" data-tab="try">
        <div class="field"><label>DISPLAY NAME</label><input type="text" id="upDisplayName" placeholder="Hady 🚀"></div>
        <div class="field"><label>BIO (máx 200 chars)</label><input type="text" id="upBio" placeholder="Developer | Cyberpunk lover"></div>
        <div class="field"><label>PHOTO URL (opcional)</label><input type="text" id="upPhoto" placeholder="https://cdn.dix.lat/..."></div>
        <div class="actions"><button class="btn btn-run" onclick="call('POST','/user/update-profile',{displayName:v('upDisplayName'),bio:v('upBio'),photo:v('upPhoto')},true,'updateProfile')">ACTUALIZAR →</button></div>
      </div>
      <div class="tab-panel" data-tab="example">
        <div class="code-block"><button class="copy-btn" onclick="copyCode(this)">COPY</button>fetch('/user/update-profile', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    <span class="key">Authorization</span>: <span class="str">'Bearer '</span> + token
  },
  body: JSON.stringify({
    <span class="key">displayName</span>: <span class="str">'Hady 🚀'</span>,
    <span class="key">bio</span>:         <span class="str">'Developer | Bot builder'</span>,
    <span class="key">photo</span>:       <span class="str">'https://cdn.dix.lat/foto.jpg'</span>
  })
}).then(r => r.json()).then(console.log);</div>
      </div>
      <div class="response-wrap" id="resp-updateProfile"></div>
    `)}

    ${ep('POST', '/user/update-settings', 'Actualizar privacidad', true, `
      <div class="tabs">
        <button class="tab-btn active" onclick="switchTab(this,'try')">TRY IT</button>
        <button class="tab-btn" onclick="switchTab(this,'example')">EJEMPLO</button>
      </div>
      <div class="tab-panel active" data-tab="try">
        <div class="field"><label>MOSTRAR ÚLTIMA VEZ</label>
          <select id="settShowLastSeen"><option value="true">Sí</option><option value="false">No</option></select></div>
        <div class="field"><label>RECIBIR MENSAJES DE</label>
          <select id="settAllowMessages"><option value="everyone">Todos</option><option value="nobody">Nadie</option></select></div>
        <div class="field"><label>NOTIFICACIONES</label>
          <select id="settNotifs"><option value="true">Activadas</option><option value="false">Desactivadas</option></select></div>
        <div class="actions"><button class="btn btn-run" onclick="call('POST','/user/update-settings',{showLastSeen:v('settShowLastSeen')==='true',allowMessagesFrom:v('settAllowMessages'),notifications:v('settNotifs')==='true'},true,'updateSettings')">GUARDAR →</button></div>
      </div>
      <div class="tab-panel" data-tab="example">
        <div class="code-block"><button class="copy-btn" onclick="copyCode(this)">COPY</button>fetch('/user/update-settings', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    <span class="key">Authorization</span>: <span class="str">'Bearer '</span> + token
  },
  body: JSON.stringify({
    <span class="key">showLastSeen</span>:      <span class="num">true</span>,
    <span class="key">allowMessagesFrom</span>: <span class="str">'everyone'</span>, <span class="comment">// 'everyone' | 'nobody'</span>
    <span class="key">notifications</span>:     <span class="num">true</span>
  })
}).then(r => r.json()).then(console.log);</div>
      </div>
      <div class="response-wrap" id="resp-updateSettings"></div>
    `)}

    ${ep('POST', '/user/change-password', 'Cambiar contraseña', true, `
      <div class="tabs">
        <button class="tab-btn active" onclick="switchTab(this,'try')">TRY IT</button>
        <button class="tab-btn" onclick="switchTab(this,'example')">EJEMPLO</button>
      </div>
      <div class="tab-panel active" data-tab="try">
        <div class="field"><label>CONTRASEÑA ACTUAL</label><input type="password" id="chgCurr" placeholder="••••••••"></div>
        <div class="field"><label>NUEVA CONTRASEÑA</label><input type="password" id="chgNew" placeholder="••••••••"></div>
        <div class="actions"><button class="btn btn-run" onclick="call('POST','/user/change-password',{currentPassword:v('chgCurr'),newPassword:v('chgNew')},true,'changePassword')">CAMBIAR →</button></div>
      </div>
      <div class="tab-panel" data-tab="example">
        <div class="code-block"><button class="copy-btn" onclick="copyCode(this)">COPY</button>fetch('/user/change-password', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    <span class="key">Authorization</span>: <span class="str">'Bearer '</span> + token
  },
  body: JSON.stringify({
    <span class="key">currentPassword</span>: <span class="str">'viejaPass'</span>,
    <span class="key">newPassword</span>:     <span class="str">'nuevaPass123'</span>
  })
}).then(r => r.json()).then(console.log);</div>
      </div>
      <div class="response-wrap" id="resp-changePassword"></div>
    `)}

    ${ep('POST', '/user/upload-photo', 'Subir foto de perfil (CDN)', true, `
      <div class="tabs">
        <button class="tab-btn active" onclick="switchTab(this,'try')">TRY IT</button>
        <button class="tab-btn" onclick="switchTab(this,'example')">EJEMPLO</button>
      </div>
      <div class="tab-panel active" data-tab="try">
        <div class="field"><label>IMAGEN (máx 8MB)</label><input type="file" id="photoFile" accept="image/*"></div>
        <div class="actions"><button class="btn btn-run" onclick="callUploadPhoto()">SUBIR FOTO →</button></div>
      </div>
      <div class="tab-panel" data-tab="example">
        <div class="code-block"><button class="copy-btn" onclick="copyCode(this)">COPY</button><span class="comment">// multipart/form-data — no usar Content-Type manual</span>
const formData = new FormData();
formData.append('file', fileInput.files[<span class="num">0</span>]);

fetch('/user/upload-photo', {
  method: 'POST',
  headers: { <span class="key">Authorization</span>: <span class="str">'Bearer '</span> + token },
  body: formData <span class="comment">// NO headers Content-Type aquí</span>
}).then(r => r.json()).then(data => {
  console.log(data.photoUrl); <span class="comment">// URL en CDN</span>
});</div>
      </div>
      <div class="response-wrap" id="resp-uploadPhoto"></div>
    `)}

    ${ep('POST', '/user/report', 'Reportar usuario', true, `
      <div class="tabs">
        <button class="tab-btn active" onclick="switchTab(this,'try')">TRY IT</button>
        <button class="tab-btn" onclick="switchTab(this,'example')">EJEMPLO</button>
      </div>
      <div class="tab-panel active" data-tab="try">
        <div class="field"><label>USERNAME A REPORTAR</label><input type="text" id="reportUsername" placeholder="mal_usuario"></div>
        <div class="field"><label>MOTIVO</label><textarea id="reportReason" placeholder="Describe el motivo del reporte..."></textarea></div>
        <div class="actions"><button class="btn btn-run" onclick="call('POST','/user/report',{username:v('reportUsername'),reason:v('reportReason')},true,'report')">REPORTAR →</button></div>
      </div>
      <div class="tab-panel" data-tab="example">
        <div class="code-block"><button class="copy-btn" onclick="copyCode(this)">COPY</button>fetch('/user/report', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    <span class="key">Authorization</span>: <span class="str">'Bearer '</span> + token
  },
  body: JSON.stringify({
    <span class="key">username</span>: <span class="str">'mal_usuario'</span>,
    <span class="key">reason</span>:   <span class="str">'Envía spam y contenido ofensivo'</span>
  })
}).then(r => r.json()).then(console.log);</div>
      </div>
      <div class="response-wrap" id="resp-report"></div>
    `)}

    <!-- ══ CHATS ══ -->
    <div class="section-title" id="sec-chats">💬 CHATS Y MENSAJES</div>

    ${ep('GET', '/chats', 'Listar mis chats', true, `
      <div class="tabs">
        <button class="tab-btn active" onclick="switchTab(this,'try')">TRY IT</button>
        <button class="tab-btn" onclick="switchTab(this,'example')">EJEMPLO</button>
      </div>
      <div class="tab-panel active" data-tab="try">
        <div class="actions"><button class="btn btn-run" onclick="call('GET','/chats',null,true,'getChats')">GET CHATS →</button></div>
      </div>
      <div class="tab-panel" data-tab="example">
        <div class="code-block"><button class="copy-btn" onclick="copyCode(this)">COPY</button>fetch('/chats', {
  headers: { <span class="key">Authorization</span>: <span class="str">'Bearer '</span> + token }
})
.then(r => r.json())
.then(data => {
  <span class="comment">// data.chats = array ordenado por último mensaje</span>
  data.chats.forEach(chat => {
    const other = chat.participants.find(p => p._id !== myId);
    console.log(other.username, chat.lastMessage.content);
  });
});</div>
      </div>
      <div class="response-wrap" id="resp-getChats"></div>
    `)}

    ${ep('POST', '/chats', 'Crear o recuperar chat 1:1', true, `
      <div class="tabs">
        <button class="tab-btn active" onclick="switchTab(this,'try')">TRY IT</button>
        <button class="tab-btn" onclick="switchTab(this,'example')">EJEMPLO</button>
      </div>
      <div class="tab-panel active" data-tab="try">
        <div class="field"><label>USERNAME DEL OTRO USUARIO</label><input type="text" id="chatUsername" placeholder="devhades02"></div>
        <div class="actions"><button class="btn btn-run" onclick="call('POST','/chats',{username:v('chatUsername')},true,'startChat')">INICIAR CHAT →</button></div>
      </div>
      <div class="tab-panel" data-tab="example">
        <div class="code-block"><button class="copy-btn" onclick="copyCode(this)">COPY</button><span class="comment">// Si el chat ya existe, lo retorna. Si no, lo crea.</span>
fetch('/chats', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    <span class="key">Authorization</span>: <span class="str">'Bearer '</span> + token
  },
  body: JSON.stringify({ <span class="key">username</span>: <span class="str">'devhades02'</span> })
})
.then(r => r.json())
.then(data => {
  const chatId = data.chat._id; <span class="comment">// guárdalo para enviar mensajes</span>
});</div>
      </div>
      <div class="response-wrap" id="resp-startChat"></div>
    `)}

    ${ep('DELETE', '/chats/:chatId', 'Eliminar chat', true, `
      <div class="tabs">
        <button class="tab-btn active" onclick="switchTab(this,'try')">TRY IT</button>
        <button class="tab-btn" onclick="switchTab(this,'example')">EJEMPLO</button>
      </div>
      <div class="tab-panel active" data-tab="try">
        <div class="field"><label>CHAT ID</label><input type="text" id="delChatId" placeholder="60f7b3b3b3b3b3b3b3b3b3b3"></div>
        <div class="actions"><button class="btn btn-danger" onclick="call('DELETE','/chats/'+v('delChatId'),null,true,'deleteChat')">ELIMINAR CHAT 🗑</button></div>
      </div>
      <div class="tab-panel" data-tab="example">
        <div class="code-block"><button class="copy-btn" onclick="copyCode(this)">COPY</button>fetch('/chats/' + chatId, {
  method: 'DELETE',
  headers: { <span class="key">Authorization</span>: <span class="str">'Bearer '</span> + token }
}).then(r => r.json()).then(console.log);</div>
      </div>
      <div class="response-wrap" id="resp-deleteChat"></div>
    `)}

    ${ep('POST', '/chats/:chatId/messages', 'Enviar mensaje de texto', true, `
      <div class="tabs">
        <button class="tab-btn active" onclick="switchTab(this,'try')">TRY IT</button>
        <button class="tab-btn" onclick="switchTab(this,'example')">EJEMPLO</button>
      </div>
      <div class="tab-panel active" data-tab="try">
        <div class="field"><label>CHAT ID</label><input type="text" id="msgChatId" placeholder="60f7b3b3..."></div>
        <div class="field"><label>CONTENIDO (máx 4000 chars)</label><input type="text" id="msgContent" placeholder="Hola! 👋"></div>
        <div class="actions"><button class="btn btn-run" onclick="call('POST','/chats/'+v('msgChatId')+'/messages',{content:v('msgContent')},true,'sendMsg')">ENVIAR →</button></div>
      </div>
      <div class="tab-panel" data-tab="example">
        <div class="code-block"><button class="copy-btn" onclick="copyCode(this)">COPY</button>fetch('/chats/' + chatId + '/messages', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    <span class="key">Authorization</span>: <span class="str">'Bearer '</span> + token
  },
  body: JSON.stringify({
    <span class="key">content</span>: <span class="str">'Hola! ¿Cómo estás? 👋'</span>,
    <span class="key">type</span>:    <span class="str">'text'</span> <span class="comment">// 'text' | 'image' | 'file'</span>
  })
}).then(r => r.json()).then(console.log);</div>
      </div>
      <div class="response-wrap" id="resp-sendMsg"></div>
    `)}

    ${ep('GET', '/chats/:chatId/messages', 'Obtener mensajes (paginado)', true, `
      <div class="tabs">
        <button class="tab-btn active" onclick="switchTab(this,'try')">TRY IT</button>
        <button class="tab-btn" onclick="switchTab(this,'example')">EJEMPLO</button>
      </div>
      <div class="tab-panel active" data-tab="try">
        <div class="field"><label>CHAT ID</label><input type="text" id="getMsgChatId" placeholder="60f7b3b3..."></div>
        <div class="field"><label>LÍMITE (máx 100)</label><input type="number" id="msgLimit" value="50"></div>
        <div class="field"><label>BEFORE (ISO — para cargar más antiguos)</label><input type="text" id="msgBefore" placeholder="2026-01-01T00:00:00Z"></div>
        <div class="actions"><button class="btn btn-run" onclick="callGetMessages()">GET MENSAJES →</button></div>
      </div>
      <div class="tab-panel" data-tab="example">
        <div class="code-block"><button class="copy-btn" onclick="copyCode(this)">COPY</button><span class="comment">// Cargar primeros 50 mensajes</span>
fetch('/chats/' + chatId + '/messages?limit=50', {
  headers: { <span class="key">Authorization</span>: <span class="str">'Bearer '</span> + token }
}).then(r => r.json()).then(data => {
  console.log(data.messages); <span class="comment">// Ordenados ASC</span>
  if (data.hasMore) {
    <span class="comment">// Para paginación, usa ?before=timestamp_del_primero</span>
    const oldest = data.messages[<span class="num">0</span>].timestamp;
    <span class="comment">// fetch('/chats/'+chatId+'/messages?before='+oldest)</span>
  }
});</div>
      </div>
      <div class="response-wrap" id="resp-getMsgs"></div>
    `)}

    ${ep('DELETE', '/chats/:chatId/messages/:messageId', 'Eliminar mensaje propio', true, `
      <div class="tabs">
        <button class="tab-btn active" onclick="switchTab(this,'try')">TRY IT</button>
        <button class="tab-btn" onclick="switchTab(this,'example')">EJEMPLO</button>
      </div>
      <div class="tab-panel active" data-tab="try">
        <div class="field"><label>CHAT ID</label><input type="text" id="delMsgChatId" placeholder="60f7b3b3..."></div>
        <div class="field"><label>MESSAGE ID</label><input type="text" id="delMsgId" placeholder="60f7b3b3..."></div>
        <div class="actions"><button class="btn btn-danger" onclick="call('DELETE','/chats/'+v('delMsgChatId')+'/messages/'+v('delMsgId'),null,true,'deleteMsg')">ELIMINAR 🗑</button></div>
      </div>
      <div class="tab-panel" data-tab="example">
        <div class="code-block"><button class="copy-btn" onclick="copyCode(this)">COPY</button>fetch('/chats/' + chatId + '/messages/' + messageId, {
  method: 'DELETE',
  headers: { <span class="key">Authorization</span>: <span class="str">'Bearer '</span> + token }
}).then(r => r.json()).then(console.log);
<span class="comment">// El mensaje queda como "[Mensaje eliminado]" (soft delete)</span></div>
      </div>
      <div class="response-wrap" id="resp-deleteMsg"></div>
    `)}

    ${ep('PUT', '/chats/:chatId/read', 'Marcar chat como leído', true, `
      <div class="tabs">
        <button class="tab-btn active" onclick="switchTab(this,'try')">TRY IT</button>
        <button class="tab-btn" onclick="switchTab(this,'example')">EJEMPLO</button>
      </div>
      <div class="tab-panel active" data-tab="try">
        <div class="field"><label>CHAT ID</label><input type="text" id="readChatId" placeholder="60f7b3b3..."></div>
        <div class="actions"><button class="btn btn-run" onclick="call('PUT','/chats/'+v('readChatId')+'/read',null,true,'markRead')">MARCAR LEÍDO ✓</button></div>
      </div>
      <div class="tab-panel" data-tab="example">
        <div class="code-block"><button class="copy-btn" onclick="copyCode(this)">COPY</button>fetch('/chats/' + chatId + '/read', {
  method: 'PUT',
  headers: { <span class="key">Authorization</span>: <span class="str">'Bearer '</span> + token }
}).then(r => r.json()).then(data => {
  console.log(data.updated); <span class="comment">// Nº de mensajes marcados</span>
});</div>
      </div>
      <div class="response-wrap" id="resp-markRead"></div>
    `)}

    ${ep('GET', '/chats/:chatId/unread', 'Contar mensajes no leídos', true, `
      <div class="tabs">
        <button class="tab-btn active" onclick="switchTab(this,'try')">TRY IT</button>
        <button class="tab-btn" onclick="switchTab(this,'example')">EJEMPLO</button>
      </div>
      <div class="tab-panel active" data-tab="try">
        <div class="field"><label>CHAT ID</label><input type="text" id="unreadChatId" placeholder="60f7b3b3..."></div>
        <div class="actions"><button class="btn btn-run" onclick="call('GET','/chats/'+v('unreadChatId')+'/unread',null,true,'getUnread')">CONTAR →</button></div>
      </div>
      <div class="tab-panel" data-tab="example">
        <div class="code-block"><button class="copy-btn" onclick="copyCode(this)">COPY</button>fetch('/chats/' + chatId + '/unread', {
  headers: { <span class="key">Authorization</span>: <span class="str">'Bearer '</span> + token }
}).then(r => r.json()).then(data => {
  console.log('No leídos:', data.unread);
});</div>
      </div>
      <div class="response-wrap" id="resp-getUnread"></div>
    `)}

    <!-- ══ ADMIN ══ -->
    <div class="section-title" id="sec-admin">👑 ADMIN</div>
    <div class="admin-note">⚠️ Todos los endpoints /admin requieren rol de administrador.</div>

    ${ep('GET', '/admin/stats', 'Estadísticas globales', true, `
      <div class="tabs">
        <button class="tab-btn active" onclick="switchTab(this,'try')">TRY IT</button>
        <button class="tab-btn" onclick="switchTab(this,'example')">EJEMPLO</button>
      </div>
      <div class="tab-panel active" data-tab="try">
        <div class="actions"><button class="btn btn-run" onclick="call('GET','/admin/stats',null,true,'adminStats')">GET STATS →</button></div>
      </div>
      <div class="tab-panel" data-tab="example">
        <div class="code-block"><button class="copy-btn" onclick="copyCode(this)">COPY</button>fetch('/admin/stats', {
  headers: { <span class="key">Authorization</span>: <span class="str">'Bearer '</span> + adminToken }
}).then(r => r.json()).then(data => {
  <span class="comment">// { stats: { totalUsers, activeUsers, totalChats, totalMessages, ... } }</span>
  console.log(data.stats);
});</div>
      </div>
      <div class="response-wrap" id="resp-adminStats"></div>
    `)}

    ${ep('GET', '/admin/users', 'Listar todos los usuarios (admin)', true, `
      <div class="tabs">
        <button class="tab-btn active" onclick="switchTab(this,'try')">TRY IT</button>
        <button class="tab-btn" onclick="switchTab(this,'example')">EJEMPLO</button>
      </div>
      <div class="tab-panel active" data-tab="try">
        <div class="field"><label>BÚSQUEDA (opcional)</label><input type="text" id="adminSearch" placeholder="hady"></div>
        <div class="field"><label>PÁGINA</label><input type="number" id="adminPage" value="1"></div>
        <div class="actions"><button class="btn btn-run" onclick="call('GET','/admin/users?page='+v('adminPage')+'&search='+v('adminSearch'),null,true,'adminUsers')">GET USERS →</button></div>
      </div>
      <div class="tab-panel" data-tab="example">
        <div class="code-block"><button class="copy-btn" onclick="copyCode(this)">COPY</button>fetch('/admin/users?page=1&limit=20&search=hady', {
  headers: { <span class="key">Authorization</span>: <span class="str">'Bearer '</span> + adminToken }
}).then(r => r.json()).then(data => {
  <span class="comment">// { users, total, page, pages }</span>
  console.log(data.users);
});</div>
      </div>
      <div class="response-wrap" id="resp-adminUsers"></div>
    `)}

    ${ep('PATCH', '/admin/users/:userId/ban', 'Banear / desbanear usuario', true, `
      <div class="tabs">
        <button class="tab-btn active" onclick="switchTab(this,'try')">TRY IT</button>
        <button class="tab-btn" onclick="switchTab(this,'example')">EJEMPLO</button>
      </div>
      <div class="tab-panel active" data-tab="try">
        <div class="field"><label>USER ID</label><input type="text" id="banUserId" placeholder="60f7b3b3..."></div>
        <div class="field"><label>ACCIÓN</label>
          <select id="banAction"><option value="true">Banear</option><option value="false">Desbanear</option></select></div>
        <div class="field"><label>MOTIVO (si baneas)</label><input type="text" id="banReason" placeholder="Spam, acoso, etc."></div>
        <div class="actions"><button class="btn btn-danger" onclick="call('PATCH','/admin/users/'+v('banUserId')+'/ban',{banned:v('banAction')==='true',reason:v('banReason')},true,'banUser')">EJECUTAR →</button></div>
      </div>
      <div class="tab-panel" data-tab="example">
        <div class="code-block"><button class="copy-btn" onclick="copyCode(this)">COPY</button><span class="comment">// Banear</span>
fetch('/admin/users/' + userId + '/ban', {
  method: 'PATCH',
  headers: {
    'Content-Type': 'application/json',
    <span class="key">Authorization</span>: <span class="str">'Bearer '</span> + adminToken
  },
  body: JSON.stringify({ <span class="key">banned</span>: <span class="num">true</span>, <span class="key">reason</span>: <span class="str">'Spam'</span> })
}).then(r => r.json()).then(console.log);

<span class="comment">// Desbanear</span>
fetch('/admin/users/' + userId + '/ban', {
  method: 'PATCH',
  headers: {
    'Content-Type': 'application/json',
    <span class="key">Authorization</span>: <span class="str">'Bearer '</span> + adminToken
  },
  body: JSON.stringify({ <span class="key">banned</span>: <span class="num">false</span> })
}).then(r => r.json()).then(console.log);</div>
      </div>
      <div class="response-wrap" id="resp-banUser"></div>
    `)}

    ${ep('PATCH', '/admin/users/:userId/role', 'Cambiar rol de usuario', true, `
      <div class="tabs">
        <button class="tab-btn active" onclick="switchTab(this,'try')">TRY IT</button>
        <button class="tab-btn" onclick="switchTab(this,'example')">EJEMPLO</button>
      </div>
      <div class="tab-panel active" data-tab="try">
        <div class="field"><label>USER ID</label><input type="text" id="roleUserId" placeholder="60f7b3b3..."></div>
        <div class="field"><label>NUEVO ROL</label>
          <select id="roleValue"><option value="admin">admin</option><option value="user">user</option></select></div>
        <div class="actions"><button class="btn btn-run" onclick="call('PATCH','/admin/users/'+v('roleUserId')+'/role',{role:v('roleValue')},true,'changeRole')">CAMBIAR ROL →</button></div>
      </div>
      <div class="tab-panel" data-tab="example">
        <div class="code-block"><button class="copy-btn" onclick="copyCode(this)">COPY</button>fetch('/admin/users/' + userId + '/role', {
  method: 'PATCH',
  headers: {
    'Content-Type': 'application/json',
    <span class="key">Authorization</span>: <span class="str">'Bearer '</span> + adminToken
  },
  body: JSON.stringify({ <span class="key">role</span>: <span class="str">'admin'</span> }) <span class="comment">// 'admin' | 'user'</span>
}).then(r => r.json()).then(console.log);</div>
      </div>
      <div class="response-wrap" id="resp-changeRole"></div>
    `)}

    ${ep('DELETE', '/admin/users/:userId', 'Eliminar usuario (admin)', true, `
      <div class="tabs">
        <button class="tab-btn active" onclick="switchTab(this,'try')">TRY IT</button>
        <button class="tab-btn" onclick="switchTab(this,'example')">EJEMPLO</button>
      </div>
      <div class="tab-panel active" data-tab="try">
        <div class="admin-note">⚠️ Irreversible. Borra usuario + chats + mensajes.</div>
        <div class="field"><label>USER ID</label><input type="text" id="delUserId" placeholder="60f7b3b3..."></div>
        <div class="actions"><button class="btn btn-danger" onclick="call('DELETE','/admin/users/'+v('delUserId'),null,true,'adminDelUser')">ELIMINAR USUARIO 🗑</button></div>
      </div>
      <div class="tab-panel" data-tab="example">
        <div class="code-block"><button class="copy-btn" onclick="copyCode(this)">COPY</button>fetch('/admin/users/' + userId, {
  method: 'DELETE',
  headers: { <span class="key">Authorization</span>: <span class="str">'Bearer '</span> + adminToken }
}).then(r => r.json()).then(console.log);</div>
      </div>
      <div class="response-wrap" id="resp-adminDelUser"></div>
    `)}

    ${ep('GET', '/admin/reports', 'Ver reportes de usuarios', true, `
      <div class="tabs">
        <button class="tab-btn active" onclick="switchTab(this,'try')">TRY IT</button>
        <button class="tab-btn" onclick="switchTab(this,'example')">EJEMPLO</button>
      </div>
      <div class="tab-panel active" data-tab="try">
        <div class="field"><label>ESTADO</label>
          <select id="repStatus"><option value="pending">pending</option><option value="reviewed">reviewed</option><option value="dismissed">dismissed</option></select></div>
        <div class="actions"><button class="btn btn-run" onclick="call('GET','/admin/reports?status='+v('repStatus'),null,true,'adminReports')">VER REPORTES →</button></div>
      </div>
      <div class="tab-panel" data-tab="example">
        <div class="code-block"><button class="copy-btn" onclick="copyCode(this)">COPY</button>fetch('/admin/reports?status=pending', {
  headers: { <span class="key">Authorization</span>: <span class="str">'Bearer '</span> + adminToken }
}).then(r => r.json()).then(data => {
  data.reports.forEach(r => {
    console.log(r.reporter.username, '→', r.reported.username, ':', r.reason);
  });
});</div>
      </div>
      <div class="response-wrap" id="resp-adminReports"></div>
    `)}

    ${ep('PATCH', '/admin/reports/:reportId', 'Actualizar estado de reporte', true, `
      <div class="tabs">
        <button class="tab-btn active" onclick="switchTab(this,'try')">TRY IT</button>
        <button class="tab-btn" onclick="switchTab(this,'example')">EJEMPLO</button>
      </div>
      <div class="tab-panel active" data-tab="try">
        <div class="field"><label>REPORT ID</label><input type="text" id="repId" placeholder="60f7b3b3..."></div>
        <div class="field"><label>NUEVO ESTADO</label>
          <select id="repNewStatus"><option value="reviewed">reviewed</option><option value="dismissed">dismissed</option></select></div>
        <div class="actions"><button class="btn btn-run" onclick="call('PATCH','/admin/reports/'+v('repId'),{status:v('repNewStatus')},true,'patchReport')">ACTUALIZAR →</button></div>
      </div>
      <div class="tab-panel" data-tab="example">
        <div class="code-block"><button class="copy-btn" onclick="copyCode(this)">COPY</button>fetch('/admin/reports/' + reportId, {
  method: 'PATCH',
  headers: {
    'Content-Type': 'application/json',
    <span class="key">Authorization</span>: <span class="str">'Bearer '</span> + adminToken
  },
  body: JSON.stringify({ <span class="key">status</span>: <span class="str">'reviewed'</span> })
}).then(r => r.json()).then(console.log);</div>
      </div>
      <div class="response-wrap" id="resp-patchReport"></div>
    `)}

    ${ep('POST', '/admin/promote-first', 'Bootstrap: primer admin', false, `
      <div class="note">ℹ️ Solo funciona si no hay ningún admin aún. Úsalo una sola vez.</div>
      <div class="tabs">
        <button class="tab-btn active" onclick="switchTab(this,'try')">TRY IT</button>
        <button class="tab-btn" onclick="switchTab(this,'example')">EJEMPLO</button>
      </div>
      <div class="tab-panel active" data-tab="try">
        <div class="field"><label>EMAIL DEL USUARIO A PROMOVER</label><input type="email" id="promoteEmail" placeholder="tu@email.com"></div>
        <div class="actions"><button class="btn btn-run" onclick="call('POST','/admin/promote-first',{email:v('promoteEmail')},false,'promoteFirst')">PROMOVER A ADMIN →</button></div>
      </div>
      <div class="tab-panel" data-tab="example">
        <div class="code-block"><button class="copy-btn" onclick="copyCode(this)">COPY</button><span class="comment">// Sin token — solo si no existe ningún admin</span>
fetch('/admin/promote-first', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ <span class="key">email</span>: <span class="str">'tu@email.com'</span> })
}).then(r => r.json()).then(console.log);</div>
      </div>
      <div class="response-wrap" id="resp-promoteFirst"></div>
    `)}

  </main>
</div>

<div class="footer">HADY CHAT API v2.0 // devhades02 // <span>hadyvips</span> // Lima, Perú</div>

<script>
// ── TOKEN ──
let authToken = localStorage.getItem('hadyToken') || '';
const tokenInput = document.getElementById('tokenInput');
tokenInput.value = authToken;
updateTokenStatus();

function setToken() {
  authToken = tokenInput.value.trim();
  localStorage.setItem('hadyToken', authToken);
  updateTokenStatus();
}
function clearToken() {
  authToken = '';
  localStorage.removeItem('hadyToken');
  tokenInput.value = '';
  updateTokenStatus();
}
function getToken() { return tokenInput.value.trim() || authToken; }
function updateTokenStatus() {
  const el = document.getElementById('tokenStatus');
  if (authToken) {
    try {
      const payload = JSON.parse(atob(authToken.split('.')[1]));
      const exp = new Date(payload.exp * 1000);
      el.textContent = '✓ token activo · exp: ' + exp.toLocaleString('es-PE');
      el.style.color = 'var(--green)';
    } catch {
      el.textContent = '✓ token guardado';
      el.style.color = 'var(--cyan)';
    }
  } else {
    el.textContent = '— sin token';
    el.style.color = 'var(--muted)';
  }
}

// ── HELPERS ──
function v(id) { const el = document.getElementById(id); return el ? el.value : ''; }

function showResp(id, status, data) {
  const wrap = document.getElementById('resp-' + id);
  if (!wrap) return;
  const cls = status >= 500 ? 's5xx' : status >= 400 ? 's4xx' : 's2xx';
  const label = status >= 500 ? '❌ SERVER ERROR' : status >= 400 ? '⚠️ ERROR' : '✅ OK';
  wrap.innerHTML =
    '<div class="response-header">' +
      '<span class="status-badge ' + cls + '">' + status + ' ' + label + '</span>' +
    '</div>' +
    '<div class="response-body">' + syntaxHL(JSON.stringify(data, null, 2)) + '</div>';
}

function syntaxHL(json) {
  return json
    .replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')
    .replace(/"([^"]+)":/g, '<span style="color:#00f0ff">"$1"</span>:')
    .replace(/: "([^"]*)"/g, ': <span style="color:#00ff88">"$1"</span>')
    .replace(/: (true|false|null)/g, ': <span style="color:#ffe600">$1</span>')
    .replace(/: (-?\d+\.?\d*)/g, ': <span style="color:#ffe600">$1</span>');
}

function loading(id) {
  const wrap = document.getElementById('resp-' + id);
  if (wrap) wrap.innerHTML = '<div class="loading">// fetching...</div>';
}

// ── GENERIC CALL ──
async function call(method, url, body, auth, respId) {
  loading(respId);
  const headers = {};
  if (body && method !== 'GET') headers['Content-Type'] = 'application/json';
  if (auth) headers['Authorization'] = 'Bearer ' + getToken();
  try {
    const opts = { method, headers };
    if (body && method !== 'GET') opts.body = JSON.stringify(body);
    const res  = await fetch(url, opts);
    const data = await res.json();
    showResp(respId, res.status, data);
    return data;
  } catch (err) {
    showResp(respId, 0, { error: err.message });
  }
}

// ── SPECIFIC CALLS ──
async function callRegister() {
  const data = await call('POST', '/auth/register', {
    email: v('regEmail'), otp: v('regOtp'),
    username: v('regUsername'), password: v('regPassword')
  }, false, 'register');
  if (data?.token) {
    authToken = data.token;
    localStorage.setItem('hadyToken', authToken);
    tokenInput.value = authToken;
    updateTokenStatus();
  }
}
async function callLogin() {
  const data = await call('POST', '/auth/login', {
    email: v('loginEmail'), password: v('loginPassword')
  }, false, 'login');
  if (data?.token) {
    authToken = data.token;
    localStorage.setItem('hadyToken', authToken);
    tokenInput.value = authToken;
    updateTokenStatus();
  }
}
async function callLogout() {
  const data = await call('POST', '/auth/logout', { otp: v('logoutOtp') }, true, 'logout');
  if (data && !data.error) clearToken();
}
async function callUploadPhoto() {
  loading('uploadPhoto');
  const fileInput = document.getElementById('photoFile');
  if (!fileInput?.files?.length) {
    showResp('uploadPhoto', 400, { error: 'Selecciona una imagen primero' });
    return;
  }
  const formData = new FormData();
  formData.append('file', fileInput.files[0]);
  try {
    const res  = await fetch('/user/upload-photo', {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + getToken() },
      body: formData
    });
    const data = await res.json();
    showResp('uploadPhoto', res.status, data);
  } catch (err) {
    showResp('uploadPhoto', 0, { error: err.message });
  }
}
async function callGetMessages() {
  const chatId = v('getMsgChatId');
  const limit  = v('msgLimit') || 50;
  const before = v('msgBefore');
  let url = '/chats/' + chatId + '/messages?limit=' + limit;
  if (before) url += '&before=' + encodeURIComponent(before);
  await call('GET', url, null, true, 'getMsgs');
}

// ── UI HELPERS ──
function toggleEp(header) {
  header.parentElement.classList.toggle('open');
}
function switchTab(btn, tabName) {
  const body = btn.closest('.ep-body') || btn.closest('.tab-panel')?.parentElement;
  if (!body) return;
  body.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  body.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
  btn.classList.add('active');
  const panel = body.querySelector('.tab-panel[data-tab="' + tabName + '"]');
  if (panel) panel.classList.add('active');
}
function copyCode(btn) {
  const block = btn.parentElement;
  const text  = block.innerText.replace('COPY', '').trim();
  navigator.clipboard.writeText(text).then(() => {
    btn.textContent = 'COPIED!';
    setTimeout(() => btn.textContent = 'COPY', 1500);
  });
}

// ── CLOCK ──
function updateClock() {
  document.getElementById('serverTime').textContent =
    '⏱ ' + new Date().toLocaleTimeString('es-PE', { hour12: false });
}
updateClock();
setInterval(updateClock, 1000);
</script>
</body>
</html>`);
});

// Helper para generar HTML de endpoint (usado en template)
function ep(method, path, desc, requiresAuth, bodyHtml) {
  const lockIcon = requiresAuth
    ? '<span class="ep-lock">🔒</span>'
    : '';

  return `
    <div class="ep">
      <div class="ep-head" onclick="toggleEp(this)">
        <span class="method ${method}">${method}</span>
        <span class="ep-path">${path}</span>
        ${lockIcon}
        <span class="ep-desc">${desc}</span>
        <span class="ep-arrow">▶</span>
      </div>
      <div class="ep-body">
        ${bodyHtml}
      </div>
    </div>
  `;
}

// ── ROOT ──
app.get('/', (req, res) => {
  res.json({
    name: 'Hady Chat API',
    version: '2.0.0',
    author: 'devhades02 (hadyvips)',
    docs: '/test',
    endpoints: {
      auth: [
        'POST /auth/send-otp',
        'POST /auth/register',
        'POST /auth/login',
        'GET /auth/me',
        'POST /auth/send-logout-otp',
        'POST /auth/logout',
        'POST /auth/send-reset-otp',
        'POST /auth/reset-password',
        'POST /auth/send-delete-otp',
        'DELETE /auth/delete-account'
      ],

      user: [
        'GET /users/search',
        'GET /user/:username',
        'POST /user/update-profile',
        'POST /user/update-settings',
        'POST /user/change-password',
        'POST /user/upload-photo',
        'POST /user/report'
      ],

      chats: [
        'GET /chats',
        'POST /chats',
        'DELETE /chats/:id',
        'POST /chats/:id/messages',
        'GET /chats/:id/messages',
        'DELETE /chats/:id/messages/:msgId',
        'PUT /chats/:id/read',
        'GET /chats/:id/unread'
      ],

      admin: [
        'GET /admin/stats',
        'GET /admin/users',
        'PATCH /admin/users/:id/ban',
        'PATCH /admin/users/:id/role',
        'DELETE /admin/users/:id',
        'GET /admin/reports',
        'PATCH /admin/reports/:id',
        'POST /admin/promote-first'
      ]
    }
  });
});

// ── ERROR HANDLER ──
app.use((err, req, res, next) => {
  console.error('❌ Error global:', err.stack || err.message);

  const status = err.status || 500;
  const message = err.message || 'Error interno del servidor';

  res.status(status).json({
    error: message
  });
});

// ── INICIO ──
if (
  process.env.NODE_ENV !== 'production' ||
  !process.env.VERCEL
) {
  const PORT = process.env.PORT || 3000;

  app.listen(PORT, () => {
    console.log(
      `🚀 Hady Chat API v2.0 → http://localhost:${PORT}`
    );

    console.log(
      `📖 Docs / playground → http://localhost:${PORT}/test`
    );
  });
}

module.exports = app;