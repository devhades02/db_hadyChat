// index.js
require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const multer = require('multer'); // Para manejar subida de archivos
const upload = multer({ storage: multer.memoryStorage() }); // Guardamos en memoria

const app = express();
app.use(express.json());

// ==================== LOGGING MIDDLEWARE ====================
app.use((req, res, next) => {
  const start = Date.now();
  res.on('finish', () => {
    console.log(`[${new Date().toISOString()}] ${req.method} ${req.originalUrl} → ${res.statusCode} (${Date.now() - start}ms)`);
  });
  next();
});

// CORS
app.use((req, res, next) => {
  res.header('Access-Control-Allow-Origin', '*');
  res.header('Access-Control-Allow-Headers', 'Authorization, Content-Type');
  res.header('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
  if (req.method === 'OPTIONS') return res.sendStatus(200);
  next();
});

// ==================== CONEXIÓN MONGODB ====================
mongoose.connect(process.env.MONGODB_URI)
  .then(() => console.log('✅ Conectado a MongoDB Atlas'))
  .catch(err => console.error('❌ Error de conexión:', err));

// ==================== MODELOS ====================

const userSchema = new mongoose.Schema({
  email:        { type: String, required: true, unique: true, lowercase: true, trim: true },
  username:     { type: String, required: true, unique: true, trim: true, minlength: 3, maxlength: 30 },
  displayName:  { type: String, default: '' },
  bio:          { type: String, default: '' },
  photo:        { type: String, default: '' },
  password:     { type: String, required: true },
  verified:     { type: Boolean, default: true },
  online:       { type: Boolean, default: false },
  lastSeen:     { type: Date, default: Date.now },
  role:         { type: String, enum: ['user', 'admin'], default: 'user' },
  banned:       { type: Boolean, default: false },
  settings: {
    showLastSeen:      { type: Boolean, default: true },
    allowMessagesFrom: { type: String, enum: ['everyone', 'nobody'], default: 'everyone' }
  },
  createdAt: { type: Date, default: Date.now }
});

const otpSchema = new mongoose.Schema({
  email:     { type: String, required: true, lowercase: true, trim: true },
  code:      { type: String, required: true },
  purpose:   { type: String, enum: ['register', 'logout', 'delete'], required: true },
  expiresAt: { type: Date, required: true }
});

const tokenBlacklistSchema = new mongoose.Schema({
  token:     { type: String, required: true, unique: true },
  expiresAt: { type: Date, required: true }
});

// Modelos para chats y mensajes
const chatSchema = new mongoose.Schema({
  participants: [{ type: mongoose.Schema.Types.ObjectId, ref: 'User' }],
  lastMessage: {
    content: String,
    sender: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    timestamp: Date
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
  readBy:    [{ type: mongoose.Schema.Types.ObjectId, ref: 'User' }]
});
messageSchema.index({ chatId: 1, timestamp: -1 });

const User           = mongoose.model('User', userSchema);
const OTP            = mongoose.model('OTP', otpSchema);
const TokenBlacklist = mongoose.model('TokenBlacklist', tokenBlacklistSchema);
const Chat           = mongoose.model('Chat', chatSchema);
const Message        = mongoose.model('Message', messageSchema);
const Session        = mongoose.model('Session', new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  token: { type: String, required: true },
  deviceInfo: String,
  expiresAt: { type: Date, required: true }
}));

// ==================== MIDDLEWARE AUTENTICACIÓN ====================
const authenticate = async (req, res, next) => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    console.warn('⚠️ Token no proporcionado');
    return res.status(401).json({ error: 'Token no proporcionado' });
  }
  const token = authHeader.split(' ')[1];
  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    const isBlacklisted = await TokenBlacklist.exists({ token });
    if (isBlacklisted) {
      console.warn('⚠️ Intento de uso de token revocado');
      return res.status(401).json({ error: 'Token revocado. Inicia sesión de nuevo.' });
    }
    const user = await User.findById(decoded.id).select('-password');
    if (!user) throw new Error();
    if (user.banned) return res.status(403).json({ error: 'Usuario baneado' });
    req.user = user;
    next();
  } catch {
    console.warn('⚠️ Token inválido o expirado');
    return res.status(401).json({ error: 'Token inválido o expirado' });
  }
};

// ==================== ENDPOINTS DE AUTENTICACIÓN ====================

// POST /auth/send-otp
app.post('/auth/send-otp', async (req, res, next) => {
  try {
    const { email } = req.body;
    if (!email) return res.status(400).json({ error: 'Email requerido' });
    const emailClean = email.toLowerCase().trim();
    await OTP.deleteMany({ email: emailClean, purpose: 'register' });

    const code = crypto.randomInt(100000, 999999).toString();
    const expiresAt = new Date(Date.now() + 5 * 60 * 1000);
    await OTP.create({ email: emailClean, code, purpose: 'register', expiresAt });

    const response = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${process.env.RESEND_API_KEY}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        from: process.env.EMAIL_FROM,
        to: emailClean,
        subject: 'Código OTP de registro - Hady Chat',
        html: `<p>Tu código de verificación para registro es: <strong>${code}</strong></p><p>Expira en 5 minutos.</p>`
      })
    });
    if (!response.ok) {
      const errorData = await response.json();
      throw new Error(`Error al enviar email: ${errorData.message || response.statusText}`);
    }
    console.log(`✅ OTP de registro enviado a ${emailClean}`);
    res.json({ message: 'OTP enviado correctamente' });
  } catch (err) {
    console.error('❌ Error en send-otp:', err.message);
    next(err);
  }
});

// POST /auth/register
app.post('/auth/register', async (req, res, next) => {
  try {
    const { email, otp, username, password } = req.body;
    if (!email || !otp || !username || !password) {
      return res.status(400).json({ error: 'Todos los campos son requeridos' });
    }
    if (password.length < 6) {
      return res.status(400).json({ error: 'La contraseña debe tener al menos 6 caracteres' });
    }
    const emailClean = email.toLowerCase().trim();
    const usernameClean = username.trim();

    const otpRecord = await OTP.findOne({ email: emailClean, code: otp, purpose: 'register' });
    if (!otpRecord) return res.status(400).json({ error: 'OTP inválido' });
    if (new Date() > otpRecord.expiresAt) {
      await OTP.deleteOne({ _id: otpRecord._id });
      return res.status(400).json({ error: 'OTP expirado' });
    }
    const existingEmail = await User.findOne({ email: emailClean });
    if (existingEmail) return res.status(409).json({ error: 'El email ya está registrado' });
    const existingUsername = await User.findOne({ username: usernameClean });
    if (existingUsername) return res.status(409).json({ error: 'El nombre de usuario ya está en uso' });

    const hashedPassword = await bcrypt.hash(password, 12);
    const user = await User.create({
      email: emailClean,
      username: usernameClean,
      password: hashedPassword,
      verified: true,
      lastSeen: new Date()
    });

    await OTP.deleteOne({ _id: otpRecord._id });
    const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET, { expiresIn: '7d' });
    console.log(`✅ Nuevo usuario registrado: ${user.username} (${user.email})`);

    res.status(201).json({
      user: {
        _id: user._id,
        email: user.email,
        username: user.username,
        displayName: user.displayName,
        bio: user.bio,
        photo: user.photo,
        verified: user.verified,
        online: user.online,
        lastSeen: user.lastSeen,
        role: user.role,
        banned: user.banned,
        settings: user.settings,
        createdAt: user.createdAt
      },
      token
    });
  } catch (err) {
    console.error('❌ Error en register:', err.message);
    next(err);
  }
});

// POST /auth/login
app.post('/auth/login', async (req, res, next) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ error: 'Email y contraseña son requeridos' });

    const user = await User.findOne({ email: email.toLowerCase().trim() });
    if (!user) return res.status(401).json({ error: 'Credenciales inválidas' });
    if (user.banned) return res.status(403).json({ error: 'Cuenta suspendida' });

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) return res.status(401).json({ error: 'Credenciales inválidas' });

    user.lastSeen = new Date();
    await user.save();
    const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET, { expiresIn: '7d' });
    console.log(`🔑 Login exitoso: ${user.username} (${user.email})`);

    res.json({
      user: {
        _id: user._id,
        email: user.email,
        username: user.username,
        displayName: user.displayName,
        bio: user.bio,
        photo: user.photo,
        verified: user.verified,
        online: user.online,
        lastSeen: user.lastSeen,
        role: user.role,
        banned: user.banned,
        settings: user.settings,
        createdAt: user.createdAt
      },
      token
    });
  } catch (err) {
    console.error('❌ Error en login:', err.message);
    next(err);
  }
});

// GET /auth/me
app.get('/auth/me', authenticate, (req, res) => {
  console.log(`👤 Perfil solicitado por ${req.user.username}`);
  res.json({ user: req.user });
});

// POST /user/update-profile
app.post('/user/update-profile', authenticate, async (req, res, next) => {
  try {
    const { displayName, bio, photo } = req.body;
    const user = req.user;
    if (displayName !== undefined) user.displayName = displayName;
    if (bio !== undefined) user.bio = bio;
    if (photo !== undefined) user.photo = photo;

    await user.save();
    console.log(`✏️ Perfil actualizado: ${user.username}`);
    res.json({ user });
  } catch (err) {
    console.error('❌ Error en update-profile:', err.message);
    next(err);
  }
});

// GET /user/:username
app.get('/user/:username', async (req, res, next) => {
  try {
    const user = await User.findOne({ username: req.params.username }).select('-password');
    if (!user) return res.status(404).json({ error: 'Usuario no encontrado' });
    if (user.banned) return res.status(404).json({ error: 'Usuario no disponible' });

    res.json({
      user: {
        username: user.username,
        displayName: user.displayName,
        bio: user.bio,
        photo: user.photo,
        online: user.online,
        lastSeen: user.settings.showLastSeen ? user.lastSeen : undefined
      }
    });
  } catch (err) {
    console.error('❌ Error en perfil público:', err.message);
    next(err);
  }
});

// ==================== SUBIDA DE FOTO DE PERFIL ====================
app.post('/user/upload-photo', authenticate, upload.single('file'), async (req, res, next) => {
  try {
    if (!req.file) return res.status(400).json({ error: 'Archivo de imagen requerido' });

    // Enviar a cdn.dix.lat
    const formData = new FormData();
    formData.append('file', req.file.buffer, req.file.originalname);

    const response = await fetch('https://cdn.dix.lat/upload', {
      method: 'POST',
      body: formData
    });

    if (!response.ok) throw new Error(`CDN respondió con ${response.status}`);
    const data = await response.json();
    const photoUrl = data.data?.url; // Según el snippet: data.data.url

    if (!photoUrl) throw new Error('No se obtuvo URL de la CDN');

    req.user.photo = photoUrl;
    await req.user.save();

    console.log(`📷 Foto actualizada: ${req.user.username} -> ${photoUrl}`);
    res.json({ user: req.user });
  } catch (err) {
    console.error('❌ Error al subir foto:', err.message);
    next(err);
  }
});

// ==================== CERRAR SESIÓN ====================
app.post('/auth/send-logout-otp', authenticate, async (req, res, next) => {
  try {
    const user = req.user;
    await OTP.deleteMany({ email: user.email, purpose: 'logout' });

    const code = crypto.randomInt(100000, 999999).toString();
    const expiresAt = new Date(Date.now() + 5 * 60 * 1000);
    await OTP.create({ email: user.email, code, purpose: 'logout', expiresAt });

    await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${process.env.RESEND_API_KEY}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        from: process.env.EMAIL_FROM,
        to: user.email,
        subject: 'Código OTP para cerrar sesión - Hady Chat',
        html: `<p>Has solicitado cerrar todas tus sesiones. Tu código es: <strong>${code}</strong></p><p>Expira en 5 minutos.</p>`
      })
    });

    console.log(`✅ OTP de cierre de sesión enviado a ${user.email}`);
    res.json({ message: 'OTP de cierre de sesión enviado' });
  } catch (err) {
    console.error('❌ Error en send-logout-otp:', err.message);
    next(err);
  }
});

app.post('/auth/logout', authenticate, async (req, res, next) => {
  try {
    const { otp } = req.body;
    if (!otp) return res.status(400).json({ error: 'OTP requerido' });

    const user = req.user;
    const otpRecord = await OTP.findOne({ email: user.email, code: otp, purpose: 'logout' });
    if (!otpRecord) return res.status(400).json({ error: 'OTP inválido' });
    if (new Date() > otpRecord.expiresAt) {
      await OTP.deleteOne({ _id: otpRecord._id });
      return res.status(400).json({ error: 'OTP expirado' });
    }

    const authHeader = req.headers.authorization;
    const currentToken = authHeader.split(' ')[1];
    const decoded = jwt.decode(currentToken);
    await TokenBlacklist.create({ token: currentToken, expiresAt: new Date(decoded.exp * 1000) });

    user.online = false;
    user.lastSeen = new Date();
    await user.save();
    await OTP.deleteOne({ _id: otpRecord._id });

    console.log(`👋 Sesión cerrada para ${user.username} (${user.email})`);
    res.json({ message: 'Sesión cerrada correctamente. Vuelve a iniciar sesión.' });
  } catch (err) {
    console.error('❌ Error en logout:', err.message);
    next(err);
  }
});

// ==================== ELIMINAR CUENTA ====================
app.post('/auth/send-delete-otp', authenticate, async (req, res, next) => {
  try {
    const user = req.user;
    await OTP.deleteMany({ email: user.email, purpose: 'delete' });

    const code = crypto.randomInt(100000, 999999).toString();
    const expiresAt = new Date(Date.now() + 5 * 60 * 1000);
    await OTP.create({ email: user.email, code, purpose: 'delete', expiresAt });

    await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${process.env.RESEND_API_KEY}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        from: process.env.EMAIL_FROM,
        to: user.email,
        subject: 'Código OTP para eliminar cuenta - Hady Chat',
        html: `<p>Has solicitado eliminar tu cuenta permanentemente. Tu código es: <strong>${code}</strong></p><p>Expira en 5 minutos.</p>`
      })
    });

    console.log(`✅ OTP de eliminación enviado a ${user.email}`);
    res.json({ message: 'OTP de eliminación de cuenta enviado' });
  } catch (err) {
    console.error('❌ Error en send-delete-otp:', err.message);
    next(err);
  }
});

app.delete('/auth/delete-account', authenticate, async (req, res, next) => {
  try {
    const { password, otp } = req.body;
    if (!password || !otp) return res.status(400).json({ error: 'Contraseña y OTP requeridos' });

    const user = await User.findById(req.user._id); // Recargar para obtener password
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) return res.status(401).json({ error: 'Contraseña incorrecta' });

    const otpRecord = await OTP.findOne({ email: user.email, code: otp, purpose: 'delete' });
    if (!otpRecord) return res.status(400).json({ error: 'OTP inválido' });
    if (new Date() > otpRecord.expiresAt) {
      await OTP.deleteOne({ _id: otpRecord._id });
      return res.status(400).json({ error: 'OTP expirado' });
    }

    // Eliminar datos del usuario (chats, mensajes, etc.)
    const chatsToDelete = await Chat.find({ participants: user._id });
    const chatIds = chatsToDelete.map(c => c._id);
    await Message.deleteMany({ chatId: { $in: chatIds } });
    await Chat.deleteMany({ _id: { $in: chatIds } });
    await OTP.deleteMany({ email: user.email });
    await TokenBlacklist.deleteMany({ token: req.headers.authorization.split(' ')[1] }); // opcional
    await User.deleteOne({ _id: user._id });

    console.log(`🗑️ Cuenta eliminada: ${user.email}`);
    res.json({ message: 'Cuenta eliminada permanentemente' });
  } catch (err) {
    console.error('❌ Error en delete-account:', err.message);
    next(err);
  }
});

// ==================== CHATS ====================
// POST /chats – Iniciar o recuperar chat privado con otro usuario
app.post('/chats', authenticate, async (req, res, next) => {
  try {
    const { username } = req.body;
    if (!username) return res.status(400).json({ error: 'Username requerido' });

    const otherUser = await User.findOne({ username }).select('-password');
    if (!otherUser) return res.status(404).json({ error: 'Usuario no encontrado' });
    if (otherUser.banned) return res.status(400).json({ error: 'No puedes chatear con un usuario baneado' });

    // Verificar si el usuario permite mensajes (en su configuración)
    if (otherUser.settings.allowMessagesFrom === 'nobody' && otherUser.role !== 'admin') {
      return res.status(403).json({ error: 'Este usuario no recibe mensajes' });
    }

    // Buscar chat existente
    const userIds = [req.user._id, otherUser._id].sort(); // Ordenar para consistencia
    let chat = await Chat.findOne({ participants: { $all: userIds, $size: 2 } });

    if (!chat) {
      chat = await Chat.create({ participants: [req.user._id, otherUser._id] });
      console.log(`💬 Nuevo chat entre ${req.user.username} y ${otherUser.username}`);
    }

    res.json({ chat });
  } catch (err) {
    console.error('❌ Error al iniciar chat:', err.message);
    next(err);
  }
});

// GET /chats – Listar chats del usuario
app.get('/chats', authenticate, async (req, res, next) => {
  try {
    const chats = await Chat.find({ participants: req.user._id })
      .populate('participants', 'username displayName photo online lastSeen settings')
      .sort({ updatedAt: -1 });

    res.json({ chats });
  } catch (err) {
    console.error('❌ Error al listar chats:', err.message);
    next(err);
  }
});

// POST /chats/:chatId/messages – Enviar mensaje
app.post('/chats/:chatId/messages', authenticate, async (req, res, next) => {
  try {
    const { chatId } = req.params;
    const { content, type = 'text' } = req.body;
    if (!content) return res.status(400).json({ error: 'Contenido requerido' });

    const chat = await Chat.findById(chatId);
    if (!chat) return res.status(404).json({ error: 'Chat no encontrado' });
    if (!chat.participants.some(p => p.equals(req.user._id))) {
      return res.status(403).json({ error: 'No perteneces a este chat' });
    }

    const message = await Message.create({
      chatId: chat._id,
      sender: req.user._id,
      content,
      type
    });

    // Actualizar último mensaje del chat
    chat.lastMessage = {
      content: content,
      sender: req.user._id,
      timestamp: message.timestamp
    };
    chat.updatedAt = new Date();
    await chat.save();

    console.log(`✉️ ${req.user.username} envió mensaje en chat ${chatId}`);
    res.status(201).json({ message: await message.populate('sender', 'username displayName photo') });
  } catch (err) {
    console.error('❌ Error al enviar mensaje:', err.message);
    next(err);
  }
});

// GET /chats/:chatId/messages – Obtener mensajes (paginación por timestamp)
app.get('/chats/:chatId/messages', authenticate, async (req, res, next) => {
  try {
    const { chatId } = req.params;
    const chat = await Chat.findById(chatId);
    if (!chat) return res.status(404).json({ error: 'Chat no encontrado' });
    if (!chat.participants.some(p => p.equals(req.user._id))) {
      return res.status(403).json({ error: 'No perteneces a este chat' });
    }

    const limit = parseInt(req.query.limit) || 50;
    const before = req.query.before; // timestamp ISO

    const query = { chatId: chat._id };
    if (before) query.timestamp = { $lt: new Date(before) };

    const messages = await Message.find(query)
      .sort({ timestamp: -1 })
      .limit(limit)
      .populate('sender', 'username displayName photo');

    res.json({ messages: messages.reverse() }); // Orden cronológico ascendente
  } catch (err) {
    console.error('❌ Error al obtener mensajes:', err.message);
    next(err);
  }
});

// PUT /chats/:chatId/read – Marcar chat como leído
app.put('/chats/:chatId/read', authenticate, async (req, res, next) => {
  try {
    const { chatId } = req.params;
    const chat = await Chat.findById(chatId);
    if (!chat) return res.status(404).json({ error: 'Chat no encontrado' });
    if (!chat.participants.some(p => p.equals(req.user._id))) {
      return res.status(403).json({ error: 'No perteneces a este chat' });
    }

    await Message.updateMany(
      { chatId: chat._id, readBy: { $ne: req.user._id } },
      { $addToSet: { readBy: req.user._id } }
    );

    console.log(`📖 Chat ${chatId} marcado como leído por ${req.user.username}`);
    res.json({ message: 'Chat marcado como leído' });
  } catch (err) {
    console.error('❌ Error al marcar leído:', err.message);
    next(err);
  }
});

// ==================== PÁGINA DE PRUEBA (Opcional, puedes dejar) ====================
// Reemplaza la ruta /test actual por esta versión completa
app.get('/test', (req, res) => {
  res.send(`
    <!DOCTYPE html>
    <html lang="es">
    <head>
      <meta charset="UTF-8">
      <meta name="viewport" content="width=device-width, initial-scale=1.0">
      <title>Hady Chat API – Documentación y Pruebas</title>
      <style>
        :root {
          --bg: #f0f2f5;
          --card-bg: #ffffff;
          --primary: #0070f3;
          --primary-hover: #005bb5;
          --text: #1a1a1a;
          --muted: #666;
          --border: #e0e0e0;
          --code-bg: #1e1e1e;
          --code-text: #d4d4d4;
          --success: #10b981;
          --danger: #ef4444;
          --warning: #f59e0b;
        }
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body { font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); line-height: 1.6; padding: 1rem; }
        .container { max-width: 960px; margin: 0 auto; }
        h1 { font-size: 2rem; margin-bottom: 1rem; display: flex; align-items: center; gap: 0.5rem; }
        .token-bar { background: var(--card-bg); border-radius: 12px; padding: 1rem; margin-bottom: 1.5rem; box-shadow: 0 2px 8px rgba(0,0,0,0.05); display: flex; flex-wrap: wrap; align-items: center; gap: 0.5rem; }
        .token-bar input { flex: 1; min-width: 250px; padding: 0.5rem; border: 1px solid var(--border); border-radius: 6px; font-family: monospace; }
        .token-bar button { background: var(--primary); color: white; border: none; padding: 0.5rem 1rem; border-radius: 6px; cursor: pointer; }
        .token-bar button:hover { background: var(--primary-hover); }
        .endpoint-group { margin-bottom: 2rem; }
        .endpoint-group h2 { font-size: 1.4rem; margin-bottom: 0.8rem; color: var(--primary); }
        .endpoint { background: var(--card-bg); border-radius: 12px; box-shadow: 0 2px 8px rgba(0,0,0,0.05); margin-bottom: 1rem; overflow: hidden; }
        .endpoint-header { padding: 1rem; display: flex; justify-content: space-between; align-items: center; cursor: pointer; background: #fafafa; border-bottom: 1px solid var(--border); }
        .endpoint-header:hover { background: #f0f4ff; }
        .method { font-weight: bold; padding: 0.2rem 0.5rem; border-radius: 4px; font-size: 0.85rem; color: white; }
        .method.post { background: #10b981; }
        .method.get { background: #3b82f6; }
        .method.put { background: #f59e0b; }
        .method.delete { background: #ef4444; }
        .path { font-family: monospace; margin-left: 0.8rem; font-size: 1rem; color: #333; }
        .desc { color: var(--muted); margin-left: auto; font-size: 0.9rem; display: none; }
        .endpoint-body { padding: 1rem; display: none; }
        .endpoint.open .endpoint-body { display: block; }
        .param { margin-bottom: 0.8rem; }
        .param label { display: block; font-weight: 600; margin-bottom: 0.2rem; font-size: 0.9rem; }
        .param input, .param textarea { width: 100%; padding: 0.5rem; border: 1px solid var(--border); border-radius: 6px; font-size: 0.95rem; }
        .param textarea { min-height: 60px; resize: vertical; }
        .actions { display: flex; gap: 0.5rem; flex-wrap: wrap; margin-top: 0.8rem; }
        .actions button { padding: 0.5rem 1.2rem; border-radius: 6px; border: none; cursor: pointer; font-weight: 500; font-size: 0.9rem; }
        .btn-primary { background: var(--primary); color: white; }
        .btn-primary:hover { background: var(--primary-hover); }
        .btn-secondary { background: #e2e8f0; color: #333; }
        .btn-secondary:hover { background: #cbd5e1; }
        .code-block { background: var(--code-bg); color: var(--code-text); padding: 1rem; border-radius: 8px; font-family: 'Fira Code', monospace; font-size: 0.85rem; overflow-x: auto; white-space: pre-wrap; margin-top: 0.8rem; display: none; }
        .response-block { background: #f8fafc; border: 1px solid var(--border); padding: 1rem; border-radius: 8px; margin-top: 0.8rem; display: none; white-space: pre-wrap; font-family: monospace; font-size: 0.9rem; max-height: 200px; overflow-y: auto; }
        .show { display: block !important; }
        .toggle-code { margin-left: auto; font-size: 0.85rem; color: var(--primary); cursor: pointer; background: none; border: none; }
        .flex-row { display: flex; align-items: center; gap: 0.5rem; }
        @media (max-width: 600px) {
          .endpoint-header { flex-wrap: wrap; }
          .path { margin-left: 0; }
        }
      </style>
    </head>
    <body>
      <div class="container">
        <h1>🧪 Hady Chat API <span style="font-size:0.9rem; color:var(--muted);">Documentación y pruebas</span></h1>

        <div class="token-bar">
          <strong>Token JWT:</strong>
          <input type="text" id="tokenInput" placeholder="Pega aquí el token tras login/register" />
          <button onclick="setToken()">Guardar</button>
          <button class="btn-secondary" onclick="clearToken()">Limpiar</button>
        </div>

        <!-- AUTENTICACIÓN -->
        <div class="endpoint-group">
          <h2>🔐 Autenticación</h2>

          <!-- Send OTP -->
          <div class="endpoint">
            <div class="endpoint-header" onclick="toggleEndpoint(this)">
              <span class="method post">POST</span>
              <span class="path">/auth/send-otp</span>
              <span class="desc">Enviar código OTP para registro</span>
              <button class="toggle-code" onclick="event.stopPropagation(); toggleCode(this)">Ver ejemplo</button>
            </div>
            <div class="endpoint-body">
              <div class="param"><label>Email</label><input type="email" id="sendOtpEmail" placeholder="usuario@gmail.com"></div>
              <div class="actions">
                <button class="btn-primary" onclick="sendOtp()">Enviar</button>
              </div>
              <div class="code-block">fetch('/auth/send-otp', {
  method: 'POST',
  headers: {'Content-Type':'application/json'},
  body: JSON.stringify({ email: "usuario@gmail.com" })
}).then(r=>r.json()).then(console.log);</div>
              <div class="response-block" id="resp-sendOtp"></div>
            </div>
          </div>

          <!-- Register -->
          <div class="endpoint">
            <div class="endpoint-header" onclick="toggleEndpoint(this)">
              <span class="method post">POST</span>
              <span class="path">/auth/register</span>
              <span class="desc">Registrar nuevo usuario</span>
              <button class="toggle-code" onclick="event.stopPropagation(); toggleCode(this)">Ver ejemplo</button>
            </div>
            <div class="endpoint-body">
              <div class="param"><label>Email</label><input type="email" id="regEmail" placeholder="usuario@gmail.com"></div>
              <div class="param"><label>OTP</label><input type="text" id="regOtp" placeholder="123456"></div>
              <div class="param"><label>Username</label><input type="text" id="regUsername" placeholder="devhades02"></div>
              <div class="param"><label>Password (mín 6)</label><input type="password" id="regPassword" placeholder="********"></div>
              <div class="actions"><button class="btn-primary" onclick="register()">Registrar</button></div>
              <div class="code-block">fetch('/auth/register', {
  method:'POST',
  headers:{'Content-Type':'application/json'},
  body:JSON.stringify({email,otp,username,password})
}).then(r=>r.json()).then(d=>{ if(d.token) localStorage.setItem('token',d.token); });</div>
              <div class="response-block" id="resp-register"></div>
            </div>
          </div>

          <!-- Login -->
          <div class="endpoint">
            <div class="endpoint-header" onclick="toggleEndpoint(this)">
              <span class="method post">POST</span>
              <span class="path">/auth/login</span>
              <span class="desc">Iniciar sesión</span>
              <button class="toggle-code" onclick="event.stopPropagation(); toggleCode(this)">Ver ejemplo</button>
            </div>
            <div class="endpoint-body">
              <div class="param"><label>Email</label><input type="email" id="loginEmail" placeholder="usuario@gmail.com"></div>
              <div class="param"><label>Password</label><input type="password" id="loginPassword" placeholder="********"></div>
              <div class="actions"><button class="btn-primary" onclick="login()">Login</button></div>
              <div class="code-block">fetch('/auth/login', {
  method:'POST',
  headers:{'Content-Type':'application/json'},
  body:JSON.stringify({email,password})
}).then(r=>r.json()).then(d=>{ if(d.token) localStorage.setItem('token',d.token); });</div>
              <div class="response-block" id="resp-login"></div>
            </div>
          </div>

          <!-- Me -->
          <div class="endpoint">
            <div class="endpoint-header" onclick="toggleEndpoint(this)">
              <span class="method get">GET</span>
              <span class="path">/auth/me</span>
              <span class="desc">Perfil del usuario autenticado</span>
              <button class="toggle-code" onclick="event.stopPropagation(); toggleCode(this)">Ver ejemplo</button>
            </div>
            <div class="endpoint-body">
              <p>Requiere token JWT en header <code>Authorization: Bearer TOKEN</code></p>
              <div class="actions"><button class="btn-primary" onclick="getMe()">Obtener perfil</button></div>
              <div class="code-block">fetch('/auth/me', {
  headers:{'Authorization':'Bearer '+token}
}).then(r=>r.json()).then(console.log);</div>
              <div class="response-block" id="resp-me"></div>
            </div>
          </div>

          <!-- Send Logout OTP -->
          <div class="endpoint">
            <div class="endpoint-header" onclick="toggleEndpoint(this)">
              <span class="method post">POST</span>
              <span class="path">/auth/send-logout-otp</span>
              <span class="desc">Enviar OTP para cerrar sesión</span>
              <button class="toggle-code" onclick="event.stopPropagation(); toggleCode(this)">Ver ejemplo</button>
            </div>
            <div class="endpoint-body">
              <p>Requiere token</p>
              <div class="actions"><button class="btn-primary" onclick="sendLogoutOtp()">Enviar OTP</button></div>
              <div class="code-block">fetch('/auth/send-logout-otp', {
  method:'POST',
  headers:{'Authorization':'Bearer '+token}
}).then(r=>r.json()).then(console.log);</div>
              <div class="response-block" id="resp-sendLogoutOtp"></div>
            </div>
          </div>

          <!-- Logout -->
          <div class="endpoint">
            <div class="endpoint-header" onclick="toggleEndpoint(this)">
              <span class="method post">POST</span>
              <span class="path">/auth/logout</span>
              <span class="desc">Cerrar sesión (invalida token)</span>
              <button class="toggle-code" onclick="event.stopPropagation(); toggleCode(this)">Ver ejemplo</button>
            </div>
            <div class="endpoint-body">
              <div class="param"><label>OTP</label><input type="text" id="logoutOtp" placeholder="654321"></div>
              <div class="actions"><button class="btn-primary" onclick="logout()">Cerrar sesión</button></div>
              <div class="code-block">fetch('/auth/logout', {
  method:'POST',
  headers:{'Content-Type':'application/json','Authorization':'Bearer '+token},
  body:JSON.stringify({otp})
}).then(r=>r.json()).then(d=>{ localStorage.removeItem('token'); });</div>
              <div class="response-block" id="resp-logout"></div>
            </div>
          </div>

          <!-- Send Delete OTP -->
          <div class="endpoint">
            <div class="endpoint-header" onclick="toggleEndpoint(this)">
              <span class="method post">POST</span>
              <span class="path">/auth/send-delete-otp</span>
              <span class="desc">Enviar OTP para eliminar cuenta</span>
              <button class="toggle-code" onclick="event.stopPropagation(); toggleCode(this)">Ver ejemplo</button>
            </div>
            <div class="endpoint-body">
              <p>Requiere token</p>
              <div class="actions"><button class="btn-primary" onclick="sendDeleteOtp()">Enviar OTP</button></div>
              <div class="code-block">fetch('/auth/send-delete-otp', {
  method:'POST',
  headers:{'Authorization':'Bearer '+token}
}).then(r=>r.json()).then(console.log);</div>
              <div class="response-block" id="resp-sendDeleteOtp"></div>
            </div>
          </div>

          <!-- Delete Account -->
          <div class="endpoint">
            <div class="endpoint-header" onclick="toggleEndpoint(this)">
              <span class="method delete">DELETE</span>
              <span class="path">/auth/delete-account</span>
              <span class="desc">Eliminar cuenta (irreversible)</span>
              <button class="toggle-code" onclick="event.stopPropagation(); toggleCode(this)">Ver ejemplo</button>
            </div>
            <div class="endpoint-body">
              <div class="param"><label>Contraseña</label><input type="password" id="deletePassword" placeholder="tu contraseña"></div>
              <div class="param"><label>OTP</label><input type="text" id="deleteOtp" placeholder="123456"></div>
              <div class="actions"><button class="btn-primary" style="background:var(--danger);" onclick="deleteAccount()">Eliminar cuenta</button></div>
              <div class="code-block">fetch('/auth/delete-account', {
  method:'DELETE',
  headers:{'Content-Type':'application/json','Authorization':'Bearer '+token},
  body:JSON.stringify({password,otp})
}).then(r=>r.json());</div>
              <div class="response-block" id="resp-deleteAccount"></div>
            </div>
          </div>
        </div>

        <!-- USUARIO -->
        <div class="endpoint-group">
          <h2>👤 Usuario</h2>

          <!-- Update Profile -->
          <div class="endpoint">
            <div class="endpoint-header" onclick="toggleEndpoint(this)">
              <span class="method post">POST</span>
              <span class="path">/user/update-profile</span>
              <span class="desc">Actualizar displayName, bio, photo</span>
              <button class="toggle-code" onclick="event.stopPropagation(); toggleCode(this)">Ver ejemplo</button>
            </div>
            <div class="endpoint-body">
              <div class="param"><label>Display Name</label><input type="text" id="updateDisplayName" placeholder="Nuevo nombre"></div>
              <div class="param"><label>Bio</label><input type="text" id="updateBio" placeholder="Nueva bio"></div>
              <div class="param"><label>Photo URL (opcional si no subes archivo)</label><input type="text" id="updatePhoto" placeholder="https://..."></div>
              <div class="actions"><button class="btn-primary" onclick="updateProfile()">Actualizar</button></div>
              <div class="code-block">fetch('/user/update-profile', {
  method:'POST',
  headers:{'Content-Type':'application/json','Authorization':'Bearer '+token},
  body:JSON.stringify({displayName,bio,photo})
}).then(r=>r.json());</div>
              <div class="response-block" id="resp-updateProfile"></div>
            </div>
          </div>

          <!-- Upload Photo -->
          <div class="endpoint">
            <div class="endpoint-header" onclick="toggleEndpoint(this)">
              <span class="method post">POST</span>
              <span class="path">/user/upload-photo</span>
              <span class="desc">Subir foto de perfil (CDN)</span>
              <button class="toggle-code" onclick="event.stopPropagation(); toggleCode(this)">Ver ejemplo</button>
            </div>
            <div class="endpoint-body">
              <div class="param"><label>Seleccionar imagen</label><input type="file" id="photoFile" accept="image/*"></div>
              <div class="actions"><button class="btn-primary" onclick="uploadPhoto()">Subir foto</button></div>
              <div class="code-block">const formData = new FormData();
formData.append('file', file);
fetch('/user/upload-photo', {
  method:'POST',
  headers:{'Authorization':'Bearer '+token},
  body: formData
}).then(r=>r.json());</div>
              <div class="response-block" id="resp-uploadPhoto"></div>
            </div>
          </div>

          <!-- Get User -->
          <div class="endpoint">
            <div class="endpoint-header" onclick="toggleEndpoint(this)">
              <span class="method get">GET</span>
              <span class="path">/user/:username</span>
              <span class="desc">Perfil público de un usuario</span>
              <button class="toggle-code" onclick="event.stopPropagation(); toggleCode(this)">Ver ejemplo</button>
            </div>
            <div class="endpoint-body">
              <div class="param"><label>Username</label><input type="text" id="publicUsername" placeholder="devhades02"></div>
              <div class="actions"><button class="btn-primary" onclick="getUserProfile()">Ver perfil</button></div>
              <div class="code-block">fetch('/user/' + username)
.then(r=>r.json()).then(console.log);</div>
              <div class="response-block" id="resp-getUser"></div>
            </div>
          </div>
        </div>

        <!-- CHATS -->
        <div class="endpoint-group">
          <h2>💬 Chats</h2>

          <!-- Listar chats -->
          <div class="endpoint">
            <div class="endpoint-header" onclick="toggleEndpoint(this)">
              <span class="method get">GET</span>
              <span class="path">/chats</span>
              <span class="desc">Listar mis chats</span>
              <button class="toggle-code" onclick="event.stopPropagation(); toggleCode(this)">Ver ejemplo</button>
            </div>
            <div class="endpoint-body">
              <p>Requiere token</p>
              <div class="actions"><button class="btn-primary" onclick="getChats()">Obtener chats</button></div>
              <div class="code-block">fetch('/chats', {
  headers:{'Authorization':'Bearer '+token}
}).then(r=>r.json());</div>
              <div class="response-block" id="resp-getChats"></div>
            </div>
          </div>

          <!-- Iniciar chat -->
          <div class="endpoint">
            <div class="endpoint-header" onclick="toggleEndpoint(this)">
              <span class="method post">POST</span>
              <span class="path">/chats</span>
              <span class="desc">Crear/recuperar chat con otro usuario</span>
              <button class="toggle-code" onclick="event.stopPropagation(); toggleCode(this)">Ver ejemplo</button>
            </div>
            <div class="endpoint-body">
              <div class="param"><label>Username del otro usuario</label><input type="text" id="chatUsername" placeholder="otro_usuario"></div>
              <div class="actions"><button class="btn-primary" onclick="startChat()">Iniciar chat</button></div>
              <div class="code-block">fetch('/chats', {
  method:'POST',
  headers:{'Content-Type':'application/json','Authorization':'Bearer '+token},
  body:JSON.stringify({username})
}).then(r=>r.json());</div>
              <div class="response-block" id="resp-startChat"></div>
            </div>
          </div>

          <!-- Enviar mensaje -->
          <div class="endpoint">
            <div class="endpoint-header" onclick="toggleEndpoint(this)">
              <span class="method post">POST</span>
              <span class="path">/chats/:chatId/messages</span>
              <span class="desc">Enviar mensaje a un chat</span>
              <button class="toggle-code" onclick="event.stopPropagation(); toggleCode(this)">Ver ejemplo</button>
            </div>
            <div class="endpoint-body">
              <div class="param"><label>Chat ID</label><input type="text" id="msgChatId" placeholder="ID del chat"></div>
              <div class="param"><label>Contenido</label><input type="text" id="msgContent" placeholder="Hola!"></div>
              <div class="actions"><button class="btn-primary" onclick="sendMessage()">Enviar</button></div>
              <div class="code-block">fetch('/chats/'+chatId+'/messages', {
  method:'POST',
  headers:{'Content-Type':'application/json','Authorization':'Bearer '+token},
  body:JSON.stringify({content})
}).then(r=>r.json());</div>
              <div class="response-block" id="resp-sendMessage"></div>
            </div>
          </div>

          <!-- Obtener mensajes -->
          <div class="endpoint">
            <div class="endpoint-header" onclick="toggleEndpoint(this)">
              <span class="method get">GET</span>
              <span class="path">/chats/:chatId/messages</span>
              <span class="desc">Obtener mensajes (paginación opcional)</span>
              <button class="toggle-code" onclick="event.stopPropagation(); toggleCode(this)">Ver ejemplo</button>
            </div>
            <div class="endpoint-body">
              <div class="param"><label>Chat ID</label><input type="text" id="getMsgChatId" placeholder="ID del chat"></div>
              <div class="param"><label>Límite</label><input type="number" id="msgLimit" value="50"></div>
              <div class="param"><label>Before (ISO timestamp, opcional)</label><input type="text" id="msgBefore" placeholder="2026-06-06T00:00:00Z"></div>
              <div class="actions"><button class="btn-primary" onclick="getMessages()">Obtener mensajes</button></div>
              <div class="code-block">let url = '/chats/'+chatId+'/messages?limit=50';
if(before) url += '&before='+encodeURIComponent(before);
fetch(url,{headers:{'Authorization':'Bearer '+token}}).then(r=>r.json());</div>
              <div class="response-block" id="resp-getMessages"></div>
            </div>
          </div>

          <!-- Marcar leído -->
          <div class="endpoint">
            <div class="endpoint-header" onclick="toggleEndpoint(this)">
              <span class="method put">PUT</span>
              <span class="path">/chats/:chatId/read</span>
              <span class="desc">Marcar chat como leído</span>
              <button class="toggle-code" onclick="event.stopPropagation(); toggleCode(this)">Ver ejemplo</button>
            </div>
            <div class="endpoint-body">
              <div class="param"><label>Chat ID</label><input type="text" id="readChatId" placeholder="ID del chat"></div>
              <div class="actions"><button class="btn-primary" onclick="markRead()">Marcar leído</button></div>
              <div class="code-block">fetch('/chats/'+chatId+'/read', {
  method:'PUT',
  headers:{'Authorization':'Bearer '+token}
}).then(r=>r.json());</div>
              <div class="response-block" id="resp-markRead"></div>
            </div>
          </div>
        </div>

        <p style="text-align:center; margin-top:2rem; color:var(--muted);">Backend Hady Chat listo para producción</p>
      </div>

      <script>
        // Token management
        let authToken = localStorage.getItem('token') || '';
        document.getElementById('tokenInput').value = authToken;
        function setToken() {
          authToken = document.getElementById('tokenInput').value;
          localStorage.setItem('token', authToken);
        }
        function clearToken() {
          authToken = '';
          localStorage.removeItem('token');
          document.getElementById('tokenInput').value = '';
        }

        // Helpers
        function getToken() { return authToken || document.getElementById('tokenInput').value; }
        function showResp(id, data) {
          const el = document.getElementById('resp-'+id);
          el.textContent = JSON.stringify(data, null, 2);
          el.classList.add('show');
        }
        function toggleEndpoint(header) {
          const endpoint = header.parentElement;
          endpoint.classList.toggle('open');
        }
        function toggleCode(btn) {
          const codeBlock = btn.parentElement.nextElementSibling.querySelector('.code-block');
          if (codeBlock) codeBlock.classList.toggle('show');
        }

        // Endpoints
        async function sendOtp() {
          const email = document.getElementById('sendOtpEmail').value;
          const res = await fetch('/auth/send-otp', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({email}) });
          showResp('sendOtp', await res.json());
        }
        async function register() {
          const email = document.getElementById('regEmail').value;
          const otp = document.getElementById('regOtp').value;
          const username = document.getElementById('regUsername').value;
          const password = document.getElementById('regPassword').value;
          const res = await fetch('/auth/register', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({email,otp,username,password}) });
          const data = await res.json();
          if (data.token) { authToken = data.token; localStorage.setItem('token', authToken); document.getElementById('tokenInput').value = authToken; }
          showResp('register', data);
        }
        async function login() {
          const email = document.getElementById('loginEmail').value;
          const password = document.getElementById('loginPassword').value;
          const res = await fetch('/auth/login', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({email,password}) });
          const data = await res.json();
          if (data.token) { authToken = data.token; localStorage.setItem('token', authToken); document.getElementById('tokenInput').value = authToken; }
          showResp('login', data);
        }
        async function getMe() {
          const res = await fetch('/auth/me', { headers:{'Authorization':'Bearer '+getToken()} });
          showResp('me', await res.json());
        }
        async function sendLogoutOtp() {
          const res = await fetch('/auth/send-logout-otp', { method:'POST', headers:{'Authorization':'Bearer '+getToken()} });
          showResp('sendLogoutOtp', await res.json());
        }
        async function logout() {
          const otp = document.getElementById('logoutOtp').value;
          const res = await fetch('/auth/logout', { method:'POST', headers:{'Content-Type':'application/json','Authorization':'Bearer '+getToken()}, body: JSON.stringify({otp}) });
          const data = await res.json();
          if (res.ok) { clearToken(); }
          showResp('logout', data);
        }
        async function sendDeleteOtp() {
          const res = await fetch('/auth/send-delete-otp', { method:'POST', headers:{'Authorization':'Bearer '+getToken()} });
          showResp('sendDeleteOtp', await res.json());
        }
        async function deleteAccount() {
          const password = document.getElementById('deletePassword').value;
          const otp = document.getElementById('deleteOtp').value;
          const res = await fetch('/auth/delete-account', { method:'DELETE', headers:{'Content-Type':'application/json','Authorization':'Bearer '+getToken()}, body: JSON.stringify({password,otp}) });
          const data = await res.json();
          if (res.ok) clearToken();
          showResp('deleteAccount', data);
        }
        async function updateProfile() {
          const displayName = document.getElementById('updateDisplayName').value;
          const bio = document.getElementById('updateBio').value;
          const photo = document.getElementById('updatePhoto').value;
          const res = await fetch('/user/update-profile', { method:'POST', headers:{'Content-Type':'application/json','Authorization':'Bearer '+getToken()}, body: JSON.stringify({displayName,bio,photo}) });
          showResp('updateProfile', await res.json());
        }
        async function uploadPhoto() {
          const fileInput = document.getElementById('photoFile');
          if (!fileInput.files.length) return alert('Selecciona una imagen');
          const formData = new FormData();
          formData.append('file', fileInput.files[0]);
          const res = await fetch('/user/upload-photo', { method:'POST', headers:{'Authorization':'Bearer '+getToken()}, body: formData });
          showResp('uploadPhoto', await res.json());
        }
        async function getUserProfile() {
          const username = document.getElementById('publicUsername').value;
          const res = await fetch('/user/' + encodeURIComponent(username));
          showResp('getUser', await res.json());
        }
        async function getChats() {
          const res = await fetch('/chats', { headers:{'Authorization':'Bearer '+getToken()} });
          showResp('getChats', await res.json());
        }
        async function startChat() {
          const username = document.getElementById('chatUsername').value;
          const res = await fetch('/chats', { method:'POST', headers:{'Content-Type':'application/json','Authorization':'Bearer '+getToken()}, body: JSON.stringify({username}) });
          showResp('startChat', await res.json());
        }
        async function sendMessage() {
          const chatId = document.getElementById('msgChatId').value;
          const content = document.getElementById('msgContent').value;
          const res = await fetch('/chats/'+chatId+'/messages', { method:'POST', headers:{'Content-Type':'application/json','Authorization':'Bearer '+getToken()}, body: JSON.stringify({content}) });
          showResp('sendMessage', await res.json());
        }
        async function getMessages() {
          const chatId = document.getElementById('getMsgChatId').value;
          const limit = document.getElementById('msgLimit').value || 50;
          const before = document.getElementById('msgBefore').value;
          let url = '/chats/'+chatId+'/messages?limit='+limit;
          if (before) url += '&before='+encodeURIComponent(before);
          const res = await fetch(url, { headers:{'Authorization':'Bearer '+getToken()} });
          showResp('getMessages', await res.json());
        }
        async function markRead() {
          const chatId = document.getElementById('readChatId').value;
          const res = await fetch('/chats/'+chatId+'/read', { method:'PUT', headers:{'Authorization':'Bearer '+getToken()} });
          showResp('markRead', await res.json());
        }

        // Auto abrir primer endpoint para dar pista
        document.querySelector('.endpoint-header').click();
      </script>
    </body>
    </html>
  `);
});
app.get('/', (req, res) => res.send('Hady Chat API funcionando. Visita /test para probar.'));

// ==================== MANEJO GLOBAL DE ERRORES ====================
app.use((err, req, res, next) => {
  console.error('❌ Error global:', err.stack);
  const status = err.status || 500;
  const message = err.message || 'Error interno del servidor';
  res.status(status).json({ error: message });
});

// ==================== INICIO LOCAL ====================
if (process.env.NODE_ENV !== 'production' || !process.env.VERCEL) {
  const PORT = process.env.PORT || 3000;
  app.listen(PORT, () => console.log(`🚀 Servidor corriendo en http://localhost:${PORT}`));
}

module.exports = app;