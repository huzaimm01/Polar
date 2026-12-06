'use strict';
// REST API for Polar v2. Every route except signup/login and /health requires
// a JWT. Message bodies are ciphertext only — the server never sees plaintext.
const express = require('express');
const bcrypt = require('bcryptjs');
const crypto = require('node:crypto');
const { User, Room, Message, PasswordReset } = require('./models');
const { requireAuth, signToken, publicUser, selfUser, requireOwner, isOwnerUser } = require('./auth');
const { sendMail } = require('./mail');

const router = express.Router();

// Malformed :id values throw Mongoose CastError on findById, and in
// Express 4 an uncaught async rejection crashes the process — so any
// authenticated user could DoS the server with a bad id. Validate the id
// inside each handler (after the auth/ownership checks, so a non-owner
// still gets 403 rather than a 404 that leaks id validity).
function isObjectId(id) {
  return typeof id === 'string' && /^[a-f\d]{24}$/i.test(id);
}

function isValidUsername(name) {
  return typeof name === 'string' && /^[a-z0-9_]{3,20}$/.test(name);
}

// Avatar is a URL string supplied at signup and rendered into an
// <img src="..."> attribute for every other user who sees the profile.
// Only http(s) URLs with no whitespace, quotes, or angle brackets are
// accepted — anything else could break out of the attribute (stored XSS).
function isValidAvatarUrl(url) {
  if (!url) return true;
  return typeof url === 'string' && url.length <= 500 &&
    /^https?:\/\/[^\s"'<>`]+$/.test(url);
}

function isValidEmail(email) {
  return typeof email === 'string' && email.length <= 120 &&
    /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

// A password-wrapped private-key blob: {ciphertext, iv, salt}, all base64.
// The server stores it opaque and never decrypts it, but the shape is
// checked so a junk object cannot overwrite a real backup.
function isValidWrappedBlob(blob) {
  if (!blob || typeof blob !== 'object' || Array.isArray(blob)) return false;
  return ['ciphertext', 'iv', 'salt'].every((k) =>
    typeof blob[k] === 'string' && blob[k].length > 0 && blob[k].length <= 4096 &&
    /^[A-Za-z0-9+/=]+$/.test(blob[k]));
}

// Base URL for links emailed to users (password reset). APP_URL wins when
// set; otherwise the request's own host, preferring the forwarded proto
// behind a TLS-terminating proxy like Render.
function appUrl(req) {
  if (process.env.APP_URL) return process.env.APP_URL.replace(/\/$/, '');
  const proto = req.get('x-forwarded-proto') || req.protocol;
  return `${proto}://${req.get('host')}`;
}

// Fresh identity, server-side — the same format as public/crypto.js
// generateIdentity: ECDH P-256 keypair, private JWK wrapped with a key
// derived from the password (PBKDF2, 100k, SHA-256) via AES-GCM. Used by
// password reset: the old password-wrapped key cannot be unwrapped with a
// new password, so reset makes a fresh identity and replaces the backup.
async function generateFreshIdentity(password) {
  const subtle = crypto.webcrypto.subtle;
  const b64 = (buf) => Buffer.from(buf).toString('base64');
  const keypair = await subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveKey'],
  );
  const publicJwk = await subtle.exportKey('jwk', keypair.publicKey);
  const privateJwk = await subtle.exportKey('jwk', keypair.privateKey);
  const salt = crypto.randomBytes(16);
  const base = await subtle.importKey('raw', Buffer.from(password, 'utf8'), 'PBKDF2', false, ['deriveKey']);
  const wrapKey = await subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'],
  );
  const iv = crypto.randomBytes(12);
  const ciphertext = await subtle.encrypt(
    { name: 'AES-GCM', iv }, wrapKey, Buffer.from(JSON.stringify(privateJwk), 'utf8'),
  );
  return {
    publicJwk,
    wrappedPrivateKey: { ciphertext: b64(ciphertext), iv: b64(iv), salt: b64(salt) },
  };
}

function inviteCode() {
  // 6 chars from an unambiguous alphabet (no 0/O, 1/I/l).
  const alphabet = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
  return Array.from({ length: 6 }, () =>
    alphabet[crypto.randomInt(alphabet.length)]).join('');
}

async function loadRoomOr404(req, res) {
  if (!isObjectId(req.params.id)) { res.status(404).json({ error: 'Room not found' }); return null; }
  const room = await Room.findById(req.params.id).populate('members.user', 'username displayName avatarUrl publicKeyJwk');
  if (!room) { res.status(404).json({ error: 'Room not found' }); return null; }
  return room;
}

function isMember(room, userId) {
  // Members may be populated (m.user is a User doc) or not (m.user is the
  // raw ObjectId, e.g. on the unpopulated findById in the message routes).
  return room.members.some((m) => String(m.user?._id ?? m.user) === userId);
}

function roomShape(room, myUserId) {
  const mine = room.members.find((m) => m.user._id.toString() === myUserId);
  return {
    id: room._id.toString(),
    name: room.name,
    inviteCode: room.inviteCode,
    inviteWrappedRoomKey: room.inviteWrappedRoomKey,
    createdAt: room.createdAt,
    // This member's wrapped room key — only they can unwrap it client-side.
    wrappedRoomKey: mine ? mine.wrappedRoomKey : null,
    wrappedBy: mine && mine.wrappedBy ? mine.wrappedBy.toString() : null,
    members: room.members.map((m) => ({
      id: m.user._id.toString(),
      username: m.user.username,
      displayName: m.user.displayName,
      avatarUrl: m.user.avatarUrl || '',
      publicKeyJwk: m.user.publicKeyJwk || null,
      joinedAt: m.joinedAt,
    })),
  };
}

// ---------------------------------------------------------------- auth ------
// Friends-only signup gate: if SIGNUP_CODE is set (hosted instances only),
// signup requires the matching code. Unset = open signup, so anyone cloning
// the repo to self-host is never locked out. Read at request time so the
// gate can be toggled without rebooting.
router.post('/auth/signup', async (req, res) => {
  const { username, displayName, password, bio, avatarUrl, publicKeyJwk, signupCode, email } = req.body || {};
  const requiredCode = process.env.SIGNUP_CODE;
  if (requiredCode && signupCode !== requiredCode) {
    return res.status(403).json({ error: 'Invite code required' });
  }
  const name = typeof username === 'string' ? username.toLowerCase().trim() : '';
  if (!isValidUsername(name)) {
    return res.status(400).json({ error: 'Username must be 3-20 chars: lowercase letters, digits, underscore.' });
  }
  if (typeof password !== 'string' || password.length < 8) {
    return res.status(400).json({ error: 'Password must be at least 8 characters.' });
  }
  if (typeof displayName !== 'string' || !displayName.trim()) {
    return res.status(400).json({ error: 'Display name is required.' });
  }
  if (!isValidAvatarUrl(avatarUrl)) {
    return res.status(400).json({ error: 'Avatar must be an http(s) image URL.' });
  }
  if (publicKeyJwk && (typeof publicKeyJwk !== 'object' || publicKeyJwk.kty !== 'EC')) {
    return res.status(400).json({ error: 'publicKeyJwk must be an EC JWK object.' });
  }
  // Email is optional, used only for password reset. When given it must be
  // valid and unused — a reset link has to identify exactly one account.
  let emailAddr = null;
  if (typeof email === 'string' && email.trim()) {
    if (!isValidEmail(email)) {
      return res.status(400).json({ error: 'Enter a valid email address.' });
    }
    emailAddr = email.toLowerCase().trim();
    if (await User.findOne({ email: emailAddr })) {
      return res.status(409).json({ error: 'That email is already in use.' });
    }
  }
  if (await User.findOne({ username: name })) {
    return res.status(409).json({ error: 'Username is already taken.' });
  }
  const passwordHash = await bcrypt.hash(password, 12);
  // The findOne checks above cover the normal duplicates, but a race can
  // still hit the unique index — answer 409 instead of hanging the request
  // (an uncaught error in an async handler never sends a response).
  let user;
  try {
    user = await User.create({
      username: name,
      displayName: displayName.trim().slice(0, 60),
      bio: typeof bio === 'string' ? bio.slice(0, 280) : '',
      avatarUrl: typeof avatarUrl === 'string' ? avatarUrl.slice(0, 500) : '',
      email: emailAddr,
      passwordHash,
      publicKeyJwk: publicKeyJwk || null,
    });
  } catch (err) {
    if (err.code === 11000) {
      const clash = err.keyPattern && err.keyPattern.email ? 'email' : 'username';
      return res.status(409).json({
        error: clash === 'email' ? 'That email is already in use.' : 'Username is already taken.',
      });
    }
    throw err;
  }
  return res.status(201).json({ token: signToken(user), user: selfUser(user) });
});

router.post('/auth/login', async (req, res) => {
  const { username, password } = req.body || {};
  const name = typeof username === 'string' ? username.toLowerCase().trim() : '';
  const user = await User.findOne({ username: name }).select('+passwordHash');
  if (!user || typeof password !== 'string' ||
      !(await bcrypt.compare(password, user.passwordHash))) {
    return res.status(401).json({ error: 'Invalid username or password.' });
  }
  return res.json({ token: signToken(user), user: selfUser(user) });
});

router.get('/auth/me', requireAuth, async (req, res) => {
  const user = await User.findById(req.user.sub);
  if (!user) return res.status(404).json({ error: 'User not found' });
  return res.json({ user: selfUser(user) });
});

// Set (or clear, with an empty value) the email used for password reset.
// Only the logged-in user can change their own.
router.patch('/auth/me', requireAuth, async (req, res) => {
  const { email } = req.body || {};
  if (email === undefined) {
    return res.status(400).json({ error: 'Email is required.' });
  }
  let next = null;
  if (typeof email === 'string' && email.trim()) {
    if (!isValidEmail(email)) {
      return res.status(400).json({ error: 'Enter a valid email address.' });
    }
    next = email.toLowerCase().trim();
    const clash = await User.findOne({ email: next });
    if (clash && clash._id.toString() !== req.user.sub) {
      return res.status(409).json({ error: 'That email is already in use.' });
    }
  } else if (email !== '' && email !== null) {
    return res.status(400).json({ error: 'Enter a valid email address.' });
  }
  const user = await User.findByIdAndUpdate(req.user.sub, { email: next }, { new: true });
  if (!user) return res.status(404).json({ error: 'User not found' });
  return res.json({ user: selfUser(user) });
});

// ------------------------------------------------- password reset ----------
// Request a reset link. Always answers the same way whether or not the
// email belongs to an account — the response must not reveal that.
router.post('/auth/forgot', async (req, res) => {
  const { email } = req.body || {};
  if (!isValidEmail(email)) {
    return res.status(400).json({ error: 'Enter a valid email address.' });
  }
  const user = await User.findOne({ email: email.toLowerCase().trim() });
  if (user) {
    const token = crypto.randomBytes(32).toString('hex');
    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
    await PasswordReset.create({
      userId: user._id,
      tokenHash,
      expiresAt: new Date(Date.now() + 3600000), // 1 hour
    });
    await sendMail(user.email, 'Reset your Polar password',
      `Reset your Polar password (link valid for 1 hour):\n${appUrl(req)}/#/reset?token=${token}`);
  }
  return res.json({ ok: true });
});

// Use a reset link. Single-use (the row is deleted on lookup) and rejected
// once expired. The new password gets a fresh identity: the old
// password-wrapped key cannot be unwrapped with it, so old room keys —
// wrapped for the old public key — no longer open. The user rejoins rooms
// with their invite codes afterwards.
router.post('/auth/reset', async (req, res) => {
  const { token, password } = req.body || {};
  if (typeof token !== 'string' || token.length < 20 || token.length > 100) {
    return res.status(400).json({ error: 'Reset link is invalid or expired' });
  }
  if (typeof password !== 'string' || password.length < 8) {
    return res.status(400).json({ error: 'Password must be at least 8 characters.' });
  }
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  const row = await PasswordReset.findOneAndDelete({ tokenHash }); // single use
  if (!row || row.expiresAt < new Date()) {
    return res.status(400).json({ error: 'Reset link is invalid or expired' });
  }
  const user = await User.findById(row.userId);
  if (!user) return res.status(400).json({ error: 'Reset link is invalid or expired' });
  const { publicJwk, wrappedPrivateKey } = await generateFreshIdentity(password);
  user.passwordHash = await bcrypt.hash(password, 12);
  user.publicKeyJwk = publicJwk;
  user.wrappedPrivateKey = wrappedPrivateKey;
  await user.save();
  return res.json({ ok: true });
});

// --------------------------------------------------- key backup ------------
// The browser uploads its password-wrapped private-key blob after login /
// signup so history follows the user to a new device. The server stores it
// opaque and never decrypts it; uploading replaces any previous backup.
// Best-effort from the client — a failed upload never blocks login.
router.post('/auth/key-backup', requireAuth, async (req, res) => {
  const blob = req.body || {};
  if (!isValidWrappedBlob(blob)) {
    return res.status(400).json({ error: 'Invalid key backup (expected {ciphertext, iv, salt}).' });
  }
  const user = await User.findByIdAndUpdate(req.user.sub, { wrappedPrivateKey: blob }, { new: true });
  if (!user) return res.status(404).json({ error: 'User not found' });
  return res.json({ ok: true });
});

router.get('/auth/key-backup', requireAuth, async (req, res) => {
  const user = await User.findById(req.user.sub);
  if (!user) return res.status(404).json({ error: 'User not found' });
  return res.json({ wrappedPrivateKey: user.wrappedPrivateKey || null });
});

// Key rotation: a user on a new device generates a fresh ECDH keypair and
// uploads the new public key here. Old rooms' wrapped keys were made for the
// old key, so a room member must re-wrap the room key for them (re-invite).
// Losing the old private key means old history cannot be decrypted — see README.
router.post('/auth/public-key', requireAuth, async (req, res) => {
  const { publicKeyJwk } = req.body || {};
  if (!publicKeyJwk || typeof publicKeyJwk !== 'object' || publicKeyJwk.kty !== 'EC') {
    return res.status(400).json({ error: 'publicKeyJwk must be an EC JWK object.' });
  }
  const user = await User.findByIdAndUpdate(
    req.user.sub, { publicKeyJwk }, { new: true },
  );
  if (!user) return res.status(404).json({ error: 'User not found' });
  return res.json({ user: selfUser(user) });
});

// ------------------------------------------------------- users (lookup) ----
// Needed for inviting: fetch someone's public key so the client can wrap the
// room key for them. Only public key material is ever returned.
router.get('/users/:username', requireAuth, async (req, res) => {
  const user = await User.findOne({ username: req.params.username.toLowerCase() });
  if (!user) return res.status(404).json({ error: 'User not found' });
  return res.json({ user: publicUser(user) });
});

// ---------------------------------------------------------------- rooms -----
router.get('/rooms', requireAuth, async (req, res) => {
  const rooms = await Room.find({ 'members.user': req.user.sub })
    .populate('members.user', 'username displayName avatarUrl publicKeyJwk')
    .sort({ createdAt: 1 });
  return res.json({ rooms: rooms.map((r) => roomShape(r, req.user.sub)) });
});

router.post('/rooms', requireAuth, async (req, res) => {
  const { name, wrappedRoomKey, inviteWrappedRoomKey } = req.body || {};
  if (typeof name !== 'string' || !name.trim()) {
    return res.status(400).json({ error: 'Room name is required.' });
  }
  if (typeof wrappedRoomKey !== 'string' || !wrappedRoomKey ||
      typeof inviteWrappedRoomKey !== 'string' || !inviteWrappedRoomKey) {
    return res.status(400).json({
      error: 'wrappedRoomKey and inviteWrappedRoomKey are required (generated in your browser).',
    });
  }
  // Retry on the (very unlikely) invite-code collision.
  let room = null;
  for (let attempt = 0; attempt < 5 && !room; attempt++) {
    try {
      room = await Room.create({
        name: name.trim().slice(0, 80),
        inviteCode: inviteCode(),
        inviteWrappedRoomKey,
        members: [{ user: req.user.sub, wrappedRoomKey, wrappedBy: req.user.sub }],
        createdBy: req.user.sub,
      });
    } catch (err) {
      if (err.code !== 11000) throw err;
    }
  }
  if (!room) return res.status(500).json({ error: 'Could not create room, please try again.' });
  await room.populate('members.user', 'username displayName avatarUrl publicKeyJwk');
  return res.status(201).json({ room: roomShape(room, req.user.sub) });
});

// Set the invite-code-wrapped room key. The invite code is generated by the
// server at creation, so the creator computes this wrap right after creating
// the room and posts it here. Creator only.
router.post('/rooms/:id/invite-key', requireAuth, async (req, res) => {
  const { inviteWrappedRoomKey } = req.body || {};
  if (!isObjectId(req.params.id)) return res.status(404).json({ error: 'Room not found' });
  const room = await Room.findById(req.params.id);
  if (!room) return res.status(404).json({ error: 'Room not found' });
  if (room.createdBy.toString() !== req.user.sub) {
    return res.status(403).json({ error: 'Only the room creator can set the invite key.' });
  }
  if (typeof inviteWrappedRoomKey !== 'string' || !inviteWrappedRoomKey) {
    return res.status(400).json({ error: 'inviteWrappedRoomKey is required.' });
  }
  room.inviteWrappedRoomKey = inviteWrappedRoomKey;
  await room.save();
  return res.json({ ok: true });
});

router.post('/rooms/join', requireAuth, async (req, res) => {
  const { inviteCode: code } = req.body || {};
  if (typeof code !== 'string' || !code.trim()) {
    return res.status(400).json({ error: 'Invite code is required.' });
  }
  const room = await Room.findOne({ inviteCode: code.trim().toUpperCase() });
  if (!room) return res.status(404).json({ error: 'No room with that invite code.' });
  if (isMember(room, req.user.sub)) {
    await room.populate('members.user', 'username displayName avatarUrl publicKeyJwk');
    return res.json({ room: roomShape(room, req.user.sub), alreadyMember: true });
  }
  // Membership first; the client unwraps the room key from
  // inviteWrappedRoomKey (it knows the code) and stores its own wrapped key
  // via POST /rooms/:id/wrapped-key.
  room.members.push({ user: req.user.sub, wrappedRoomKey: '', wrappedBy: null });
  await room.save();
  await room.populate('members.user', 'username displayName avatarUrl publicKeyJwk');
  return res.json({ room: roomShape(room, req.user.sub) });
});

router.get('/rooms/:id', requireAuth, async (req, res) => {
  const room = await loadRoomOr404(req, res);
  if (!room) return;
  if (!isMember(room, req.user.sub)) return res.status(403).json({ error: 'You are not a member of this room.' });
  return res.json({ room: roomShape(room, req.user.sub) });
});

router.get('/rooms/:id/members', requireAuth, async (req, res) => {
  const room = await loadRoomOr404(req, res);
  if (!room) return;
  if (!isMember(room, req.user.sub)) return res.status(403).json({ error: 'You are not a member of this room.' });
  return res.json({ members: roomShape(room, req.user.sub).members });
});

// Add a member by username. The caller wraps the room key for the new member
// in their browser first — the server just stores the wrapped key.
router.post('/rooms/:id/members', requireAuth, async (req, res) => {
  const { username, wrappedRoomKey } = req.body || {};
  const room = await loadRoomOr404(req, res);
  if (!room) return;
  if (!isMember(room, req.user.sub)) return res.status(403).json({ error: 'You are not a member of this room.' });
  if (typeof username !== 'string' || typeof wrappedRoomKey !== 'string' || !wrappedRoomKey) {
    return res.status(400).json({ error: 'username and wrappedRoomKey are required.' });
  }
  const target = await User.findOne({ username: username.toLowerCase().trim() });
  if (!target) return res.status(404).json({ error: 'User not found' });
  const existing = room.members.find((m) => m.user._id.toString() === target._id.toString());
  if (existing) {
    // Already a member (e.g. after a password reset made a fresh identity):
    // re-wrap their room key instead of rejecting them, so a room member
    // can restore their access without them leaving and rejoining.
    existing.wrappedRoomKey = wrappedRoomKey;
    existing.wrappedBy = req.user.sub;
    await room.save();
    await room.populate('members.user', 'username displayName avatarUrl publicKeyJwk');
    return res.json({ room: roomShape(room, req.user.sub) });
  }
  room.members.push({ user: target._id, wrappedRoomKey, wrappedBy: req.user.sub });
  await room.save();
  await room.populate('members.user', 'username displayName avatarUrl publicKeyJwk');
  return res.status(201).json({ room: roomShape(room, req.user.sub) });
});

// Store / replace my own wrapped room key (e.g. after re-wrapping on a new
// device, or if I joined before my keypair existed).
router.post('/rooms/:id/wrapped-key', requireAuth, async (req, res) => {
  const { wrappedRoomKey } = req.body || {};
  const room = await loadRoomOr404(req, res);
  if (!room) return;
  const member = room.members.find((m) => m.user._id.toString() === req.user.sub);
  if (!member) return res.status(403).json({ error: 'You are not a member of this room.' });
  if (typeof wrappedRoomKey !== 'string' || !wrappedRoomKey) {
    return res.status(400).json({ error: 'wrappedRoomKey is required.' });
  }
  member.wrappedRoomKey = wrappedRoomKey;
  member.wrappedBy = req.user.sub; // self-wrapped from here on
  await room.save();
  return res.json({ ok: true });
});

// ------------------------------------------------------------- messages -----
// Bodies are { ciphertext, iv } — both base64. No plaintext field exists.
router.get('/rooms/:id/messages', requireAuth, async (req, res) => {
  if (!isObjectId(req.params.id)) return res.status(404).json({ error: 'Room not found' });
  const room = await Room.findById(req.params.id);
  if (!room) return res.status(404).json({ error: 'Room not found' });
  if (!isMember(room, req.user.sub)) return res.status(403).json({ error: 'You are not a member of this room.' });
  const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 100, 1), 200);
  const messages = await Message.find({ room: room._id })
    .sort({ createdAt: 1 })
    .limit(limit)
    .populate('sender', 'username displayName');
  return res.json({
    messages: messages.map((m) => ({
      id: m._id.toString(),
      room: m.room.toString(),
      sender: { id: m.sender._id.toString(), username: m.sender.username, displayName: m.sender.displayName },
      ciphertext: m.ciphertext,
      iv: m.iv,
      createdAt: m.createdAt,
    })),
  });
});

router.post('/rooms/:id/messages', requireAuth, async (req, res) => {
  const { ciphertext, iv } = req.body || {};
  if (!isObjectId(req.params.id)) return res.status(404).json({ error: 'Room not found' });
  const room = await Room.findById(req.params.id);
  if (!room) return res.status(404).json({ error: 'Room not found' });
  if (!isMember(room, req.user.sub)) return res.status(403).json({ error: 'You are not a member of this room.' });
  if (typeof ciphertext !== 'string' || !ciphertext || typeof iv !== 'string' || !iv) {
    return res.status(400).json({ error: 'ciphertext and iv are required.' });
  }
  if (ciphertext.length > 20000 || iv.length > 64) {
    return res.status(413).json({ error: 'Message too large.' });
  }
  const message = await Message.create({ room: room._id, sender: req.user.sub, ciphertext, iv });
  const sender = await User.findById(req.user.sub);
  return res.status(201).json({
    message: {
      id: message._id.toString(),
      room: room._id.toString(),
      sender: { id: sender._id.toString(), username: sender.username, displayName: sender.displayName },
      ciphertext: message.ciphertext,
      iv: message.iv,
      createdAt: message.createdAt,
    },
  });
});

// ---------------------------------------------------------------- admin -----
// Owner-only controls. The owner is the user whose username matches the
// OWNER_USERNAME env var (see server/auth.js). Every endpoint here is 403
// for anyone else, including logged-in non-owners; 401 with no/bad token.
router.get('/admin/users', requireOwner, async (req, res) => {
  const users = await User.find().sort({ createdAt: 1 });
  return res.json({
    users: users.map((u) => ({
      id: u._id.toString(),
      username: u.username,
      displayName: u.displayName,
      createdAt: u.createdAt,
      isOwner: isOwnerUser(u.username),
    })),
  });
});

router.get('/admin/rooms', requireOwner, async (req, res) => {
  const rooms = await Room.find().sort({ createdAt: 1 });
  return res.json({
    rooms: rooms.map((r) => ({
      id: r._id.toString(),
      name: r.name,
      inviteCode: r.inviteCode,
      memberCount: r.members.length,
      createdAt: r.createdAt,
    })),
  });
});

// Delete a room and all of its messages. Members just lose the room.
router.delete('/admin/rooms/:id', requireOwner, async (req, res) => {
  if (!isObjectId(req.params.id)) return res.status(404).json({ error: 'Room not found' });
  const room = await Room.findById(req.params.id);
  if (!room) return res.status(404).json({ error: 'Room not found' });
  await Message.deleteMany({ room: room._id });
  await room.deleteOne();
  return res.json({ ok: true });
});

// Delete a user, their room memberships, and the messages they sent.
// (Their messages are removed too — otherwise room history would hold
// messages from a sender that no longer exists.) The owner cannot delete
// their own account.
router.delete('/admin/users/:id', requireOwner, async (req, res) => {
  if (req.params.id === req.user.sub) {
    return res.status(403).json({ error: 'You cannot delete your own account.' });
  }
  if (!isObjectId(req.params.id)) return res.status(404).json({ error: 'User not found' });
  const user = await User.findById(req.params.id);
  if (!user) return res.status(404).json({ error: 'User not found' });
  await Message.deleteMany({ sender: user._id });
  await Room.updateMany(
    { 'members.user': user._id },
    { $pull: { members: { user: user._id } } },
  );
  await user.deleteOne();
  return res.json({ ok: true });
});

module.exports = router;
