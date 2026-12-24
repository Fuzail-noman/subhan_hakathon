import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import mongoose from 'mongoose';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import crypto from 'crypto';
import rateLimit from 'express-rate-limit';

const { Schema, model } = mongoose;
const str = max => ({ type: String, required: true, trim: true, maxlength: max });
const STATUSES = ['Submitted', 'Verified', 'Assigned', 'Delivered'];
const User = model('User', new Schema({ name: str(60), email: { ...str(120), unique: true, lowercase: true }, password: { type: String, required: true }, role: { type: String, default: 'user' } }));
const Entry = model('Entry', new Schema({
  ref: { type: String, unique: true }, user: { type: Schema.Types.ObjectId, ref: 'User' },
  type: { type: String, enum: ['donation', 'help', 'volunteer'], required: true },
  category: str(40), details: str(800), area: str(60), phone: str(20), useBefore: Date,
  status: { type: String, enum: STATUSES, default: 'Submitted' }
}, { timestamps: true }));

const app = express();
app.set('trust proxy', 1);
app.use(cors(), express.json({ limit: '20kb' }));
const wrap = fn => (req, res, next) => fn(req, res, next).catch(next);
const fail = (res, code, message) => res.status(code).json({ message });
const limit = max => rateLimit({ windowMs: 15 * 60 * 1000, max });
let conn;
const db = wrap(async (req, res, next) => {
  conn ||= mongoose.connect(process.env.MONGO_URI).catch(e => { conn = null; throw e; });
  await conn; next();
});
const auth = (req, res, next) => {
  try { req.user = jwt.verify((req.headers.authorization || '').slice(7), process.env.JWT_SECRET); next(); }
  catch { fail(res, 401, 'Please login'); }
};
const admin = wrap(async (req, res, next) => (await User.exists({ _id: req.user.id, role: 'admin' })) ? next() : fail(res, 403, 'Admins only'));
const session = u => ({ token: jwt.sign({ id: u.id }, process.env.JWT_SECRET, { expiresIn: '7d' }), user: { name: u.name, role: u.role } });

app.get('/', (req, res) => res.json({ message: 'HopeSphere API is running' }));
app.post('/api/auth/register', limit(20), db, wrap(async (req, res) => {
  const { name, email, password } = req.body;
  if (String(password || '').length < 8) return fail(res, 400, 'Password must be at least 8 characters');
  res.status(201).json(session(await User.create({ name, email, password: await bcrypt.hash(String(password), 10) })));
}));
app.post('/api/auth/login', limit(20), db, wrap(async (req, res) => {
  const u = await User.findOne({ email: String(req.body.email).toLowerCase() });
  if (!u || !(await bcrypt.compare(String(req.body.password), u.password))) return fail(res, 401, 'Wrong email or password');
  res.json(session(u));
}));
app.post('/api/entries', auth, limit(30), db, wrap(async (req, res) => {
  const { type, category, details, area, phone, useBefore } = req.body;
  if (type === 'donation' && category === 'Cooked food' && !(new Date(useBefore) > new Date()))
    return fail(res, 400, 'Cooked food needs a future use-before time');
  const e = await Entry.create({ type, category, details, area, phone, useBefore: useBefore || undefined, user: req.user.id, ref: 'HS-' + crypto.randomBytes(4).toString('hex').toUpperCase() });
  res.status(201).json({ ref: e.ref });
}));
app.get('/api/entries/mine', auth, db, wrap(async (req, res) => res.json(await Entry.find({ user: req.user.id }).sort('-createdAt'))));
// Public tracking: no phone, area or details
app.get('/api/entries/track/:ref', limit(60), db, wrap(async (req, res) => {
  const e = await Entry.findOne({ ref: req.params.ref.toUpperCase() }).select('ref type category status -_id');
  e ? res.json(e) : fail(res, 404, 'Nothing found with this number');
}));
app.get('/api/admin/entries', auth, db, admin, wrap(async (req, res) => res.json(await Entry.find().sort('-createdAt').limit(200))));
app.patch('/api/admin/entries/:ref', auth, db, admin, wrap(async (req, res) => {
  if (!STATUSES.includes(req.body.status)) return fail(res, 400, 'Invalid status');
  await Entry.updateOne({ ref: req.params.ref }, { status: req.body.status });
  res.json({ ok: true });
}));
app.use((err, req, res, next) => {
  console.error(err);
  if (err.code === 11000) return fail(res, 409, 'Email already registered');
  if (err.name === 'ValidationError' || err.name === 'CastError') return fail(res, 400, err.message);
  fail(res, 500, 'Server error');
});
export default app;
