import express from 'express';
import multer from 'multer';
import { DatabaseSync } from 'node:sqlite';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const PORT = process.env.PORT || 3000;
const INVITE = process.env.INVITE || '';                 // код приглашения (необязательно)
const MAX_MB = Number(process.env.MAX_MB || 500);        // лимит одного файла
const QUOTA_MB = Number(process.env.QUOTA_MB || 5000);   // лимит на пользователя
const DIR = path.resolve('data/files');
fs.mkdirSync(DIR, { recursive: true });

const db = new DatabaseSync('data/db.sqlite');
db.exec(`
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, login TEXT UNIQUE, hash TEXT, token TEXT UNIQUE);
CREATE TABLE IF NOT EXISTS sessions(sid TEXT PRIMARY KEY, user INTEGER, exp INTEGER);
CREATE TABLE IF NOT EXISTS folders(id INTEGER PRIMARY KEY, user INTEGER, parent INTEGER, name TEXT);
CREATE TABLE IF NOT EXISTS files(id TEXT PRIMARY KEY, user INTEGER, folder INTEGER, name TEXT, type TEXT, size INTEGER);`);
const one = (q, ...a) => db.prepare(q).get(...a);
const all = (q, ...a) => db.prepare(q).all(...a);
const run = (q, ...a) => db.prepare(q).run(...a);
const rnd = n => crypto.randomBytes(n).toString('base64url');
const TYPES = { '.png':'image/png', '.jpg':'image/jpeg', '.jpeg':'image/jpeg', '.gif':'image/gif',
  '.webp':'image/webp', '.mp4':'video/mp4', '.webm':'video/webm', '.mov':'video/quicktime' };

const app = express();
app.set('trust proxy', 1); // HTTPS и IP за прокси хостинга
app.use(express.json(), express.static('public'));
const fail = (res, code, error) => res.status(code).json({ error });

function hashPass(pass, salt = rnd(16)) {
  return salt + ':' + crypto.scryptSync(pass, salt, 32).toString('hex');
}
function startSession(res, user) {
  const sid = rnd(32);
  run('INSERT INTO sessions VALUES(?,?,?)', sid, user, Date.now() + 30 * 864e5);
  res.cookie('sid', sid, { httpOnly: true, sameSite: 'lax', maxAge: 30 * 864e5,
    secure: res.req.secure });
  res.json({ ok: true });
}
const sidOf = req => /(?:^|; )sid=([^;]+)/.exec(req.headers.cookie || '')?.[1] || '';

// защита от перебора паролей: 20 попыток за 10 минут с одного IP
const tries = new Map();
setInterval(() => tries.clear(), 600000).unref();
function limit(req, res, next) {
  const n = (tries.get(req.ip) || 0) + 1;
  tries.set(req.ip, n);
  n > 20 ? fail(res, 429, 'Слишком много попыток, подождите 10 минут') : next();
}

app.post('/api/register', limit, (req, res) => {
  const { password = '', invite = '' } = req.body || {};
  const login = String(req.body?.login || '').trim().toLowerCase();
  if (INVITE && invite !== INVITE) return fail(res, 403, 'Неверный код приглашения');
  if (login.length > 100 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(login) || String(password).length < 8)
    return fail(res, 400, 'Введите почту и пароль от 8 символов');
  if (one('SELECT 1 FROM users WHERE login=?', login)) return fail(res, 409, 'Эта почта уже зарегистрирована');
  const r = run('INSERT INTO users(login,hash,token) VALUES(?,?,?)', login, hashPass(String(password)), rnd(24));
  startSession(res, r.lastInsertRowid);
});
app.post('/api/login', limit, (req, res) => {
  const { login = '', password = '' } = req.body || {};
  const u = one('SELECT * FROM users WHERE login=?', String(login).trim().toLowerCase());
  if (!u || hashPass(String(password), u.hash.split(':')[0]) !== u.hash)
    return fail(res, 401, 'Неверная почта или пароль. Нет аккаунта? Нажмите «Создать аккаунт»');
  startSession(res, u.id);
});

// вход по cookie (сайт) или по токену (хелпер)
function auth(req, res, next) {
  const token = req.headers.authorization?.replace('Bearer ', '');
  req.user = token
    ? one('SELECT * FROM users WHERE token=?', token)
    : one('SELECT u.* FROM users u JOIN sessions s ON s.user=u.id WHERE s.sid=? AND s.exp>?', sidOf(req), Date.now());
  req.user ? next() : fail(res, 401, 'Нужно войти');
}
const ownFolder = (req, id) => !id || one('SELECT 1 FROM folders WHERE id=? AND user=?', id, req.user.id);
const used = id => one('SELECT COALESCE(SUM(size),0) s FROM files WHERE user=?', id).s;

app.post('/api/logout', (req, res) => {
  run('DELETE FROM sessions WHERE sid=?', sidOf(req));
  res.clearCookie('sid').json({ ok: true });
});
app.get('/api/list', auth, (req, res) => {
  const f = Number(req.query.folder) || 0, u = req.user.id;
  res.json({
    login: req.user.login, token: req.user.token, used: used(u), quota: QUOTA_MB * 1048576,
    parent: one('SELECT parent FROM folders WHERE id=? AND user=?', f, u)?.parent ?? 0,
    folders: all('SELECT id,name FROM folders WHERE user=? AND parent=? ORDER BY name', u, f),
    files: all('SELECT id,name,type,size FROM files WHERE user=? AND folder=? ORDER BY rowid DESC', u, f),
  });
});
app.post('/api/folders', auth, (req, res) => {
  const name = String(req.body?.name || '').trim().slice(0, 60);
  const parent = Number(req.body?.parent) || 0;
  if (!name || !ownFolder(req, parent)) return fail(res, 400, 'Введите название папки');
  run('INSERT INTO folders(user,parent,name) VALUES(?,?,?)', req.user.id, parent, name);
  res.json({ ok: true });
});
app.delete('/api/folders/:id', auth, (req, res) => {
  const id = Number(req.params.id);
  if (one('SELECT 1 FROM files WHERE folder=?', id) || one('SELECT 1 FROM folders WHERE parent=?', id))
    return fail(res, 400, 'Сначала очистите папку');
  run('DELETE FROM folders WHERE id=? AND user=?', id, req.user.id);
  res.json({ ok: true });
});

const upload = multer({
  limits: { fileSize: MAX_MB * 1048576, files: 1 },
  storage: multer.diskStorage({ destination: DIR,
    filename: (req, file, cb) => cb(null, rnd(9) + path.extname(file.originalname).toLowerCase()) }),
  fileFilter: (req, file, cb) => {
    const ok = Object.hasOwn(TYPES, path.extname(file.originalname).toLowerCase());
    cb(ok ? null : new Error('Можно только картинки и видео'), ok);
  },
});
app.post('/api/upload', auth, upload.single('file'), (req, res) => {
  const f = req.file;
  if (!f) return fail(res, 400, 'Нет файла');
  const folder = Number(req.query.folder) || 0;
  if (!ownFolder(req, folder) || used(req.user.id) + f.size > QUOTA_MB * 1048576) {
    fs.rmSync(f.path);
    return fail(res, 400, 'Нет такой папки или закончилось место');
  }
  const name = Buffer.from(f.originalname, 'latin1').toString('utf8');
  run('INSERT INTO files VALUES(?,?,?,?,?,?)', f.filename, req.user.id, folder, name,
    TYPES[path.extname(f.filename)], f.size);
  const base = process.env.BASE_URL || `${req.protocol}://${req.get('host')}`;
  res.json({ url: `${base}/v/${f.filename}`, direct: `${base}/f/${f.filename}` });
});
app.delete('/api/files/:id', auth, (req, res) => {
  const f = one('SELECT id FROM files WHERE id=? AND user=?', req.params.id, req.user.id);
  if (!f) return fail(res, 404, 'Файл не найден');
  run('DELETE FROM files WHERE id=?', f.id);
  fs.rmSync(path.join(DIR, f.id), { force: true });
  res.json({ ok: true });
});

// публичные ссылки
app.get('/f/:id', (req, res) => {
  const f = one('SELECT * FROM files WHERE id=?', req.params.id);
  if (!f) return res.sendStatus(404);
  res.set('X-Content-Type-Options', 'nosniff').type(f.type).sendFile(path.join(DIR, f.id));
});
app.get('/v/:id', (req, res) => {
  const f = one('SELECT * FROM files WHERE id=?', req.params.id);
  if (!f) return res.status(404).send('Файл удалён или не существует');
  const name = f.name.replace(/[&<>"]/g, c => `&#${c.charCodeAt(0)};`);
  const media = f.type.startsWith('video') ? `<video src="/f/${f.id}" controls autoplay muted></video>`
    : `<img src="/f/${f.id}" alt="${name}">`;
  res.send(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>${name} | PROVINCE DEMO</title>
<style>body{margin:0;background:#1d2126;color:#eee;font:16px sans-serif;text-align:center}
video,img{max-width:100%;max-height:85vh}a{color:#f2c230}</style>
${media}<p>${name} · <a href="/f/${f.id}" download>Скачать</a></p>`);
});

app.use((err, req, res, next) =>
  fail(res, 400, err.code === 'LIMIT_FILE_SIZE' ? `Файл больше ${MAX_MB} МБ` : err.message));
app.listen(PORT, () => console.log(`http://localhost:${PORT}`));
