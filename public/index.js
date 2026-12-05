const SCHEMA = [
 "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE NOT NULL, hash TEXT NOT NULL, salt TEXT NOT NULL, is_owner INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL)",
 "CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, created INTEGER NOT NULL)",
 "CREATE TABLE IF NOT EXISTS posts (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, body TEXT NOT NULL, created INTEGER NOT NULL)",
 "CREATE TABLE IF NOT EXISTS likes (post_id INTEGER NOT NULL, user_id INTEGER NOT NULL, PRIMARY KEY (post_id, user_id))",
 "CREATE TABLE IF NOT EXISTS comments (id INTEGER PRIMARY KEY AUTOINCREMENT, post_id INTEGER NOT NULL, user_id INTEGER NOT NULL, body TEXT NOT NULL, created INTEGER NOT NULL)",
 "CREATE TABLE IF NOT EXISTS follows (follower_id INTEGER NOT NULL, followee_id INTEGER NOT NULL, PRIMARY KEY (follower_id, followee_id))",
 "CREATE INDEX IF NOT EXISTS idx_comments_post ON comments(post_id)",
 "CREATE TABLE IF NOT EXISTS messages (id INTEGER PRIMARY KEY AUTOINCREMENT, from_id INTEGER NOT NULL, to_id INTEGER NOT NULL, body TEXT NOT NULL, created INTEGER NOT NULL, read INTEGER NOT NULL DEFAULT 0)",
 "CREATE TABLE IF NOT EXISTS notifications (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, text TEXT NOT NULL, created INTEGER NOT NULL, read INTEGER NOT NULL DEFAULT 0)",
 "CREATE INDEX IF NOT EXISTS idx_messages_to ON messages(to_id)",
 "CREATE INDEX IF NOT EXISTS idx_notifications_user ON notifications(user_id)"
];
let setup = null;
const ready = env => setup || (setup = env.DB.batch(SCHEMA.map(q => env.DB.prepare(q))));
const J = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { 'content-type': 'application/json' } });
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const dn = r => (r.is_owner ? 'The Coloured Conscious' : r.name);
const clean = (s, n) => String(s || '').trim().slice(0, n);
const notify = (env, uid, text) => env.DB.prepare('INSERT INTO notifications(user_id,text,created) VALUES(?,?,?)').bind(uid, text, Date.now()).run();

async function hashPw(pw, salt) {
  const k = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveBits']);
  return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: new TextEncoder().encode(salt), iterations: 100000 }, k, 256));
}
async function session(env, uid) {
  const t = hex(crypto.getRandomValues(new Uint8Array(24)));
  await env.DB.prepare('INSERT INTO sessions(token,user_id,created) VALUES(?,?,?)').bind(t, uid, Date.now()).run();
  return t;
}
async function whoami(req, env) {
  const t = (req.headers.get('authorization') || '').replace('Bearer ', '');
  if (!t) return null;
  return env.DB.prepare('SELECT u.id,u.name,u.is_owner FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=?').bind(t).first();
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url), p = url.pathname, m = req.method;
    if (!p.startsWith('/api/')) return env.ASSETS.fetch(req);
    try { await ready(env); } catch (e) { setup = null; return J({ error: 'Database setup failed. Check the database ID.' }, 500); }
    const body = m === 'POST' ? await req.json().catch(() => ({})) : {};
    const DB = env.DB;

    if (p === '/api/signup' || p === '/api/login') {
      const name = clean(body.name, 40), pw = String(body.password || '');
      if (p === '/api/signup') {
        if (name.length < 2 || pw.length < 8) return J({ error: 'Use a name of 2+ letters and a password of 8+ characters.' }, 400);
        const first = (await DB.prepare('SELECT COUNT(*) c FROM users').first()).c === 0;
        const salt = hex(crypto.getRandomValues(new Uint8Array(16)));
        try {
          const r = await DB.prepare('INSERT INTO users(name,hash,salt,is_owner,created) VALUES(?,?,?,?,?)').bind(name, await hashPw(pw, salt), salt, first ? 1 : 0, Date.now()).run();
          return J({ token: await session(env, r.meta.last_row_id) });
        } catch (e) { return J({ error: 'That name is already taken.' }, 409); }
      }
      const u = await DB.prepare('SELECT id,hash,salt FROM users WHERE name=?').bind(name).first();
      if (!u || (await hashPw(pw, u.salt)) !== u.hash) return J({ error: 'Wrong name or password.' }, 401);
      return J({ token: await session(env, u.id) });
    }

    const me = await whoami(req, env);
    if (!me) return J({ error: 'Please log in.' }, 401);

    if (p === '/api/me') return J({ id: me.id, dn: dn(me), is_owner: !!me.is_owner });

    if (p === '/api/feed') {
      const posts = (await DB.prepare('SELECT p.id,p.body,p.created,u.id uid,u.name,u.is_owner FROM posts p JOIN users u ON u.id=p.user_id ORDER BY p.id DESC LIMIT 50').all()).results;
      if (!posts.length) return J([]);
      const q = posts.map(() => '?').join(','), ids = posts.map(x => x.id);
      const likes = (await DB.prepare(`SELECT post_id,user_id FROM likes WHERE post_id IN (${q})`).bind(...ids).all()).results;
      const cms = (await DB.prepare(`SELECT c.post_id,c.body,u.name,u.is_owner FROM comments c JOIN users u ON u.id=c.user_id WHERE c.post_id IN (${q}) ORDER BY c.id`).bind(...ids).all()).results;
      return J(posts.map(x => ({
        id: x.id, body: x.body, created: x.created, dn: dn(x), is_owner: !!x.is_owner, mine: x.uid === me.id,
        likes: likes.filter(l => l.post_id === x.id).length, liked: likes.some(l => l.post_id === x.id && l.user_id === me.id),
        comments: cms.filter(c => c.post_id === x.id).map(c => ({ dn: dn(c), body: c.body })),
      })));
    }

    if (p === '/api/people') {
      const r = await DB.prepare('SELECT u.id,u.name,u.is_owner,(SELECT 1 FROM follows f WHERE f.follower_id=? AND f.followee_id=u.id) following,(SELECT COUNT(*) FROM follows WHERE followee_id=u.id) followers FROM users u ORDER BY u.is_owner DESC,u.id LIMIT 100').bind(me.id).all();
      return J(r.results.map(x => ({ id: x.id, dn: dn(x), is_owner: !!x.is_owner, following: !!x.following, followers: x.followers })));
    }

    if (m === 'POST' && p === '/api/posts') {
      const t = clean(body.body, 2000);
      if (!t) return J({ error: 'Write something first.' }, 400);
      await DB.prepare('INSERT INTO posts(user_id,body,created) VALUES(?,?,?)').bind(me.id, t, Date.now()).run();
      return J({ ok: true });
    }

    if (p === '/api/notifications') {
      const items = (await DB.prepare('SELECT id,text,created,read FROM notifications WHERE user_id=? ORDER BY id DESC LIMIT 30').bind(me.id).all()).results;
      const unread = (await DB.prepare('SELECT COUNT(*) c FROM notifications WHERE user_id=? AND read=0').bind(me.id).first()).c;
      return J({ items, unread });
    }
    if (m === 'POST' && p === '/api/notifications/read') {
      await DB.prepare('UPDATE notifications SET read=1 WHERE user_id=?').bind(me.id).run();
      return J({ ok: true });
    }
    if (p === '/api/inbox') {
      const r = await DB.prepare('SELECT u.id,u.name,u.is_owner,(SELECT body FROM messages WHERE (from_id=u.id AND to_id=?1) OR (from_id=?1 AND to_id=u.id) ORDER BY id DESC LIMIT 1) last,(SELECT COUNT(*) FROM messages WHERE from_id=u.id AND to_id=?1 AND read=0) unread FROM users u WHERE u.id IN (SELECT CASE WHEN from_id=?1 THEN to_id ELSE from_id END FROM messages WHERE from_id=?1 OR to_id=?1) ORDER BY (SELECT MAX(id) FROM messages WHERE (from_id=u.id AND to_id=?1) OR (from_id=?1 AND to_id=u.id)) DESC LIMIT 50').bind(me.id).all();
      return J(r.results.map(x => ({ id: x.id, dn: dn(x), last: x.last, unread: x.unread })));
    }

    let x;
    if ((x = p.match(/^\/api\/messages\/(\d+)$/))) {
      const id = +x[1];
      if (m === 'POST') {
        const t = clean(body.body, 2000);
        if (!t) return J({ error: 'Write a message first.' }, 400);
        if (id === me.id) return J({ error: 'You cannot message yourself.' }, 400);
        if (!(await DB.prepare('SELECT 1 a FROM users WHERE id=?').bind(id).first())) return J({ error: 'Person not found.' }, 404);
        await DB.prepare('INSERT INTO messages(from_id,to_id,body,created) VALUES(?,?,?,?)').bind(me.id, id, t, Date.now()).run();
        return J({ ok: true });
      }
      await DB.prepare('UPDATE messages SET read=1 WHERE from_id=? AND to_id=?').bind(id, me.id).run();
      const r = await DB.prepare('SELECT from_id,body,created FROM messages WHERE (from_id=? AND to_id=?) OR (from_id=? AND to_id=?) ORDER BY id DESC LIMIT 100').bind(me.id, id, id, me.id).all();
      return J(r.results.reverse().map(z => ({ mine: z.from_id === me.id, body: z.body, created: z.created })));
    }
    if ((x = p.match(/^\/api\/posts\/(\d+)\/like$/)) && m === 'POST') {
      const id = +x[1];
      const had = await DB.prepare('SELECT 1 a FROM likes WHERE post_id=? AND user_id=?').bind(id, me.id).first();
      await DB.prepare(had ? 'DELETE FROM likes WHERE post_id=? AND user_id=?' : 'INSERT INTO likes(post_id,user_id) VALUES(?,?)').bind(id, me.id).run();
      if (!had) { const o = await DB.prepare('SELECT user_id FROM posts WHERE id=?').bind(id).first(); if (o && o.user_id !== me.id) await notify(env, o.user_id, dn(me) + ' liked your post'); }
      return J({ ok: true });
    }
    if ((x = p.match(/^\/api\/posts\/(\d+)\/comments$/)) && m === 'POST') {
      const t = clean(body.body, 1000);
      if (!t) return J({ error: 'Write a comment first.' }, 400);
      await DB.prepare('INSERT INTO comments(post_id,user_id,body,created) VALUES(?,?,?,?)').bind(+x[1], me.id, t, Date.now()).run();
      const o = await DB.prepare('SELECT user_id FROM posts WHERE id=?').bind(+x[1]).first();
      if (o && o.user_id !== me.id) await notify(env, o.user_id, dn(me) + ' commented on your post');
      return J({ ok: true });
    }
    if ((x = p.match(/^\/api\/posts\/(\d+)$/)) && m === 'DELETE') {
      const id = +x[1];
      const row = await DB.prepare('SELECT user_id FROM posts WHERE id=?').bind(id).first();
      if (!row || (row.user_id !== me.id && !me.is_owner)) return J({ error: 'Not allowed.' }, 403);
      await DB.batch([DB.prepare('DELETE FROM posts WHERE id=?').bind(id), DB.prepare('DELETE FROM likes WHERE post_id=?').bind(id), DB.prepare('DELETE FROM comments WHERE post_id=?').bind(id)]);
      return J({ ok: true });
    }
    if ((x = p.match(/^\/api\/follow\/(\d+)$/)) && m === 'POST') {
      const id = +x[1];
      if (id === me.id) return J({ error: 'You cannot follow yourself.' }, 400);
      const had = await DB.prepare('SELECT 1 a FROM follows WHERE follower_id=? AND followee_id=?').bind(me.id, id).first();
      await DB.prepare(had ? 'DELETE FROM follows WHERE follower_id=? AND followee_id=?' : 'INSERT INTO follows(follower_id,followee_id) VALUES(?,?)').bind(me.id, id).run();
      if (!had) await notify(env, id, dn(me) + ' started following you');
      return J({ ok: true });
    }
    return J({ error: 'Not found.' }, 404);
  },
};
