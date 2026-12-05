const J = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { 'content-type': 'application/json' } });
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const dn = r => (r.is_owner ? 'The Coloured Conscious' : r.name);
const clean = (s, n) => String(s || '').trim().slice(0, n);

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

    let x;
    if ((x = p.match(/^\/api\/posts\/(\d+)\/like$/)) && m === 'POST') {
      const id = +x[1];
      const had = await DB.prepare('SELECT 1 a FROM likes WHERE post_id=? AND user_id=?').bind(id, me.id).first();
      await DB.prepare(had ? 'DELETE FROM likes WHERE post_id=? AND user_id=?' : 'INSERT INTO likes(post_id,user_id) VALUES(?,?)').bind(id, me.id).run();
      return J({ ok: true });
    }
    if ((x = p.match(/^\/api\/posts\/(\d+)\/comments$/)) && m === 'POST') {
      const t = clean(body.body, 1000);
      if (!t) return J({ error: 'Write a comment first.' }, 400);
      await DB.prepare('INSERT INTO comments(post_id,user_id,body,created) VALUES(?,?,?,?)').bind(+x[1], me.id, t, Date.now()).run();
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
      return J({ ok: true });
    }
    return J({ error: 'Not found.' }, 404);
  },
};
