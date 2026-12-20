const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...headers
    }
  });

const NAME = /^[\p{L}\p{N}_-]{3,20}$/u;
const COLL = /^[a-zA-Z0-9_-]{1,40}$/;
const DOC = /^[\p{L}\p{N}_:.-]{1,120}$/u;
const enc = new TextEncoder();

const b64 = b =>
  btoa(String.fromCharCode(...new Uint8Array(b)))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');

async function hashPassword(password, salt) {
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(password),
    'PBKDF2',
    false,
    ['deriveBits']
  );

  return b64(await crypto.subtle.deriveBits({
    name: 'PBKDF2',
    salt,
    iterations: 210000,
    hash: 'SHA-256'
  }, key, 256));
}

function validPassword(p) {
  return typeof p === 'string' && p.length >= 8 && p.length <= 128;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (
      url.pathname === '/api/presence' ||
      url.pathname.startsWith('/api/presence/')
    ) {
      const id = env.PRESENCE.idFromName('global-presence');
      return env.PRESENCE.get(id).fetch(request);
    }

    if (url.pathname.startsWith('/api/')) {
      const id = env.DATABASE.idFromName('hsr-global-database');
      return env.DATABASE.get(id).fetch(request);
    }

    return env.ASSETS.fetch(request);
  }
};

export class PresenceRoom {
  constructor(ctx) {
    this.ctx = ctx;
  }

  async fetch(request) {
    const now = Date.now();
    const all = await this.ctx.storage.list({ prefix: 'p:' });

    for (const [k, v] of all) {
      if (!v || now - v.at > 90000) {
        await this.ctx.storage.delete(k);
      }
    }

    if (request.method === 'GET') {
      const fresh = await this.ctx.storage.list({ prefix: 'p:' });

      return json({
        players: [...fresh.values()].sort(
          (a, b) => a.nick.localeCompare(b.nick)
        )
      });
    }

    if (
      request.method === 'POST' ||
      request.method === 'DELETE'
    ) {
      let b;

      try {
        b = await request.json();
      } catch {
        return json({ error: 'Некорректный запрос' }, 400);
      }

      const id = typeof b.id === 'string' ? b.id.slice(0, 80) : '';

      if (!/^[a-zA-Z0-9_-]{4,80}$/.test(id)) {
        return json({ error: 'Некорректный ID' }, 400);
      }

      if (request.method === 'DELETE') {
        await this.ctx.storage.delete('p:' + id);
      } else {
        const nick = typeof b.nick === 'string'
          ? b.nick.trim().slice(0, 20)
          : '';

        if (nick.length < 3) {
          return json({ error: 'Некорректный ник' }, 400);
        }

        await this.ctx.storage.put('p:' + id, {
          id,
          nick,
          at: now
        });
      }

      const fresh = await this.ctx.storage.list({ prefix: 'p:' });

      return json({ players: [...fresh.values()] });
    }

    return json({ error: 'Метод не поддерживается' }, 405);
  }
}

export class DatabaseRoom {
  constructor(ctx) {
    this.ctx = ctx;
  }

  async fetch(request) {
    const u = new URL(request.url);
    const p = u.pathname.split('/').filter(Boolean);

    if (p[1] === 'auth') {
      return this.auth(request, p[2]);
    }

    if (p[1] === 'db') {
      return this.database(request, p[2], p[3]);
    }

    return json({ error: 'Не найдено' }, 404);
  }

  async auth(req, action) {
    if (req.method !== 'POST' && action !== 'me') {
      return json({ error: 'Метод не поддерживается' }, 405);
    }

    if (action === 'register' || action === 'login') {
      let b;

      try {
        b = await req.json();
      } catch {
        return json({ error: 'Некорректный запрос' }, 400);
      }

      const nick = typeof b.nick === 'string'
        ? b.nick.normalize('NFKC').trim()
        : '';

      const password = b.password;

      if (!NAME.test(nick)) {
        return json({
          error: 'Ник должен содержать 3–20 букв, цифр, _ или -'
        }, 400);
      }

      if (!validPassword(password)) {
        return json({
          error: 'Пароль должен содержать от 8 до 128 символов'
        }, 400);
      }

      const key = 'user:' + nick.toLocaleLowerCase('und');
      let user;

      if (action === 'register') {
        user = await this.ctx.blockConcurrencyWhile(async () => {
          const existing = await this.ctx.storage.get(key);

          if (existing) return null;

          const salt = crypto.getRandomValues(new Uint8Array(16));
          const passHash = await hashPassword(password, salt);

          const created = {
            id: crypto.randomUUID(),
            nick,
            salt: b64(salt),
            passHash,
            created: Date.now()
          };

          await this.ctx.storage.put(key, created);

          return created;
        });

        if (!user) {
          return json({
            error: 'Этот ник уже занят. Выбери другой или войди в аккаунт.'
          }, 409);
        }
      } else {
        user = await this.ctx.storage.get(key);

        if (!user) {
          return json({ error: 'Неверный ник или пароль' }, 401);
        }

        let salt;

        try {
          const encoded = user.salt.replace(/-/g, '+').replace(/_/g, '/');
          salt = Uint8Array.from(
            atob(encoded),
            c => c.charCodeAt(0)
          );
        } catch {
          return json({ error: 'Ошибка данных аккаунта' }, 500);
        }

        const check = await hashPassword(password, salt);

        if (check !== user.passHash) {
          return json({ error: 'Неверный ник или пароль' }, 401);
        }
      }

      const token = b64(
        crypto.getRandomValues(new Uint8Array(32))
      );

      await this.ctx.storage.put('session:' + token, {
        uid: user.id,
        nick: user.nick,
        expires: Date.now() + 30 * 86400000
      });

      return json({
        user: {
          id: user.id,
          nick: user.nick
        },
        token
      });
    }

    const token = (req.headers.get('Authorization') || '')
      .replace(/^Bearer\s+/i, '');

    if (!token) {
      return json({ error: 'Не выполнен вход' }, 401);
    }

    const session = await this.ctx.storage.get('session:' + token);

    if (!session || session.expires < Date.now()) {
      if (session) {
        await this.ctx.storage.delete('session:' + token);
      }

      return json({ error: 'Сессия истекла' }, 401);
    }

    if (action === 'me' && req.method === 'GET') {
      return json({
        user: {
          id: session.uid,
          nick: session.nick
        }
      });
    }

    if (action === 'logout' && req.method === 'POST') {
      await this.ctx.storage.delete('session:' + token);
      return json({ ok: true });
    }

    return json({ error: 'Не найдено' }, 404);
  }

  async database(req, collection, docId) {
    const token = (req.headers.get('Authorization') || '')
      .replace(/^Bearer\s+/i, '');

    const session = token
      ? await this.ctx.storage.get('session:' + token)
      : null;

    if (!session || session.expires < Date.now()) {
      return json({ error: 'Требуется вход в аккаунт' }, 401);
    }

    if (!collection || !COLL.test(collection)) {
      return json({ error: 'Некорректная коллекция' }, 400);
    }

    const prefix = 'd:' + collection + ':';

    if (req.method === 'GET') {
      const docs = await this.ctx.storage.list({ prefix });
      const out = {};

      for (const [k, v] of docs) {
        out[k.slice(prefix.length)] = v;
      }

      return json({ docs: out });
    }

    if (!docId || !DOC.test(docId)) {
      return json({ error: 'Некорректный ID записи' }, 400);
    }

    const key = prefix + docId;

    if (req.method === 'DELETE') {
      await this.ctx.storage.delete(key);
      return json({ ok: true });
    }

    if (req.method === 'PUT' || req.method === 'POST') {
      let data;

      try {
        data = await req.json();
      } catch {
        return json({ error: 'Некорректный JSON' }, 400);
      }

      const raw = JSON.stringify(data);

      if (raw.length > 100000) {
        return json({ error: 'Запись слишком большая' }, 413);
      }

      if (
        data &&
        typeof data === 'object' &&
        typeof data.nick === 'string' &&
        data.nick.trim().toLocaleLowerCase('und') !==
          session.nick.toLocaleLowerCase('und')
      ) {
        return json({
          error: 'Нельзя записывать данные от имени другого аккаунта'
        }, 403);
      }

      if (collection === 'profiles' && docId !== session.uid) {
        return json({
          error: 'Можно изменять только свой профиль'
        }, 403);
      }

      if (
        ['presence', 'queue', 'entrants'].includes(collection) &&
        docId !== session.nick.toLocaleLowerCase('und')
      ) {
        return json({ error: 'Недопустимый ID игрока' }, 403);
      }

      await this.ctx.storage.put(key, data);

      return json({ ok: true });
    }

    return json({ error: 'Метод не поддерживается' }, 405);
  }
}
