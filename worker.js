export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/api/presence") {
      const id = env.PRESENCE.idFromName("global-presence");
      return env.PRESENCE.get(id).fetch(request);
    }
    return env.ASSETS.fetch(request);
  }
};

export class PresenceRoom {
  constructor(ctx) {
    this.ctx = ctx;
  }

  async fetch(request) {
    const cors = {
      "Access-Control-Allow-Origin": new URL(request.url).origin,
      "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
      "Cache-Control": "no-store"
    };
    const reply = (data, status = 200) => new Response(JSON.stringify(data), {
      status,
      headers: { ...cors, "Content-Type": "application/json; charset=utf-8" }
    });
    if (request.method === "OPTIONS") return new Response(null, { headers: cors });

    const now = Date.now();
    const all = await this.ctx.storage.list({ prefix: "p:" });
    for (const [key, value] of all) {
      if (!value || now - value.at > 90000) await this.ctx.storage.delete(key);
    }

    if (request.method === "GET") {
      const fresh = await this.ctx.storage.list({ prefix: "p:" });
      return reply({ players: [...fresh.values()].sort((a, b) => a.nick.localeCompare(b.nick)) });
    }

    if (request.method === "POST" || request.method === "DELETE") {
      let body;
      try { body = await request.json(); } catch { return reply({ error: "Invalid JSON" }, 400); }
      const id = typeof body.id === "string" ? body.id.slice(0, 80) : "";
      if (!/^[a-zA-Z0-9_-]{4,80}$/.test(id)) return reply({ error: "Invalid player id" }, 400);
      if (request.method === "DELETE") {
        await this.ctx.storage.delete("p:" + id);
      } else {
        const nick = typeof body.nick === "string" ? body.nick.trim().slice(0, 20) : "";
        if (nick.length < 3) return reply({ error: "Invalid nickname" }, 400);
        await this.ctx.storage.put("p:" + id, { id, nick, at: now });
      }
      const fresh = await this.ctx.storage.list({ prefix: "p:" });
      return reply({ players: [...fresh.values()].sort((a, b) => a.nick.localeCompare(b.nick)) });
    }
    return reply({ error: "Method not allowed" }, 405);
  }
}
