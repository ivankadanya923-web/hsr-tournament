if (url.pathname.startsWith('/api/presence')) {
   const id = env.PRESENCE.idFromName('global-presence');
   return env.PRESENCE.get(id).fetch(request);
 }
 if (url.pathname.startsWith('/api/')) {
   const id = env.DATABASE.idFromName('hsr-global-database');
   return env.DATABASE.get(id).fetch(request);
 }
