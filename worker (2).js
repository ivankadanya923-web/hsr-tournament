const json = (data, status=200, headers={}) => new Response(JSON.stringify(data), {status, headers:{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store',...headers}});
const NAME = /^[\p{L}\p{N}_-]{3,20}$/u;
const COLL = /^[a-zA-Z0-9_-]{1,40}$/;
const DOC = /^[\p{L}\p{N}_:.-]{1,120}$/u;
const enc = new TextEncoder();
const ADMIN_ONLY = ['verdicts','padm','live'];
const PUBLIC_READ = ['duels','live'];
const SERVER_ONLY = ['tournaments','tentries','tchat']; // пишутся только через /api/tourney/*
const TID = /^[a-zA-Z0-9_-]{4,40}$/;
const lc = s => String(s).toLocaleLowerCase('und'); // нужны OBS-оверлею без входа в аккаунт
const MAX_IMG = 1500000;
const hex = b => [...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('');
async function same(a,b){
  const h=async x=>new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(String(x))));
  const [x,y]=await Promise.all([h(a),h(b)]);
  return crypto.subtle.timingSafeEqual(x,y);
}
function imgType(u){
  if(u[0]===0xFF&&u[1]===0xD8&&u[2]===0xFF)return 'image/jpeg';
  if(u[0]===0x89&&u[1]===0x50&&u[2]===0x4E&&u[3]===0x47)return 'image/png';
  if(u[0]===0x52&&u[1]===0x49&&u[2]===0x46&&u[3]===0x46&&u[8]===0x57&&u[9]===0x45&&u[10]===0x42&&u[11]===0x50)return 'image/webp';
  return '';
}
const b64 = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
async function hashPassword(password, salt) {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  return b64(await crypto.subtle.deriveBits({name:'PBKDF2',salt,iterations:100000,hash:'SHA-256'},key,256));
}
function validPassword(p){return typeof p==='string' && p.length>=8 && p.length<=128;}
export default {
 async fetch(request, env) {
  const url = new URL(request.url);
  if (url.pathname.startsWith('/api/')) {
   const id=env.DATABASE.idFromName('hsr-global-database');
   // DatabaseRoom routes requests using /api/auth/... and /api/db/...
   // Keep the /api prefix so its path parser sees auth/db in segment 2.
   return env.DATABASE.get(id).fetch(request);
  }
  if (url.pathname==='/shim.js') return env.ASSETS.fetch(request);
  return env.ASSETS.fetch(request);
 }
};

export class PresenceRoom {
 constructor(ctx){this.ctx=ctx;}
 async fetch(request){
  const now=Date.now(), all=await this.ctx.storage.list({prefix:'p:'});
  for(const [k,v] of all) if(!v||now-v.at>90000) await this.ctx.storage.delete(k);
  if(request.method==='GET'){const fresh=await this.ctx.storage.list({prefix:'p:'});return json({players:[...fresh.values()].sort((a,b)=>a.nick.localeCompare(b.nick))});}
  if(request.method==='POST'||request.method==='DELETE'){
   let b;try{b=await request.json();}catch{return json({error:'Некорректный запрос'},400);}
   const id=typeof b.id==='string'?b.id.slice(0,80):'';if(!/^[a-zA-Z0-9_-]{4,80}$/.test(id))return json({error:'Некорректный ID'},400);
   if(request.method==='DELETE')await this.ctx.storage.delete('p:'+id);
   else{const nick=typeof b.nick==='string'?b.nick.trim().slice(0,20):'';if(nick.length<3)return json({error:'Некорректный ник'},400);await this.ctx.storage.put('p:'+id,{id,nick,at:now});}
   const fresh=await this.ctx.storage.list({prefix:'p:'});return json({players:[...fresh.values()]});
  }
  return json({error:'Метод не поддерживается'},405);
 }
}

export class DatabaseRoom {
 constructor(ctx, env){this.ctx=ctx;this.env=env;}
 async fetch(request){
  const u=new URL(request.url), p=u.pathname.split('/').filter(Boolean);
  try{
   if(p[1]==='auth') return await this.auth(request,p[2]);
   if(p[1]==='db') return await this.database(request,p[2],p[3]);
   if(p[1]==='upload') return await this.upload(request);
   if(p[1]==='time') return json({now:Date.now()});
   if(p[1]==='tourney') return await this.tourney(request,p[2]);
   if(p[1]==='admin'&&p[2]==='users') return await this.users(request);
   if(p[1]==='img') return await this.image(request,p[2]);
  }catch(e){return json({error:'Ошибка сервера: '+(e&&e.message||e)},500);}
  return json({error:'Не найдено'},404);
 }
 async getSession(req){
  const token=(req.headers.get('Authorization')||'').replace(/^Bearer\s+/i,'');
  if(!token)return null;
  const s=await this.ctx.storage.get('session:'+token);
  if(!s)return null;
  if(s.expires<Date.now()){await this.ctx.storage.delete('session:'+token);return null;}
  s.token=token;
  return s;
 }
 isAdmin(s){return !!(s&&s.admin&&s.adminUntil>Date.now());}
 async auth(req, action){
  if(req.method!=='POST'&&action!=='me')return json({error:'Метод не поддерживается'},405);
  if(action==='register'||action==='login'){
   let b;try{b=await req.json();}catch{return json({error:'Некорректный запрос'},400);}
   const nick=typeof b.nick==='string'?b.nick.normalize('NFKC').trim():'';
   const password=b.password;
   if(!NAME.test(nick))return json({error:'Ник должен содержать 3–20 букв, цифр, _ или -'},400);
   if(!validPassword(password))return json({error:'Пароль должен содержать от 8 до 128 символов'},400);
   const key='user:'+nick.toLocaleLowerCase('und');
   let user;
   if(action==='register'){
    user=await this.ctx.blockConcurrencyWhile(async()=>{
     const existing=await this.ctx.storage.get(key);
     if(existing)return null;
     const salt=crypto.getRandomValues(new Uint8Array(16));
     const passHash=await hashPassword(password,salt);
     const created={id:crypto.randomUUID(),nick,salt:b64(salt),passHash,created:Date.now()};
     await this.ctx.storage.put(key,created);
     return created;
    });
    if(!user)return json({error:'Этот ник уже занят. Выбери другой или войди в аккаунт.'},409);
   }else{
    user=await this.ctx.storage.get(key);
    if(!user)return json({error:'Неверный ник или пароль'},401);
    const salt=Uint8Array.from(atob(user.salt.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
    const check=await hashPassword(password,salt);
    if(check!==user.passHash)return json({error:'Неверный ник или пароль'},401);
   }
   const token=b64(crypto.getRandomValues(new Uint8Array(32)));
   await this.ctx.storage.put('session:'+token,{uid:user.id,nick:user.nick,expires:Date.now()+30*86400000});
   return json({user:{id:user.id,nick:user.nick,admin:false},token});
  }
  const session=await this.getSession(req);
  if(!session)return json({error:'Не выполнен вход'},401);
  if(action==='me'&&req.method==='GET')return json({user:{id:session.uid,nick:session.nick,admin:this.isAdmin(session)}});
  if(action==='logout'&&req.method==='POST'){await this.ctx.storage.delete('session:'+session.token);return json({ok:true});}
  if(action==='adminout'&&req.method==='POST'){
   const {token,...rest}=session;rest.admin=false;rest.adminUntil=0;
   await this.ctx.storage.put('session:'+token,rest);return json({ok:true});
  }
  if(action==='admin'&&req.method==='POST'){
   const secret=this.env.ADMIN_PASSWORD;
   if(!secret)return json({error:'Пароль администратора не задан на сервере (секрет ADMIN_PASSWORD).'},503);
   const now=Date.now();
   let f=(await this.ctx.storage.get('adminfail'))||{n:0,first:0,until:0};
   if(f.until>now)return json({error:'Слишком много попыток. Подожди '+Math.ceil((f.until-now)/60000)+' мин.'},429);
   let b;try{b=await req.json();}catch{return json({error:'Некорректный запрос'},400);}
   const pw=typeof b.password==='string'?b.password.slice(0,128):'';
   if(!(await same(pw,secret))){
    if(now-f.first>900000){f.first=now;f.n=0;}
    f.n++;
    if(f.n>=8){f.until=now+600000;f.n=0;}
    await this.ctx.storage.put('adminfail',f);
    return json({error:'Неверный пароль администратора'},403);
   }
   await this.ctx.storage.delete('adminfail');
   const {token,...rest}=session;rest.admin=true;rest.adminUntil=now+12*3600000;
   await this.ctx.storage.put('session:'+token,rest);
   return json({ok:true,user:{id:session.uid,nick:session.nick,admin:true}});
  }
  return json({error:'Не найдено'},404);
 }
 async database(req, collection, docId){
  const session=await this.getSession(req);
  if(!collection||!COLL.test(collection))return json({error:'Некорректная коллекция'},400);
  if(!session&&!(req.method==='GET'&&PUBLIC_READ.includes(collection)))return json({error:'Требуется вход в аккаунт'},401);
  const admin=this.isAdmin(session), me=session?session.nick.toLocaleLowerCase('und'):'';
  const prefix='d:'+collection+':';
  if(req.method==='GET'){
   const docs=await this.ctx.storage.list({prefix});const out={};
   for(const [k,v] of docs){
    if(collection==='tchat'&&!admin&&!(v&&(v.p===me||v.o===me)))continue;
    out[k.slice(prefix.length)]=v;
   }
   return json({docs:out});
  }
  if(!docId||!DOC.test(docId))return json({error:'Некорректный ID записи'},400);
  const key=prefix+docId;
  const write=req.method==='DELETE'||req.method==='PUT'||req.method==='POST';
  if(write&&SERVER_ONLY.includes(collection))return json({error:'Эта коллекция меняется только через API турниров'},403);
  if(write&&ADMIN_ONLY.includes(collection)&&!admin)return json({error:'Только для администратора'},403);
  if(req.method==='DELETE'){
   if(!admin&&collection==='profiles'&&docId!==session.uid)return json({error:'Можно изменять только свой профиль'},403);
   if(!admin&&['presence','entrants'].includes(collection)&&docId!==me)return json({error:'Недопустимый ID игрока'},403);
   if(collection==='duels'){
    const old=await this.ctx.storage.get(key);
    const ids=((old&&old.proofs)||[]).map(x=>x&&x.id).filter(x=>typeof x==='string'&&/^[0-9a-f]{32}$/.test(x));
    for(const id of ids)await this.ctx.storage.delete('img:'+id);
    await this.ctx.storage.delete('d:verdicts:'+docId);
   }
   await this.ctx.storage.delete(key);return json({ok:true});
  }
  if(req.method==='PUT'||req.method==='POST'){
   const len=Number(req.headers.get('Content-Length')||0);if(len>100000)return json({error:'Запись слишком большая'},413);
   let data;try{data=await req.json();}catch{return json({error:'Некорректный JSON'},400);}
   const raw=JSON.stringify(data);if(raw.length>100000)return json({error:'Запись слишком большая'},413);
   if(!admin){
    if(data&&typeof data==='object'&&typeof data.nick==='string'&&data.nick.trim().toLocaleLowerCase('und')!==me)return json({error:'Нельзя записывать данные от имени другого аккаунта'},403);
    if(collection==='profiles'&&docId!==session.uid)return json({error:'Можно изменять только свой профиль'},403);
    if(['presence','queue','entrants'].includes(collection)&&docId!==me)return json({error:'Недопустимый ID игрока'},403);
   }
   await this.ctx.storage.put(key,data);return json({ok:true});
  }
  return json({error:'Метод не поддерживается'},405);
 }

 async users(req){
  const s=await this.getSession(req);
  if(!this.isAdmin(s))return json({error:'Только для администратора'},403);
  const all=await this.ctx.storage.list({prefix:'user:'});
  const users=[...all.values()].map(u=>({nick:u.nick})).sort((a,b)=>a.nick.localeCompare(b.nick));
  return json({users});
 }
 async newRoll(t,startAt){
  const es=[...(await this.ctx.storage.list({prefix:'d:tentries:'+t.id+'_'})).values()].filter(e=>e.confirmed&&!t.rolled.includes(e.k));
  if(!es.length)return null;
  const pick=es[crypto.getRandomValues(new Uint32Array(1))[0]%es.length];
  const names=es.map(e=>e.nick).sort(()=>crypto.getRandomValues(new Uint8Array(1))[0]-128).slice(0,40);
  t.rolled.push(pick.k);
  t.roll={seq:(t.roll?t.roll.seq:0)+1,k:pick.k,nick:pick.nick,pool:names,left:es.length-1,startedAt:startAt,spinMs:7000,deadline:startAt+7000+30000,confirmedAt:null,result:null};
  return t.roll;
 }
 async tourney(req,action){
  if(req.method!=='POST')return json({error:'Метод не поддерживается'},405);
  const session=await this.getSession(req);
  if(!session)return json({error:'Требуется вход в аккаунт'},401);
  let b;try{b=await req.json();}catch{b={};}
  if(!b||typeof b!=='object')b={};
  const S=this.ctx.storage, admin=this.isAdmin(session), me=lc(session.nick), now=Date.now();
  if(['save','delete','start','roll','result','finish'].includes(action)&&!admin)return json({error:'Только для администратора'},403);
  let t=null;
  if(action!=='save'){
   if(typeof b.t!=='string'||!TID.test(b.t))return json({error:'Некорректный турнир'},400);
   t=await S.get('d:tournaments:'+b.t);
   if(!t)return json({error:'Турнир не найден'},404);
  }
  const put=()=>S.put('d:tournaments:'+t.id,t);
  const ekey=t?'d:tentries:'+t.id+'_'+me:'';
  switch(action){
   case 'save':{
    const title=typeof b.title==='string'?b.title.trim().slice(0,80):'';
    if(!title)return json({error:'Укажи название турнира'},400);
    const desc=typeof b.desc==='string'?b.desc.trim().slice(0,600):'';
    const image=typeof b.image==='string'&&/^[0-9a-f]{32}$/.test(b.image)?b.image:'';
    const regOpenAt=Number(b.regOpenAt), startAt=Number(b.startAt);
    if(!isFinite(regOpenAt)||!isFinite(startAt)||regOpenAt<=0||startAt<=0)return json({error:'Укажи даты открытия записи и старта'},400);
    if(regOpenAt>startAt)return json({error:'Запись должна открываться раньше старта'},400);
    let opp=null;
    if(typeof b.opp==='string'&&b.opp.trim()){
     const u=await S.get('user:'+lc(b.opp.normalize('NFKC').trim()));
     if(!u)return json({error:'Пользователь-соперник не найден'},400);
     opp={k:lc(u.nick),nick:u.nick};
    }
    let doc;
    if(b.id){
     if(typeof b.id!=='string'||!TID.test(b.id))return json({error:'Некорректный турнир'},400);
     doc=await S.get('d:tournaments:'+b.id);
     if(!doc)return json({error:'Турнир не найден'},404);
     if(doc.status!=='scheduled')return json({error:'Менять можно только турнир, который ещё не начался'},409);
     if(doc.image&&doc.image!==image)await S.delete('img:'+doc.image);
     Object.assign(doc,{title,desc,image,regOpenAt,startAt,opp});
    }else{
     doc={id:'t'+hex(crypto.getRandomValues(new Uint8Array(6))),title,desc,image,regOpenAt,startAt,opp,status:'scheduled',created:now,roll:null,rolled:[],history:[]};
    }
    if(opp)await S.delete('d:tentries:'+doc.id+'_'+opp.k);
    await S.put('d:tournaments:'+doc.id,doc);
    return json({ok:true,id:doc.id});
   }
   case 'delete':{
    if(t.status==='live')return json({error:'Сначала заверши турнир'},409);
    if(t.image)await S.delete('img:'+t.image);
    for(const k of (await S.list({prefix:'d:tentries:'+t.id+'_'})).keys())await S.delete(k);
    for(const [k,v] of await S.list({prefix:'d:tchat:'}))if(v&&v.t===t.id)await S.delete(k);
    await S.delete('d:tournaments:'+t.id);
    return json({ok:true});
   }
   case 'start':{
    if(t.status!=='scheduled')return json({error:'Турнир уже начат или завершён'},409);
    t.status='live';t.startedAt=now;t.roll=null;await put();
    return json({ok:true});
   }
   case 'roll':{
    if(t.status!=='live')return json({error:'Турнир не идёт'},409);
    const r=t.roll, timedOut=!!r&&!r.confirmedAt&&!r.result&&now>r.deadline;
    if(r&&!r.result&&!timedOut&&!b.force)return json({error:'Раунд ещё идёт',code:'busy'},409);
    const prev=r&&!r.result?{seq:r.seq,nick:r.nick,outcome:timedOut?'timeout':'skipped',at:now}:null;
    if(!(await this.newRoll(t,now+3000)))return json({error:'Некого выкатывать: нет подтвердивших участие, которые ещё не выпадали'},409);
    if(prev)t.history.push(prev);
    await put();
    return json({ok:true,seq:t.roll.seq});
   }
   case 'result':{
    const r=t.roll;
    if(t.status!=='live'||!r||!r.confirmedAt||r.result)return json({error:'Сейчас нельзя определить победителя'},409);
    if(b.winner!=='host'&&b.winner!=='viewer')return json({error:'Выбери победителя'},400);
    r.result={winner:b.winner,at:now};
    t.history.push({seq:r.seq,nick:r.nick,winner:b.winner,host:t.opp?t.opp.nick:'',at:now});
    const finished={...r};
    const nr=b.next===false?null:await this.newRoll(t,now+10000);
    if(!nr)t.roll=finished;
    await put();
    return json({ok:true,next:!!nr});
   }
   case 'finish':{
    if(t.status!=='live')return json({error:'Турнир не идёт'},409);
    t.status='finished';t.finishedAt=now;await put();
    return json({ok:true});
   }
   case 'join':{
    if(t.status!=='scheduled')return json({error:'Запись закрыта'},409);
    if(now<t.regOpenAt)return json({error:'Запись ещё не открыта'},403);
    if(t.opp&&t.opp.k===me)return json({error:'Ты соперник в этом турнире'},403);
    if(!(await S.get(ekey)))await S.put(ekey,{t:t.id,k:me,nick:session.nick,at:now,confirmed:false});
    return json({ok:true});
   }
   case 'leave':{
    if(t.status!=='scheduled')return json({error:'Запись закрыта'},409);
    await S.delete(ekey);return json({ok:true});
   }
   case 'confirm':{
    if(t.status!=='scheduled')return json({error:'Подтверждение уже закрыто'},409);
    const e=await S.get(ekey);
    if(!e)return json({error:'Сначала запишись на турнир'},404);
    if(now<t.startAt-3600000)return json({error:'Подтверждение откроется за час до старта'},403);
    e.confirmed=true;e.confirmedAt=now;await S.put(ekey,e);
    return json({ok:true});
   }
   case 'accept':{
    const r=t.roll;
    if(t.status!=='live'||!r||r.k!==me||r.result)return json({error:'Сейчас тебя не вызывали'},403);
    if(r.confirmedAt)return json({ok:true});
    if(now<r.startedAt+r.spinMs-300)return json({error:'Рулетка ещё крутится'},409);
    if(now>r.deadline+1500)return json({error:'Время на подтверждение вышло'},403);
    r.confirmedAt=now;await put();
    return json({ok:true});
   }
   case 'chat':{
    const r=t.roll, text=typeof b.text==='string'?b.text.trim().slice(0,300):'';
    if(!text)return json({error:'Пустое сообщение'},400);
    if(t.status!=='live'||!r)return json({error:'Чат сейчас недоступен'},409);
    if(!admin&&me!==r.k&&!(t.opp&&t.opp.k===me))return json({error:'Нет доступа к чату'},403);
    const id='m'+hex(crypto.getRandomValues(new Uint8Array(8)));
    await S.put('d:tchat:'+id,{t:t.id,seq:r.seq,p:r.k,o:t.opp?t.opp.k:'',nick:session.nick,x:text,at:now});
    return json({ok:true});
   }
  }
  return json({error:'Не найдено'},404);
 }
 async upload(req){
  if(req.method!=='POST')return json({error:'Метод не поддерживается'},405);
  const session=await this.getSession(req);
  if(!session)return json({error:'Требуется вход в аккаунт'},401);
  const len=Number(req.headers.get('Content-Length')||0);
  if(len>MAX_IMG)return json({error:'Фото слишком большое (максимум 1.5 МБ после сжатия)'},413);
  const buf=await req.arrayBuffer();
  if(buf.byteLength<100)return json({error:'Пустой файл'},400);
  if(buf.byteLength>MAX_IMG)return json({error:'Фото слишком большое (максимум 1.5 МБ после сжатия)'},413);
  const type=imgType(new Uint8Array(buf,0,12));
  if(!type)return json({error:'Нужно изображение JPEG, PNG или WebP'},415);
  const ck='imgcount:'+session.uid, n=(await this.ctx.storage.get(ck))||0;
  if(n>=60&&!this.isAdmin(session))return json({error:'Лимит загрузок исчерпан'},429);
  const id=hex(crypto.getRandomValues(new Uint8Array(16)));
  await this.ctx.storage.put('img:'+id,{type,uid:session.uid,at:Date.now(),data:buf});
  await this.ctx.storage.put(ck,n+1);
  return json({id});
 }
 async image(req,id){
  if(req.method!=='GET')return json({error:'Метод не поддерживается'},405);
  const session=await this.getSession(req);
  if(!session)return json({error:'Требуется вход в аккаунт'},401);
  if(!id||!/^[0-9a-f]{32}$/.test(id))return json({error:'Некорректный ID'},400);
  const r=await this.ctx.storage.get('img:'+id);
  if(!r)return json({error:'Фото не найдено'},404);
  return new Response(r.data,{headers:{'Content-Type':r.type,'Cache-Control':'private, max-age=3600','X-Content-Type-Options':'nosniff'}});
 }
}
