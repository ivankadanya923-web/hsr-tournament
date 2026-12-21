(function(){
 'use strict';
 var token=localStorage.getItem('hsr_auth_token')||'';
 function req(path,opts){opts=opts||{};opts.headers=Object.assign({'Content-Type':'application/json'},opts.headers||{});if(token)opts.headers.Authorization='Bearer '+token;return fetch(path,opts).then(function(r){return r.json().catch(function(){return {}}).then(function(d){if(!r.ok)throw new Error(d.error||'Ошибка сервера');return d})})}

 var imgCache={};
 function imgUrl(id){
  if(imgCache[id])return imgCache[id];
  return imgCache[id]=fetch('/api/img/'+encodeURIComponent(id),{headers:{Authorization:'Bearer '+token}}).then(function(r){if(!r.ok)throw new Error('Фото недоступно');return r.blob()}).then(function(b){return URL.createObjectURL(b)}).catch(function(e){delete imgCache[id];throw e});
 }
 function compress(file){
  return new Promise(function(res,rej){
   var img=new Image(),u=URL.createObjectURL(file);
   img.onload=function(){
    URL.revokeObjectURL(u);
    var w=img.naturalWidth,h=img.naturalHeight,k=Math.min(1,1600/Math.max(w,h)),c=document.createElement('canvas');
    c.width=Math.max(1,Math.round(w*k));c.height=Math.max(1,Math.round(h*k));
    var x=c.getContext('2d');x.fillStyle='#fff';x.fillRect(0,0,c.width,c.height);x.drawImage(img,0,0,c.width,c.height);
    c.toBlob(function(b){b?res(b):rej(new Error('Не удалось обработать фото'))},'image/jpeg',0.82);
   };
   img.onerror=function(){URL.revokeObjectURL(u);rej(new Error('Не удалось прочитать изображение'))};
   img.src=u;
  });
 }
 function upload(file){
  return compress(file).then(function(blob){
   if(blob.size>1500000)throw new Error('Фото слишком большое даже после сжатия');
   return fetch('/api/upload',{method:'POST',headers:{'Content-Type':'image/jpeg',Authorization:'Bearer '+token},body:blob}).then(function(r){return r.json().catch(function(){return {}}).then(function(d){if(!r.ok)throw new Error(d.error||'Не удалось загрузить фото');return d})});
  });
 }
 var auth={register:function(n,p){return req('/api/auth/register',{method:'POST',body:JSON.stringify({nick:n,password:p})}).then(setSession)},login:function(n,p){return req('/api/auth/login',{method:'POST',body:JSON.stringify({nick:n,password:p})}).then(setSession)},me:function(){return req('/api/auth/me')},admin:function(p){return req('/api/auth/admin',{method:'POST',body:JSON.stringify({password:p})})},adminOut:function(){return req('/api/auth/adminout',{method:'POST'})},img:imgUrl,logout:function(){return req('/api/auth/logout',{method:'POST'}).catch(function(){}).then(function(){token='';localStorage.removeItem('hsr_auth_token');localStorage.removeItem('hsr_nick');localStorage.removeItem('hsr_me')})}};
 function setSession(d){token=d.token;localStorage.setItem('hsr_auth_token',token);localStorage.setItem('hsr_nick',d.user.nick);localStorage.setItem('hsr_me',d.user.id);return d.user}
 var PUBLIC_READ={duels:1,live:1};
 function snapshot(name,cb,err){var stopped=false,last='';if(!token&&!PUBLIC_READ[name]){return function(){}}function poll(){if(stopped)return;req('/api/db/'+encodeURIComponent(name)).then(function(r){var s=JSON.stringify(r.docs||{});if(s!==last){last=s;cb({docs:Object.keys(r.docs||{}).map(function(id){var v=r.docs[id];return{id:id,data:function(){return JSON.parse(JSON.stringify(v))}}})})}}).catch(function(e){if(err)err(e)}).finally(function(){if(!stopped)setTimeout(poll,2200)})}poll();return function(){stopped=true}}
 var db={collection:function(name){return{doc:function(id){return{set:function(data){return req('/api/db/'+encodeURIComponent(name)+'/'+encodeURIComponent(id),{method:'PUT',body:JSON.stringify(data)})},delete:function(){return req('/api/db/'+encodeURIComponent(name)+'/'+encodeURIComponent(id),{method:'DELETE'})}}},onSnapshot:function(cb,err){return snapshot(name,cb,err)}}}};
 window.HSRAuth=auth;
 window.claude={use:function(type){if(type==='db')return Promise.resolve(db);if(type==='user')return auth.me().then(function(r){var a=!!r.user.admin;return{id:function(){return Promise.resolve(r.user.id)},isOwner:function(){return Promise.resolve(a)},canEdit:function(){return Promise.resolve(a)}}});if(type==='assets')return Promise.resolve({upload:upload});return Promise.resolve(null)}};
})();
