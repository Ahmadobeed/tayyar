const enc=new TextEncoder(),hex=b=>[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('');
const sha=async t=>hex(await crypto.subtle.digest('SHA-256',enc.encode(t)));
const json=(o,s=200)=>new Response(JSON.stringify(o),{status:s,headers:{'content-type':'application/json','cache-control':'no-store'}});
async function sql(env,q,args=[]){
  const r=await fetch(env.TURSO_DATABASE_URL.replace('libsql://','https://')+'/v2/pipeline',{method:'POST',headers:{authorization:'Bearer '+env.TURSO_AUTH_TOKEN,'content-type':'application/json'},
    body:JSON.stringify({requests:[{type:'execute',stmt:{sql:q,args:args.map(v=>({type:'text',value:String(v)}))}},{type:'close'}]})});
  const x=(await r.json()).results[0];if(x.type!=='ok')throw Error(x.error.message);
  return x.response.result.rows.map(row=>row.map(c=>c.value));
}
const get=async(env,col,id)=>{const r=await sql(env,'SELECT data FROM docs WHERE col=? AND id=?',[col,id]);return r[0]?JSON.parse(r[0][0]):null};
const put=(env,col,id,v)=>sql(env,'INSERT OR REPLACE INTO docs VALUES(?,?,?)',[col,id,JSON.stringify(v)]);
const sign=async(env,o)=>{const p=btoa(JSON.stringify(o));return p+'.'+await sha(p+env.TURSO_AUTH_TOKEN+env.ADMIN_PASSWORD)};
async function auth(env,h){const[p,s]=(h||'').replace('Bearer ','').split('.');
  if(!s||s!==await sha(p+env.TURSO_AUTH_TOKEN+env.ADMIN_PASSWORD))return{};const t=JSON.parse(atob(p));return t.exp>Date.now()?t:{}}
async function login(env,b){
  const exp=Date.now()+365*864e5;
  if(b.mode==='admin')return b.pass===env.ADMIN_PASSWORD?json({token:await sign(env,{a:1,exp:Date.now()+864e5})}):json({},401);
  const rows=await sql(env,"SELECT id,data FROM docs WHERE col='companies'");
  for(const[id,d]of rows){const c=JSON.parse(d);if((c.user||c.name)!==b.user)continue;
    const h=await sha((c.salt||id)+b.pass);
    if(b.mode==='main'&&c.pass===h)return json({token:await sign(env,{c:id,exp}),id,me:{main:true}});
    const u=b.mode==='sub'&&(c.subs||[]).find(u=>u.hash===h&&!u.off);
    if(u){const devs=u.devs||[];if(!devs.includes(b.dev)){if(u.max>0&&devs.length>=u.max)return json({error:'وصل الفرع لأقصى عدد أجهزة.'},403);u.devs=[...devs,b.dev];await put(env,'companies',id,c)}
      return json({token:await sign(env,{c:id,u:u.id,exp}),id,me:{id:u.id,label:u.label,add:u.add,edit:u.edit,del:u.del}})}}
  return json({error:'اسم المستخدم أو كلمة المرور غير صحيحة.'},401);
}
async function register(env,b){
  if(!b.name||!b.user||String(b.pass).length<4)return json({error:'أكمل الحقول.'},400);
  const rows=await sql(env,"SELECT data FROM docs WHERE col='companies'");
  if(rows.some(([d])=>{const c=JSON.parse(d);return(c.user||c.name)===b.user}))return json({error:'اسم المستخدم محجوز.'},409);
  const h=await sha(String(b.code).trim().toUpperCase()),id=crypto.randomUUID().slice(0,12);
  if(!await get(env,'codes',h))return json({error:'كود التفعيل غير صحيح.'},403);
  try{await sql(env,"INSERT INTO docs VALUES('used',?,?)",[h,JSON.stringify({company:id})])}catch(e){return json({error:'الكود مستعمل.'},403)}
  await put(env,'companies',id,{name:b.name,user:b.user,pass:await sha(id+b.pass),subs:[],trial:false});
  return json({token:await sign(env,{c:id,exp:Date.now()+365*864e5}),id,me:{main:true}});
}
async function all(env,t,chat){
  const rows=await sql(env,'SELECT col,id,data FROM docs'),out=[];
  if(t.u){const r=rows.find(r=>r[0]==='companies'&&r[1]===t.c),u=r&&JSON.parse(r[2]).subs?.find(u=>u.id===t.u);if(!u||u.off)t={}}
  for(const[col,id,d]of rows){const v=JSON.parse(d);let ok=!!t.a||(col==='codes'&&id==='price');
    if(!ok&&col.startsWith('chats'))ok=!!chat&&(col==='chats'?id===chat:col==='chats/'+chat+'/m');
    if(!ok&&t.c)ok=((col==='companies'||col==='settings')&&id===t.c)||(col==='materials'&&v.company===t.c&&(!t.u||!v.by||v.by===t.u));
    if(!ok)continue;
    if(col==='companies'){delete v.pass;v.subs=(v.subs||[]).filter(u=>!t.u||u.id===t.u).map(({hash,...u})=>u)}
    out.push([col,id,v])}
  return json(out);
}
async function write(env,t,chat,{p,v}){
  const i=p.lastIndexOf('/'),col=p.slice(0,i),id=p.slice(i+1),old=await get(env,col,id),no=()=>json({},403);
  if(col==='companies'&&v&&old){ // keep hidden password hashes
    v={...old,...v,pass:v.pass||old.pass,subs:(v.subs||old.subs).map(u=>({...u,hash:u.hash||old.subs.find(x=>x.id===u.id)?.hash}))};
    if(!t.a){v.trial=old.trial;v.user=old.user;v.salt=old.salt}}
  if(!t.a){
    if(col.startsWith('chats')){if(!chat||!(col==='chats'?id===chat:col==='chats/'+chat+'/m')||(col!=='chats'&&(old||!v)))return no();if(v)v.admin=false}
    else if(!t.c)return no();
    else if(col==='companies'){if(t.u||id!==t.c||!old)return no()}
    else if(col==='settings'){if(id!==t.c)return no();
      if(t.u){const u=(await get(env,'companies',t.c))?.subs.find(u=>u.id===t.u);if(!u||u.off||!v)return no();v={cur:old?.cur||'USD',SYP:+v.SYP||0,TRY:+v.TRY||0}}}
    else if(col==='materials'){
      if((old&&old.company!==t.c)||(v&&v.company!==t.c))return no();
      if(t.u){const u=(await get(env,'companies',t.c))?.subs.find(u=>u.id===t.u);
        if(!u||u.off||!(v?(old?u.edit:u.add):u.del)||(old&&old.by&&old.by!==t.u))return no();if(v)v.by=old?old.by:t.u}}
    else return no();
  }
  if(v)await put(env,col,id,v);else await sql(env,'DELETE FROM docs WHERE col=? AND id=?',[col,id]);
  return json({});
}
export default{async fetch(req,env){
  const path=new URL(req.url).pathname;
  if(!path.startsWith('/api/'))return env.ASSETS?env.ASSETS.fetch(req):new Response('Not found',{status:404});
  try{
    await sql(env,'CREATE TABLE IF NOT EXISTS docs(col TEXT,id TEXT,data TEXT,PRIMARY KEY(col,id))');
    const t=await auth(env,req.headers.get('authorization')),chat=req.headers.get('x-chat');
    if(path==='/api/all')return all(env,t,chat);
    const b=await req.json();
    if(path==='/api/login')return login(env,b);
    if(path==='/api/register')return register(env,b);
    if(path==='/api/write')return write(env,t,chat,b);
    return json({},404);
  }catch(e){return json({error:'خطأ بالسيرفر: '+e.message},500)}
}};
