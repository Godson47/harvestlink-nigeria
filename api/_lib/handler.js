const { MongoClient, ObjectId } = require("mongodb");
const crypto = require("crypto");
let clientPromise;
let securityIndexesPromise;
async function ensureSecurityIndexes(db){
 if(!securityIndexesPromise)securityIndexesPromise=Promise.all([
  db.collection("media_upload_chunks").createIndex({expiresAt:1},{expireAfterSeconds:0,name:"media_upload_chunks_expiry_ttl"}),
  db.collection("security_rate_events").createIndex({createdAt:1},{expireAfterSeconds:86400,name:"security_rate_events_ttl"})
 ]).catch(e=>{console.error("Security TTL index setup failed",e?.message||e);securityIndexesPromise=null;});
 return securityIndexesPromise;
}
function dbClient(){ if(!clientPromise){clientPromise=new MongoClient(process.env.MONGODB_URI,{maxPoolSize:8,serverSelectionTimeoutMS:10000}).connect();} return clientPromise; }
const dbName=process.env.MONGODB_DB||"harvestlink";
const adminCookie="hl_admin", userCookie="hl_user";
function send(res,status,body){return res.status(status).json(body);}
function idFilter(id){return ObjectId.isValid(String(id||""))?{_id:new ObjectId(String(id))}:{_id:String(id)};}
function out(d){if(!d)return d;const {_id,passwordHash,...rest}=d;return {id:String(_id),...rest};}
function sign(payload){if(!process.env.ADMIN_SESSION_SECRET)throw new Error("Session secret missing");return crypto.createHmac("sha256",process.env.ADMIN_SESSION_SECRET).update(payload).digest("base64url");}
function token(data){const p=Buffer.from(JSON.stringify({...data,exp:Date.now()+8*60*60*1000})).toString("base64url");return p+"."+sign(p);}
function readCookie(req,name){const v=(req.headers.cookie||"").split(";").map(x=>x.trim()).find(x=>x.startsWith(name+"="));if(!v)return null;try{const t=decodeURIComponent(v.slice(name.length+1)).split(".");if(t.length!==2||sign(t[0])!==t[1])return null;const p=JSON.parse(Buffer.from(t[0],"base64url").toString());return p.exp>Date.now()?p:null;}catch{return null;}}
function setCookie(res,name,value,maxAge=28800){res.setHeader("Set-Cookie",name+"="+encodeURIComponent(value)+"; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age="+maxAge);}
function clearCookie(res,name){setCookie(res,name,"",0);}
async function audit(db,actor,action,entity,id,details={}){await db.collection("admin_audit_logs").insertOne({actorEmail:actor,action,entity,entityId:String(id||""),details,createdAt:new Date()});}
async function rateLimited(db,req,action,identity,limit,windowMs){
 const now=new Date(),since=new Date(now.getTime()-windowMs),forwarded=String(req.headers["x-real-ip"]||req.headers["x-forwarded-for"]||"").split(",")[0].trim();
 const ip=clean(forwarded||"unknown",100),who=clean(identity||"unknown",254).toLowerCase(),events=db.collection("security_rate_events");
 const [ipCount,whoCount]=await Promise.all([events.countDocuments({action,ip,createdAt:{$gte:since}}),events.countDocuments({action,identity:who,createdAt:{$gte:since}})]);
 await events.insertOne({action,ip,identity:who,createdAt:now});
 if(Math.random()<0.03)await events.deleteMany({createdAt:{$lt:new Date(now.getTime()-24*60*60*1000)}});
 return ipCount>=limit||whoCount>=limit;
}
function hashPassword(password,salt=crypto.randomBytes(16).toString("hex")){const hash=crypto.scryptSync(password,salt,64).toString("hex");return salt+":"+hash;}
function checkPassword(password,stored){if(!stored||!stored.includes(":"))return false;const [salt,hash]=stored.split(":");const candidate=crypto.scryptSync(password,salt,64);const actual=Buffer.from(hash,"hex");return candidate.length===actual.length&&crypto.timingSafeEqual(candidate,actual);}
function clean(v,max=250){return String(v??"").trim().slice(0,max);}
async function seedMarketData(db){
 const marker=await db.collection("system_settings").findOne({_id:"marketplace-seed-v1"});if(marker)return;
 const categories=db.collection("product_categories"),filters=db.collection("filter_definitions");
 if(await categories.countDocuments()===0)await categories.insertMany([
  {name:"Grains",description:"Rice, maize, sorghum and other grains",active:true,order:1},
  {name:"Vegetables",description:"Fresh vegetables and leafy greens",active:true,order:2},
  {name:"Roots & tubers",description:"Cassava, yam, potatoes and related crops",active:true,order:3},
  {name:"Fruits",description:"Fresh seasonal fruits",active:true,order:4},
  {name:"Legumes & pulses",description:"Beans, soybeans, groundnuts and pulses",active:true,order:5},
  {name:"Livestock & poultry",description:"Livestock and poultry products",active:true,order:6},
  {name:"Other produce",description:"Other agricultural products",active:true,order:7}
 ]);
 if(await filters.countDocuments()===0)await filters.insertMany([
  {name:"qualityGrade",label:"Quality grade",type:"select",options:["Premium","Grade A","Grade B","Standard"],subFilters:[],active:true,order:1},
  {name:"packaging",label:"Packaging",type:"select",options:["Bulk","Bag","Crate","Sack"],subFilters:[],active:true,order:2},
  {name:"productionMethod",label:"Production method",type:"select",options:["Conventional","Organic","Integrated"],subFilters:[],active:true,order:3}
 ]);
 await db.collection("system_settings").updateOne({_id:"marketplace-seed-v1"},{$setOnInsert:{createdAt:new Date()}},{upsert:true});
}
async function verifyTurnstile(req,tokenValue){if(!process.env.CF_TURNSTILE_SECRET_KEY)return !process.env.CF_TURNSTILE_SITE_KEY;if(!tokenValue)return false;try{const form=new URLSearchParams({secret:process.env.CF_TURNSTILE_SECRET_KEY,response:String(tokenValue)});const ip=req.headers["cf-connecting-ip"];if(ip)form.set("remoteip",String(ip));const r=await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify",{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:form.toString()});return (await r.json()).success===true;}catch(e){console.error("Turnstile verification failed",e);return false;}}
async function writeAdminAudit(db,req,entry){try{const h=req.headers||{},xff=String(h["x-forwarded-for"]||"").split(",")[0].trim();await db.collection("admin_audit_logs").insertOne({at:new Date(),adminEmail:entry.adminEmail||"unknown",adminId:entry.adminId||null,action:entry.action||"admin.request",path:String(entry.path||""),method:String(req.method||"GET"),status:entry.status||"success",ip:String(h["cf-connecting-ip"]||xff||"unknown").slice(0,80),country:String(h["cf-ipcountry"]||"unknown").slice(0,80),city:String(h["cf-ipcity"]||"unknown").slice(0,120),userAgent:String(h["user-agent"]||"").slice(0,400),details:entry.details||{}});}catch(e){console.error("Admin audit log write failed",e);}}
module.exports=async function handler(req,res,path){
 res.setHeader("Cache-Control","no-store");
 const method=req.method;
 if(path==="auth/turnstile-config"&&method==="GET")return send(res,200,{siteKey:process.env.CF_TURNSTILE_SITE_KEY||""});
 if(method==="OPTIONS")return res.status(204).end();
 // Authenticate admin independently from MongoDB so database connectivity cannot block sign-in.
 if(path==="admin/login"&&method==="POST"){
  if(!process.env.ADMIN_SESSION_SECRET)return send(res,503,{error:"Admin sessions are not configured. Check ADMIN_SESSION_SECRET in Vercel."});
  const b=req.body||{},email=clean(b.email,254).toLowerCase(),password=String(b.password||"");let matched=null;
  if(process.env.MONGODB_URI){try{const adminDb=(await dbClient()).db(dbName);if(await rateLimited(adminDb,req,"admin-login",email,8,15*60*1000)){await writeAdminAudit(adminDb,req,{adminEmail:email,action:"admin.login",status:"failed",path,details:{reason:"rate_limited",attemptNumber:9}});return send(res,429,{error:"Too many sign-in attempts. Please wait 15 minutes and try again."});}matched=await adminDb.collection("admin_accounts").findOne({email,active:{$ne:false}})}catch(e){console.error("Admin account lookup failed",e)}}
  let valid=matched?checkPassword(password,matched.passwordHash):false;
  if(!matched&&process.env.ADMIN_EMAIL&&process.env.ADMIN_PASSWORD){const expected=clean(process.env.ADMIN_EMAIL,254).toLowerCase(),ea=Buffer.from(email),eb=Buffer.from(expected),pa=Buffer.from(password),pb=Buffer.from(String(process.env.ADMIN_PASSWORD));valid=ea.length===eb.length&&crypto.timingSafeEqual(ea,eb)&&pa.length===pb.length&&crypto.timingSafeEqual(pa,pb)}
  let priorFailures=0;try{if(process.env.MONGODB_URI){const d=(await dbClient()).db(dbName),lastSuccess=await d.collection("admin_audit_logs").findOne({action:"admin.login",status:"success",adminEmail:email},{sort:{at:-1},projection:{at:1}});const since=lastSuccess?.at||new Date(0);priorFailures=await d.collection("admin_audit_logs").countDocuments({action:"admin.login",status:"failed",adminEmail:email,at:{$gt:since}});}}catch(e){console.error("Login history lookup failed",e?.message||e)}
  if(!valid){try{if(process.env.MONGODB_URI){const d=(await dbClient()).db(dbName);await writeAdminAudit(d,req,{adminEmail:email,action:"admin.login",status:"failed",path,details:{reason:"invalid_credentials",attemptNumber:priorFailures+1,attemptsToLogin:null}})}}catch(e){}return send(res,401,{error:"Invalid email or password."});}
  if(!await verifyTurnstile(req,b.turnstileToken)){try{if(process.env.MONGODB_URI){const d=(await dbClient()).db(dbName);await writeAdminAudit(d,req,{adminEmail:email,adminId:matched?String(matched._id):null,action:"admin.login",status:"failed",path,details:{reason:"turnstile_verification_failed",attemptNumber:priorFailures+1}})}}catch(e){}return send(res,403,{error:"Complete the Cloudflare security check and try again."});}
  setCookie(res,adminCookie,token({email,id:matched?String(matched._id):"primary",role:"admin",adminType:matched?.adminType||"primary"}));
  try{if(process.env.MONGODB_URI){const d=(await dbClient()).db(dbName);await writeAdminAudit(d,req,{adminEmail:email,adminId:matched?String(matched._id):"primary",action:"admin.login",status:"success",path,details:{adminType:matched?.adminType||"primary",attemptsToLogin:priorFailures+1,failedAttemptsBeforeSuccess:priorFailures}})}}catch(e){}
  return send(res,200,{ok:true,email,adminType:matched?.adminType||"primary"});
 }
 if(path==="admin/session"&&method==="GET"){const s=readCookie(req,adminCookie);return s&&(s.role==="admin"||s.role==="subadmin")?send(res,200,{authenticated:true,email:s.email,adminType:s.adminType||"primary"}):send(res,401,{authenticated:false});}
 if(path==="admin/logout"&&method==="POST"){clearCookie(res,adminCookie);return send(res,200,{ok:true});}
 if(!process.env.MONGODB_URI)return send(res,503,{error:"Database is not configured. Add MONGODB_URI in Vercel."});
 let db;
 try{
  db=(await dbClient()).db(dbName);
  await ensureSecurityIndexes(db);
  if(path==="admin/monitoring"&&method==="GET"){
   const session=readCookie(req,adminCookie);if(!session||!["admin","subadmin"].includes(session.role))return send(res,401,{error:"Administrator sign-in required."});
   await writeAdminAudit(db,req,{adminEmail:session.email,adminId:session.id,action:"admin.monitoring.view",path});
   const rows=await db.collection("admin_audit_logs").find({at:{$exists:true}}).sort({at:-1}).limit(500).toArray();
   return send(res,200,{events:rows.map(x=>({_id:String(x._id),at:x.at,adminEmail:x.adminEmail,action:x.action,path:x.path,method:x.method,status:x.status,ip:x.ip,country:x.country,city:x.city,userAgent:x.userAgent,details:x.details}))});
  }
  if(path.startsWith("admin/")&&method!=="OPTIONS"){
   const session=readCookie(req,adminCookie);if(session&&["admin","subadmin"].includes(session.role)&&path!=="admin/monitoring")await writeAdminAudit(db,req,{adminEmail:session.email,adminId:session.id,action:"admin.api",path,details:{queryKeys:Object.keys(req.query||{}).slice(0,20)}});
  }
  if(path==="health"&&method==="GET"){await db.command({ping:1});return send(res,200,{status:"ok",mongo:"connected"});}
  if(method==="POST"){
   const b=req.body||{},email=clean(b.email,254).toLowerCase();let config=null,identity=email||"anonymous";if(path==="media/chunk"||path==="media/finalize"){const uploadSession=readCookie(req,userCookie);identity=uploadSession?String(uploadSession.id):identity;}
   if(path==="auth/login")config={action:"user-login",limit:10,window:15*60*1000};
   else if(path==="auth/register")config={action:"user-register",limit:8,window:60*60*1000};
   else if(path==="auth/forgot-password")config={action:"password-reset",limit:4,window:60*60*1000};
   else if(path==="auth/reset-password")config={action:"password-reset-confirm",limit:8,window:60*60*1000};
   else if(path==="media/chunk"||path==="media/finalize")config={action:"media-upload",limit:40,window:60*1000};
   else if(path==="subscription/initialize")config={action:"subscription-init",limit:5,window:60*60*1000};
   if(config&&await rateLimited(db,req,config.action,identity,config.limit,config.window))return send(res,429,{error:"Too many requests. Please wait and try again."});
  }
  if(path==="auth/forgot-password"&&method==="POST"){
   const b=req.body||{},email=clean(b.email,254).toLowerCase();if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return send(res,400,{error:"Enter a valid email address."});
   const smtpConfigured=Boolean(process.env.SMTP_USER&&process.env.SMTP_PASS);const resendConfigured=Boolean(process.env.RESEND_API_KEY);if((!smtpConfigured&&!resendConfigured)||!process.env.APP_URL)return send(res,503,{error:"Password recovery email is not configured. Add SMTP_USER and SMTP_PASS (Gmail App Password) or RESEND_API_KEY, plus APP_URL, in Vercel."});
   const user=await db.collection("users").findOne({email});
   if(user){const raw=crypto.randomBytes(32).toString("hex"),tokenHash=crypto.createHash("sha256").update(raw).digest("hex"),expiresAt=new Date(Date.now()+30*60*1000);
    await db.collection("password_reset_tokens").deleteMany({email});await db.collection("password_reset_tokens").insertOne({email,userId:String(user._id),tokenHash,expiresAt,createdAt:new Date()});
    const url=process.env.APP_URL.replace(/\/$/,"")+"/reset-password.html?token="+raw;
     const emailHtml="<p>Reset your HarvestLink password using the link below. It expires in 30 minutes.</p><p><a href='"+url+"'>Reset password</a></p><p>If you did not request this, ignore this email.</p>";
     let mailOk=false;
    try{
     if(smtpConfigured){
      const nodemailer=require("nodemailer");
      const transporter=nodemailer.createTransport({host:process.env.SMTP_HOST||"smtp.gmail.com",port:Number(process.env.SMTP_PORT||465),secure:String(process.env.SMTP_SECURE||"true")==="true",auth:{user:process.env.SMTP_USER,pass:process.env.SMTP_PASS},connectionTimeout:10000,greetingTimeout:10000,socketTimeout:15000});
      await transporter.sendMail({from:process.env.SMTP_FROM||("HarvestLink Nigeria <"+process.env.SMTP_USER+">"),to:email,subject:"Reset your HarvestLink password",html:emailHtml,text:"Reset your HarvestLink password using this link (expires in 30 minutes): "+url+" If you did not request this, ignore this email."});
      mailOk=true;
     }else{
      const mail=await fetch("https://api.resend.com/emails",{method:"POST",headers:{"Authorization":"Bearer "+process.env.RESEND_API_KEY,"Content-Type":"application/json"},body:JSON.stringify({from:process.env.RESEND_FROM||"HarvestLink Nigeria <onboarding@resend.dev>",to:[email],subject:"Reset your HarvestLink password",html:emailHtml,text:"Reset your HarvestLink password using this link (expires in 30 minutes): "+url+" If you did not request this, ignore this email."})});
      if(!mail.ok){console.error("Password reset email failed",await mail.text());}
      else mailOk=true;
     }
    }catch(mailError){console.error("Password reset email delivery failed",mailError?.message||mailError);}
    if(!mailOk)console.error("Password recovery delivery failed; response kept generic to prevent account enumeration.");
   }
   return send(res,200,{ok:true,message:"If an account exists for that email, password reset instructions have been sent."});
  }
  if(path==="auth/reset-password"&&method==="POST"){
   const b=req.body||{},raw=clean(b.token,200),password=String(b.password||"");if(password.length<10)return send(res,400,{error:"Use a password with at least 10 characters."});if(!raw)return send(res,400,{error:"Reset token is required."});
   const tokenHash=crypto.createHash("sha256").update(raw).digest("hex"),entry=await db.collection("password_reset_tokens").findOne({tokenHash,expiresAt:{$gt:new Date()}});
   if(!entry)return send(res,400,{error:"This reset link is invalid or expired. Request a new one."});
   await db.collection("users").updateOne(idFilter(entry.userId),{$set:{passwordHash:hashPassword(password),updatedAt:new Date()}});await db.collection("password_reset_tokens").deleteMany({email:entry.email});return send(res,200,{ok:true,message:"Password updated."});
  }
  if(path==="auth/change-password"&&method==="POST"){
   const session=readCookie(req,userCookie);if(!session)return send(res,401,{error:"Sign in to change your password."});const b=req.body||{},user=await db.collection("users").findOne(idFilter(session.id));
   if(!user||!checkPassword(String(b.currentPassword||""),user.passwordHash))return send(res,401,{error:"Current password is incorrect."});const next=String(b.newPassword||"");if(next.length<10)return send(res,400,{error:"New password must contain at least 10 characters."});
   await db.collection("users").updateOne({_id:user._id},{$set:{passwordHash:hashPassword(next),updatedAt:new Date()}});return send(res,200,{ok:true,message:"Password changed successfully."});
  }


  // Authenticated chunked uploads keep each request below Vercel's JSON body limit.
  const mediaMatch=path.match(/^media\/([a-f0-9]{24})$/i);
  if(path==="media/chunk"&&method==="POST"){
   const session=readCookie(req,userCookie);if(!session)return send(res,401,{error:"Sign in before uploading media."});
   if(session.role!=="farmer")return send(res,403,{error:"Only farmer accounts can upload listing media."});
   const b=req.body||{},uploadId=clean(b.uploadId,80),index=Number(b.index),totalChunks=Number(b.totalChunks),size=Number(b.size),kind=clean(b.kind,20),mimeType=clean(b.mimeType,100),data=String(b.data||"");
   if(!/^[a-zA-Z0-9-]{12,80}$/.test(uploadId)||!Number.isInteger(index)||index<0||!Number.isInteger(totalChunks)||totalChunks<1||totalChunks>12||index>=totalChunks)return send(res,400,{error:"Invalid media upload chunk."});
   if(!["image","video"].includes(kind)||!(kind==="image"?/^image\/(jpeg|png|webp)$/i.test(mimeType):/^video\/(mp4|webm|quicktime)$/i.test(mimeType)))return send(res,400,{error:"Unsupported media format."});
   if(size<1||size>(kind==="video"?10*1024*1024:1024*1024))return send(res,413,{error:kind==="video"?"Video must be 10 MB or smaller.":"Each image must be 1 MB or smaller."});
   if(!/^[A-Za-z0-9+/=]+$/.test(data)||data.length>2200000)return send(res,400,{error:"Invalid or oversized upload chunk."});
   const userId=String(session.id),activeChunks=await db.collection("media_upload_chunks").find({userId,expiresAt:{$gt:new Date()}},{projection:{uploadId:1,size:1}}).toArray();
   const activeUploads=new Set(activeChunks.map(x=>x.uploadId));if(!activeUploads.has(uploadId)&&activeUploads.size>=10)return send(res,429,{error:"You have too many unfinished uploads. Finish or retry an existing upload first."});
   const sizes=new Map();for(const c of activeChunks)if(!sizes.has(c.uploadId))sizes.set(c.uploadId,Number(c.size)||0);const activeBytes=[...sizes.values()].reduce((n,x)=>n+x,0);if(!activeUploads.has(uploadId)&&activeBytes+size>30*1024*1024)return send(res,429,{error:"Your temporary upload quota is full. Finish an upload and try again."});
   await db.collection("media_upload_chunks").updateOne({uploadId,userId,index},{$set:{uploadId,userId,index,totalChunks,size,kind,mimeType,filename:clean(b.filename,180),data,updatedAt:new Date(),expiresAt:new Date(Date.now()+60*60*1000)}},{upsert:true});
   return send(res,200,{ok:true,index});
  }
  if(path==="media/finalize"&&method==="POST"){
   const session=readCookie(req,userCookie);if(!session)return send(res,401,{error:"Sign in before uploading media."});
   if(session.role!=="farmer")return send(res,403,{error:"Only farmer accounts can upload listing media."});
   const b=req.body||{},uploadId=clean(b.uploadId,80),chunks=await db.collection("media_upload_chunks").find({uploadId,userId:String(session.id)}).sort({index:1}).toArray();
   if(!chunks.length||chunks.length!==Number(b.totalChunks)||chunks.some((c,i)=>c.index!==i||c.totalChunks!==chunks.length))return send(res,400,{error:"Upload is incomplete. Please try again."});
   const first=chunks[0],totalBytes=first.size;if(first.kind==="video"&&(!Number.isFinite(Number(b.duration))||Number(b.duration)<=0||Number(b.duration)>60))return send(res,400,{error:"Product video must be 1 minute or shorter."});
   if(chunks.some(c=>c.size!==totalBytes||c.kind!==first.kind||c.mimeType!==first.mimeType))return send(res,400,{error:"Upload chunks do not match."});
   if(totalBytes<1||totalBytes>(first.kind==="video"?10*1024*1024:1024*1024))return send(res,413,{error:"Media file exceeds the allowed size."});
   const binary=Buffer.concat(chunks.map(c=>Buffer.from(c.data,"base64")));
   if(binary.length!==totalBytes)return send(res,400,{error:"Uploaded file size verification failed."});
   const asset={ownerId:String(session.id),kind:first.kind,mimeType:first.mimeType,filename:first.filename,size:binary.length,data:binary.toString("base64"),createdAt:new Date()};
   const inserted=await db.collection("media_assets").insertOne(asset);
   await db.collection("media_upload_chunks").deleteMany({uploadId,userId:String(session.id)});
   return send(res,201,{ok:true,id:String(inserted.insertedId),kind:asset.kind,size:asset.size});
  }
  if(mediaMatch&&method==="GET"){
   const asset=await db.collection("media_assets").findOne({_id:new ObjectId(mediaMatch[1])});if(!asset)return send(res,404,{error:"Media not found."});
   const userSession=readCookie(req,userCookie),adminSession=readCookie(req,adminCookie);
   const publicUse=await db.collection("listings").findOne({status:"active",$or:[{imageMediaIds:mediaMatch[1]},{videoMediaId:mediaMatch[1]}]});
   if(!publicUse&&String(userSession?.id||"")!==asset.ownerId&&adminSession?.role!=="admin")return send(res,403,{error:"Media is not public."});
   res.setHeader("Content-Type",asset.mimeType||"application/octet-stream");res.setHeader("Content-Length",String(asset.size));res.setHeader("Cache-Control",publicUse?"public, max-age=300":"private, no-store");res.setHeader("X-Content-Type-Options","nosniff");
   return res.status(200).send(Buffer.from(asset.data,"base64"));
  }

  if(path==="messages/open"&&method==="POST"){
   const session=readCookie(req,userCookie);if(!session)return send(res,401,{error:"Sign in as a buyer to contact a farmer."});
   if(session.role!=="buyer")return send(res,403,{error:"Only buyer accounts can start a farmer conversation."});
   const b=req.body||{},listingId=clean(b.listingId,24);
   if(!ObjectId.isValid(listingId))return send(res,400,{error:"Choose a valid produce listing."});
   const listing=await db.collection("listings").findOne({_id:new ObjectId(listingId),status:"active"});
   if(!listing)return send(res,404,{error:"This listing is no longer available."});
   const farmer=await db.collection("users").findOne({_id:new ObjectId(listing.sellerId),role:"farmer",status:"active",kycStatus:"approved",isVerified:true});
   if(!farmer)return send(res,404,{error:"Verified farmer profile is unavailable."});
   const filter={buyerId:String(session.id),sellerId:String(farmer._id),listingId:String(listing._id)};
   let convo=await db.collection("chat_conversations").findOne(filter);
   if(!convo){const row={...filter,buyerEmail:session.email,sellerName:clean(farmer.farmName||farmer.name,160),productName:clean(listing.name,160),createdAt:new Date(),updatedAt:new Date(),lastMessage:""};const r=await db.collection("chat_conversations").insertOne(row);convo={_id:r.insertedId,...row};}
   return send(res,200,{conversation:out(convo)});
  }
  if(path==="messages/inbox"&&method==="GET"){
   const session=readCookie(req,userCookie);if(!session)return send(res,401,{error:"Sign in to view messages."});
   const key=session.role==="farmer"?"sellerId":"buyerId";
   const rows=await db.collection("chat_conversations").find({[key]:String(session.id)}).sort({updatedAt:-1}).limit(100).toArray();
   return send(res,200,{conversations:rows.map(out)});
  }
  const chatMatch=path.match(/^messages\/([a-f0-9]{24})$/i);
  if(chatMatch&&method==="GET"){
   const session=readCookie(req,userCookie);if(!session)return send(res,401,{error:"Sign in to view this conversation."});
   const convo=await db.collection("chat_conversations").findOne({_id:new ObjectId(chatMatch[1])});if(!convo)return send(res,404,{error:"Conversation not found."});
   if(String(session.id)!==convo.buyerId&&String(session.id)!==convo.sellerId)return send(res,403,{error:"You are not a participant in this conversation."});
   const messages=await db.collection("chat_messages").find({conversationId:String(convo._id)}).sort({createdAt:1}).limit(500).toArray();
   return send(res,200,{conversation:out(convo),messages:messages.map(out)});
  }
  if(chatMatch&&method==="POST"){
   const session=readCookie(req,userCookie);if(!session)return send(res,401,{error:"Sign in to send a message."});
   const convo=await db.collection("chat_conversations").findOne({_id:new ObjectId(chatMatch[1])});if(!convo)return send(res,404,{error:"Conversation not found."});
   if(String(session.id)!==convo.buyerId&&String(session.id)!==convo.sellerId)return send(res,403,{error:"You are not a participant in this conversation."});
   const textBody=clean((req.body||{}).message,2000);if(!textBody)return send(res,400,{error:"Write a message first."});
   const row={conversationId:String(convo._id),buyerId:convo.buyerId,sellerId:convo.sellerId,senderId:String(session.id),senderRole:session.role,senderEmail:session.email,message:textBody,createdAt:new Date()};
   const inserted=await db.collection("chat_messages").insertOne(row);
   await db.collection("chat_conversations").updateOne({_id:convo._id},{$set:{lastMessage:textBody.slice(0,180),lastSenderRole:session.role,updatedAt:new Date()}});
   return send(res,201,{ok:true,message:out({_id:inserted.insertedId,...row})});
  }
  if(path==="filters"&&method==="GET"){await seedMarketData(db);const rows=await db.collection("filter_definitions").find({active:{$ne:false}}).sort({order:1,name:1}).toArray();return send(res,200,{filters:rows.map(out)});}
  if(path==="categories"&&method==="GET"){await seedMarketData(db);const rows=await db.collection("product_categories").find({active:{$ne:false}}).sort({order:1,name:1}).toArray();return send(res,200,{categories:rows.map(out)});}
  if(path==="listings"&&method==="GET"){
   const activeSubs=await db.collection("subscriptions").find({status:"active",expiresAt:{$gt:new Date()}}).toArray();const paidIds=[...new Set(activeSubs.map(x=>String(x.userId)))];
   const rows=await db.collection("listings").find({status:"active",sellerId:{$in:paidIds}}).sort({createdAt:-1}).limit(100).toArray();
   const verified=await db.collection("users").find({role:"farmer",status:"active",kycStatus:"approved",isVerified:true,_id:{$in:paidIds.filter(x=>ObjectId.isValid(x)).map(x=>new ObjectId(x))}},{projection:{name:1,farmName:1,storeId:1}}).toArray();
   const names=new Set(verified.flatMap(u=>[u.name,u.farmName].filter(Boolean).map(n=>String(n).trim().toLowerCase())));const storeIds=new Map(verified.flatMap(u=>[u.name,u.farmName].filter(Boolean).map(n=>[String(n).trim().toLowerCase(),u.storeId||""])));
   return send(res,200,{listings:rows.map(x=>({...out(x),storeId:storeIds.get(String(x.sellerName||"").trim().toLowerCase())||"",imageUrls:(x.imageMediaIds||[]).map(id=>"/api?path=media/"+id),videoUrl:x.videoMediaId?"/api?path=media/"+x.videoMediaId:null,isVerified:names.has(String(x.sellerName||"").trim().toLowerCase())}))});
  }
  if(path==="farmers"&&method==="GET"){
   // The public verified-farmer directory is based on approved KYC and active accounts.
   // Subscription requirements remain enforced separately for listings and store access.
   const rows=await db.collection("users").find({role:"farmer",status:"active",kycStatus:"approved",isVerified:true},{projection:{name:1,farmName:1,storeId:1,address:1,landmark:1,city:1,lga:1,state:1,country:1,pincode:1,location:1,crops:1,profileImageUrl:1,verifiedAt:1,createdAt:1}}).sort({verifiedAt:-1}).limit(100).toArray();
   return send(res,200,{farmers:rows.map(out)});
  }
  if(path.startsWith("store/")&&method==="GET"){
   const storeId=clean(path.slice(6),40).toUpperCase();const farmer=await db.collection("users").findOne({storeId,role:"farmer",status:"active",kycStatus:"approved",isVerified:true});if(!farmer)return send(res,404,{error:"Verified farmer store not found."});const sub=await db.collection("subscriptions").findOne({userId:String(farmer._id),status:"active",expiresAt:{$gt:new Date()}});if(!sub)return send(res,404,{error:"This store is not currently open."});const listings=await db.collection("listings").find({sellerId:String(farmer._id),status:"active"}).sort({createdAt:-1}).limit(200).toArray();
   const publicFarmer={id:String(farmer._id),name:farmer.name||"",farmName:farmer.farmName||"",storeId:farmer.storeId||"",address:farmer.address||"",landmark:farmer.landmark||"",city:farmer.city||"",lga:farmer.lga||"",state:farmer.state||"",country:farmer.country||"",location:farmer.location||"",crops:farmer.crops||"",profileImageUrl:farmer.profileImageUrl||"",verifiedAt:farmer.verifiedAt||null,createdAt:farmer.createdAt||null};
   return send(res,200,{farmer:publicFarmer,listings:listings.map(x=>({...out(x),imageUrls:(x.imageMediaIds||[]).map(id=>"/api?path=media/"+id),videoUrl:x.videoMediaId?"/api?path=media/"+x.videoMediaId:null,isVerified:true}))});
  }
  if(path==="farmer/certificate"&&method==="GET"){
   const session=readCookie(req,userCookie);if(!session)return send(res,401,{error:"Sign in first."});if(session.role!=="farmer")return send(res,403,{error:"Farmer accounts only."});const farmer=await db.collection("users").findOne(idFilter(session.id));if(!farmer||farmer.kycStatus!=="approved"||farmer.isVerified!==true||!farmer.storeId)return send(res,403,{error:"Your certificate becomes available after administrator approval."});
   const escPdf=v=>String(v||"").normalize("NFKD").replace(/[^\x20-\x7E]/g,"").replace(/([\\()])/g,"\\$1");
   const issueDate=new Date().toLocaleDateString("en-GB",{day:"2-digit",month:"short",year:"numeric"}).toUpperCase();
   const approvalDate=new Date(farmer.verifiedAt||farmer.updatedAt||farmer.createdAt).toLocaleDateString("en-GB");
   const address=[farmer.address,farmer.landmark,farmer.city,farmer.lga,farmer.state,farmer.country,farmer.pincode].filter(Boolean).join(", ");
   const wrap=(value,max=78)=>{const words=String(value||"").split(/\s+/);const rows=[];let row="";for(const word of words){if(row&&((row+" "+word).length>max)){rows.push(row);row=word;}else row=row?row+" "+word:word;}if(row)rows.push(row);return rows;};
   const lines=[];
   const add=(txt,x,y,size,font="F1")=>lines.push({txt,x,y,size,font});
   // Times-style typography, consistent left alignment and a clear formal hierarchy.
   add("CERTIFICATE OF FARMER VERIFICATION",55,675,17,"F2");
   add("This is to certify that",55,657,12);
   add(farmer.farmName||farmer.name||"Verified farmer",55,625,22,"F2");
   add("Farm / cooperative: "+(farmer.farmName||"Not provided"),55,588,12);
   add("Farmer Store ID: "+farmer.storeId,55,563,12);
   add("Registered address:",55,534,11,"F2");
   wrap(address||"Not provided",92).slice(0,3).forEach((line,i)=>add(line,55,516-i*14,10));
   add("has completed the HarvestLink Nigeria farmer verification review.",55,462,11);
   add("The farm is approved to offer agricultural products through the HarvestLink marketplace.",55,438,10);
   add("This certificate confirms platform verification only; it is not a government-issued licence.",55,414,9);
   add("Approval date: "+approvalDate,55,373,11);
   add("Certificate issue date: "+issueDate,55,350,11);
   add("HarvestLink Nigeria | Verification and Marketplace Operations",55,78,9);
   // HarvestLink logo lockup in the top-left: green leaf, golden sun, tractor, field rows and wordmark.
   let stream="0 0 0 RG 1 w 28 790 m 567 790 l S ";
   stream+="q 0.20 0.43 0.10 rg 44 739 m 27 754 31 777 52 783 c 67 787 83 780 97 772 c 81 773 65 768 58 758 c 76 764 91 771 106 781 c 98 758 78 741 57 738 c f Q ";
   stream+="q 0.16 0.39 0.10 rg 59 750 m 69 761 85 768 99 774 c 86 771 72 763 59 750 c f Q ";
   stream+="q 0.98 0.72 0.02 rg 70 754 16 16 re f Q ";
   stream+="q 0.98 0.72 0.02 RG 1.6 w 78 774 m 78 779 l S 67 771 m 64 775 l S 89 771 m 92 775 l S 62 758 m 57 759 l S 92 758 m 97 759 l S Q ";
   stream+="q 0.36 0.61 0.12 rg 37 744 m 59 752 88 748 111 739 l 52 737 l f 0.58 0.72 0.20 rg 40 739 m 66 744 91 740 114 733 l 49 732 l f Q ";
   stream+="q 0.03 0.24 0.10 rg 45 747 15 10 re f 45 757 m 45 766 l 54 766 l 59 757 l f 0.03 0.24 0.10 rg 57 750 19 5 re f 47 747 5 5 re f 65 747 5 5 re f Q ";
   stream+="0.12 0.35 0.13 rg BT /F2 20 Tf 126 759 Td (HarvestLink) Tj ET ";
   stream+="0.12 0.35 0.13 rg BT /F2 7 Tf 164 741 Td (N  I  G  E  R  I  A) Tj ET ";
   stream+="0.12 0.35 0.13 RG 0.8 w 126 735 m 151 735 l S 0.12 0.35 0.13 RG 0.8 w 286 735 m 311 735 l S ";
   // Compact blue office-ink seal: smaller double rings with a generous gap, no flower/sprout emblem.
   // Blue-only stamp ink; no filled background so the paper remains visible through the seal.
   stream+="q 0.04 0.20 0.62 RG 2.2 w 475 244 m 443 244 418 269 418 301 c 418 333 443 358 475 358 c 507 358 532 333 532 301 c 532 269 507 244 475 244 c S Q ";
   stream+="q 0.04 0.20 0.62 RG 1.35 w 475 256 m 450 256 430 276 430 301 c 430 326 450 346 475 346 c 500 346 520 326 520 301 c 520 276 500 256 475 256 c S Q ";
   // Place the seal wording on circular baselines in the annular space between the two rings.
   // Each character is rotated to follow the tangent of the circle, like a traditional office seal.
   const arcText=(label,radius,startDeg,endDeg,fontSize,reverse=false)=>{
    const chars=[...label];const weights=chars.map(ch=>ch===" "?0.52:0.72);const total=weights.reduce((a,b)=>a+b,0);let cursor=0;let out="";
    for(let i=0;i<chars.length;i++){
     const fraction=(cursor+weights[i]/2)/total;cursor+=weights[i];
     const deg=startDeg+(endDeg-startDeg)*fraction;const theta=deg*Math.PI/180;
     const x=475+radius*Math.cos(theta),y=301+radius*Math.sin(theta);
     const rot=(reverse?deg-270:deg-90)*Math.PI/180;
     const a=Math.cos(rot).toFixed(5),b=Math.sin(rot).toFixed(5),c=(-Math.sin(rot)).toFixed(5),d=Math.cos(rot).toFixed(5);
     out+="BT /F2 "+fontSize+" Tf "+a+" "+b+" "+c+" "+d+" "+x.toFixed(2)+" "+y.toFixed(2)+" Tm ("+escPdf(chars[i])+") Tj ET ";
    }
    return out;
   };
   stream+="q 0.04 0.20 0.62 rg "+arcText("HARVESTLINK",51.5,150,30,7.2,false)+" Q ";
   stream+="q 0.04 0.20 0.62 rg "+arcText("OFFICIAL STAMP",51.5,210,330,6.4,true)+" Q ";
   // Issue date stays horizontal and centered in the open inner circle.
   stream+="q 0.04 0.20 0.62 rg BT /F2 6.5 Tf 439 297 Td (ISSUED "+escPdf(issueDate)+") Tj ET Q ";
   stream+="q 0.04 0.20 0.62 rg BT /F2 10 Tf 421 297 Td (*) Tj ET BT /F2 10 Tf 524 297 Td (*) Tj ET Q ";
   // Subtle broken ink-edge marks mimic a real rubber stamp impression without obscuring text.
   stream+="q 0.04 0.20 0.62 RG 0.45 w 425 322 m 428 324 l S 0.04 0.20 0.62 RG 0.5 w 522 319 m 525 317 l S 0.04 0.20 0.62 RG 0.45 w 431 275 m 434 273 l S 0.04 0.20 0.62 RG 0.5 w 516 276 m 519 278 l S Q ";
   stream+="0 0 0 RG 1 w 42 135 m 552 135 l S ";
   for(const line of lines)stream+="BT /"+line.font+" "+line.size+" Tf "+line.x+" "+line.y+" Td ("+escPdf(line.txt)+") Tj ET ";
   const objects=["<< /Type /Catalog /Pages 2 0 R >>","<< /Type /Pages /Kids [3 0 R] /Count 1 >>","<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R /F2 6 0 R >> >> /Contents 5 0 R >>","<< /Type /Font /Subtype /Type1 /BaseFont /Times-Roman >>","<< /Length "+Buffer.byteLength(stream,"binary")+" >>\nstream\n"+stream+"\nendstream","<< /Type /Font /Subtype /Type1 /BaseFont /Times-Bold >>"];let pdf="%PDF-1.4\n",offsets=[0];for(let n=0;n<objects.length;n++){offsets.push(Buffer.byteLength(pdf,"binary"));pdf+=(n+1)+" 0 obj\n"+objects[n]+"\nendobj\n";}const xref=Buffer.byteLength(pdf,"binary");pdf+="xref\n0 "+(objects.length+1)+"\n0000000000 65535 f \n";for(let n=1;n<offsets.length;n++)pdf+=String(offsets[n]).padStart(10,"0")+" 00000 n \n";pdf+="trailer << /Size "+(objects.length+1)+" /Root 1 0 R >>\nstartxref\n"+xref+"\n%%EOF";res.setHeader("Content-Type","application/pdf");res.setHeader("Content-Disposition","attachment; filename=HarvestLink-Farmer-Certificate-"+farmer.storeId+".pdf");return res.status(200).send(Buffer.from(pdf,"binary"));
  }
  if(path==="requests"&&method==="POST"){
   const b=req.body||{};for(const k of ["crop","quantity","location"])if(!clean(b[k]))return send(res,400,{error:"Crop, quantity and delivery location are required."});
   const buyerSession=readCookie(req,userCookie);if(!buyerSession)return send(res,401,{error:"Sign in or create a buyer account to submit and track requests."});if(buyerSession.role!=="buyer")return send(res,403,{error:"Only buyer accounts can submit buyer requests."});const row={crop:clean(b.crop,120),quantity:clean(b.quantity,100),location:clean(b.location,160),notes:clean(b.notes,2000),buyerId:buyerSession?String(buyerSession.id):null,buyerEmail:buyerSession?buyerSession.email:null,status:"open",createdAt:new Date()};
   const r=await db.collection("buyer_requests").insertOne(row);return send(res,201,{ok:true,id:String(r.insertedId)});
  }
  if(path==="auth/register"&&method==="POST"){
   const b=req.body||{},email=clean(b.email,254).toLowerCase(),password=String(b.password||"");
   if(!await verifyTurnstile(req,b.turnstileToken))return send(res,403,{error:"Complete the Cloudflare security check and try again."});
   if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return send(res,400,{error:"Enter a valid email address."});
   if(password.length<10)return send(res,400,{error:"Use a password with at least 10 characters."});
   if(!["farmer","buyer"].includes(b.role))return send(res,400,{error:"Choose farmer or buyer account type."});
   const users=db.collection("users");if(await users.findOne({email}))return send(res,409,{error:"An account with this email already exists."});
   const isFarmer=b.role==="farmer";
   const dobRaw=String(b.dateOfBirth||"");const dob=new Date(dobRaw+"T00:00:00.000Z");
   if(!/^\d{4}-\d{2}-\d{2}$/.test(dobRaw)||Number.isNaN(dob.getTime())||dob.toISOString().slice(0,10)!==dobRaw||dob>new Date(Date.now()-13*365.25*24*60*60*1000))return send(res,400,{error:"Enter a valid date of birth. Account holders must be at least 13 years old."});
   const row={name:clean(b.name,140),email,phone:clean(b.phone,40),dateOfBirth:dobRaw,role:b.role,accountType:b.role,status:isFarmer?"pending_kyc":"active",kycStatus:isFarmer?"pending":"not_required",isVerified:false,passwordHash:hashPassword(password),createdAt:new Date(),updatedAt:new Date()};
   if(!row.name||!row.phone)return send(res,400,{error:"Full name and phone number are required."});
   if(isFarmer){
    row.farmName=clean(b.farmName,160);row.address=clean(b.address,220);row.landmark=clean(b.landmark,160);row.city=clean(b.city,100);row.lga=clean(b.lga,100);row.state=clean(b.state,100);row.country=clean(b.country||"Nigeria",100);row.pincode=clean(b.pincode,20);row.location=[row.city,row.lga,row.state,row.country].filter(Boolean).join(", ");row.farmSize=clean(b.farmSize,100);row.crops=clean(b.crops,1000);row.idType=clean(b.idType,60);row.idNumber=clean(b.idNumber,100);row.idDocumentUrl=clean(b.idDocumentUrl,2000);row.idDocumentData=typeof b.idDocumentData==="string"?b.idDocumentData:"";row.profileImageData=typeof b.profileImageData==="string"?b.profileImageData:"";row.proofOfLocationData=typeof b.proofOfLocationData==="string"?b.proofOfLocationData:"";row.kycSubmittedAt=new Date();
    if(!row.farmName||!row.address||!row.city||!row.lga||!row.state||!row.country||!row.pincode||!row.crops||!row.idType||!row.idNumber||!row.idDocumentData||!row.profileImageData||!row.proofOfLocationData)return send(res,400,{error:"Complete farm details, full address and upload a face photo, identity image and proof of location."});if(!/^data:image\/(jpeg|png|webp);base64,/.test(row.profileImageData))return send(res,400,{error:"Upload a JPG, PNG or WebP face photo."});const faceEncoded=row.profileImageData.split(",")[1]||"";if(Math.floor(faceEncoded.length*3/4)>600*1024)return send(res,413,{error:"Face photo must be 600 KB or smaller."});
     if(!/^data:image\/(jpeg|png|webp);base64,/.test(row.idDocumentData))return send(res,400,{error:"Upload a JPG, PNG or WebP identity image."});
     if(!/^data:(image\/(jpeg|png|webp)|application\/pdf);base64,/.test(row.proofOfLocationData))return send(res,400,{error:"Upload proof of location as JPG, PNG, WebP or PDF."});
     const proofEncoded=row.proofOfLocationData.split(",")[1]||"";if(Math.floor(proofEncoded.length*3/4)>600*1024)return send(res,413,{error:"Proof of location must be 600 KB or smaller."});
     const encoded=row.idDocumentData.split(",")[1]||"";if(Math.floor(encoded.length*3/4)>600*1024)return send(res,413,{error:"Identity image must be 600 KB or smaller."});
   }
   if(isFarmer){const stateCode=row.state.replace(/[^a-z]/gi,"").slice(0,3).toUpperCase();const words=row.lga.trim().split(/\s+/).filter(Boolean);const lgaCode=(words.length>1?words[0][0]+words[1][0]:row.lga.replace(/[^a-z]/gi,"").slice(0,2)).toUpperCase();const sequenceKey="store:"+stateCode+":"+lgaCode;const seq=await db.collection("store_sequences").findOneAndUpdate({_id:sequenceKey},{$inc:{value:1}},{upsert:true,returnDocument:"after"});row.storeId=stateCode+"-"+lgaCode+"-"+String(seq.value).padStart(3,"0");row.storeIssuedAt=new Date();}
   const r=await users.insertOne(row);setCookie(res,userCookie,token({id:String(r.insertedId),email,role:b.role}));
   const safe=out({_id:r.insertedId,...row});delete safe.passwordHash;delete safe.idDocumentData;delete safe.profileImageData;delete safe.proofOfLocationData;delete safe.idDocumentUrl;delete safe.idNumber;return send(res,201,{ok:true,user:safe,message:isFarmer?"Account created. Your KYC is pending admin review.":"Account created successfully."});
  }
  if(path==="auth/login"&&method==="POST"){
   const b=req.body||{},email=clean(b.email,254).toLowerCase();
   if(!await verifyTurnstile(req,b.turnstileToken))return send(res,403,{error:"Complete the Cloudflare security check and try again."});
   const user=await db.collection("users").findOne({email});
   if(!user||!checkPassword(String(b.password||""),user.passwordHash))return send(res,401,{error:"Invalid email or password."});
   if(user.status==="suspended"||user.status==="rejected")return send(res,403,{error:"This account is restricted. Contact HarvestLink support."});
   setCookie(res,userCookie,token({id:String(user._id),email,role:user.role}));
   const safeUser=out(user);delete safeUser.idDocumentData;delete safeUser.profileImageData;delete safeUser.proofOfLocationData;delete safeUser.idDocumentUrl;delete safeUser.idNumber;
   return send(res,200,{ok:true,user:safeUser,message:user.role==="farmer"&&user.kycStatus!=="approved"?"Signed in. Your farmer profile is awaiting KYC approval.":"Signed in successfully."});
  }
  if(path==="auth/session"&&method==="GET"){
   const s=readCookie(req,userCookie);if(!s)return send(res,401,{authenticated:false});
   const user=await db.collection("users").findOne(idFilter(s.id));if(!user)return send(res,401,{authenticated:false});const safe=out(user);delete safe.idDocumentData;delete safe.profileImageData;delete safe.proofOfLocationData;delete safe.idDocumentUrl;delete safe.idNumber;return send(res,200,{authenticated:true,user:safe});
  }
  if(path==="auth/logout"&&method==="POST"){clearCookie(res,userCookie);return send(res,200,{ok:true});}
  if(path==="user/dashboard"&&method==="GET"){
   const session=readCookie(req,userCookie);if(!session)return send(res,401,{error:"Sign in required."});
   const user=await db.collection("users").findOne(idFilter(session.id));if(!user)return send(res,401,{error:"Account not found."});
   if(user.role==="farmer"){
    const listings=await db.collection("listings").find({sellerId:String(user._id)}).sort({createdAt:-1}).limit(200).toArray();
    const orders=await db.collection("orders").find({farmerId:String(user._id)}).toArray();
    const subscription=await db.collection("subscriptions").findOne({userId:String(user._id)},{sort:{createdAt:-1}});
    const sold=orders.filter(x=>["completed","delivered","successful"].includes(String(x.status||"").toLowerCase()));
    const safe=out(user);delete safe.idDocumentData;delete safe.profileImageData;delete safe.proofOfLocationData;delete safe.idDocumentUrl;delete safe.idNumber;
    return send(res,200,{user:safe,listings:listings.map(out),orders:orders.map(out),subscription:subscription?out(subscription):null,stats:{totalListings:listings.length,activeListings:listings.filter(x=>x.status==="active").length,pendingListings:listings.filter(x=>x.status==="pending_approval").length,totalSoldQuantity:sold.reduce((n,x)=>n+Number(x.quantity||0),0),totalSalesNgn:sold.reduce((n,x)=>n+Number(x.totalNgn||x.amountNgn||0),0)}});
   }
   const requests=await db.collection("buyer_requests").find({buyerId:String(user._id)}).sort({createdAt:-1}).limit(200).toArray();
   const successful=requests.filter(x=>["successful","completed","closed"].includes(String(x.status||"").toLowerCase())).length,unsuccessful=requests.filter(x=>["unsuccessful","rejected","cancelled"].includes(String(x.status||"").toLowerCase())).length;
   return send(res,200,{user:out(user),requests:requests.map(out),stats:{totalRequests:requests.length,successful,unsuccessful,pending:requests.length-successful-unsuccessful}});
  }
  if(path==="farmer/listings"&&method==="POST"){
   const session=readCookie(req,userCookie);if(!session)return send(res,401,{error:"Sign in to submit a listing."});
   if(session.role!=="farmer")return send(res,403,{error:"Only farmer accounts can submit produce listings."});
   const user=await db.collection("users").findOne(idFilter(session.id));if(!user||user.kycStatus!=="approved"||user.isVerified!==true)return send(res,403,{error:"Your farmer KYC must be approved before submitting listings."});
   const b=req.body||{};if(!clean(b.name)||!clean(b.category)||!clean(b.location)||!Number.isFinite(Number(b.quantity))||Number(b.quantity)<=0)return send(res,400,{error:"Product, category, location and positive quantity are required."});const imageMediaIds=Array.isArray(b.imageMediaIds)?[...new Set(b.imageMediaIds.map(x=>clean(x,24)).filter(x=>/^[a-f0-9]{24}$/i.test(x)))].slice(0,5):[];const videoMediaId=/^[a-f0-9]{24}$/i.test(String(b.videoMediaId||""))?String(b.videoMediaId):"";if(imageMediaIds.length<1||!videoMediaId)return send(res,400,{error:"Upload at least one product image and a product video (maximum 1 minute, 10 MB) showing your face."});const mediaIds=[...imageMediaIds,videoMediaId].map(x=>new ObjectId(x));const ownedMedia=await db.collection("media_assets").find({ownerId:String(user._id),_id:{$in:mediaIds}}).toArray();if(ownedMedia.length!==mediaIds.length||imageMediaIds.some(id=>!ownedMedia.some(m=>String(m._id)===id&&m.kind==="image"&&m.size<=1024*1024))||!ownedMedia.some(m=>String(m._id)===videoMediaId&&m.kind==="video"&&m.size<=10*1024*1024))return send(res,400,{error:"Selected media is invalid or does not belong to your account."});
   const attrs=b.attributes&&typeof b.attributes==="object"&&!Array.isArray(b.attributes)?Object.fromEntries(Object.entries(b.attributes).slice(0,50).map(([k,v])=>[clean(k,100),clean(v,200)])):{};const row={name:clean(b.name,160),category:clean(b.category,100),description:clean(b.description,4000),priceNgn:Math.max(0,Number(b.priceNgn||0)),unit:clean(b.unit||"kg",40),quantity:Number(b.quantity),location:clean(b.location,200),imageUrl:"/api?path=media/"+imageMediaIds[0],imageMediaIds,videoMediaId,latitude:Number.isFinite(Number(b.latitude))&&b.latitude!==""?Number(b.latitude):null,longitude:Number.isFinite(Number(b.longitude))&&b.longitude!==""?Number(b.longitude):null,attributes:attrs,status:"pending_approval",sellerId:String(user._id),sellerName:clean(user.farmName||user.name,160),harvestDate:clean(b.harvestDate,30),createdAt:new Date(),updatedAt:new Date()};
   const r=await db.collection("listings").insertOne(row);return send(res,201,{ok:true,listing:out({_id:r.insertedId,...row}),message:"Listing submitted for administrator approval."});
  }
  if(path==="subscription/initialize"&&method==="POST"){
   const session=readCookie(req,userCookie);if(!session)return send(res,401,{error:"Sign in first."});if(session.role!=="farmer")return send(res,403,{error:"Farmer accounts only."});
   if(!process.env.PAYSTACK_SECRET_KEY)return send(res,503,{error:"Subscription payments are not configured. Add PAYSTACK_SECRET_KEY in Vercel."});
   const user=await db.collection("users").findOne(idFilter(session.id));if(!user||user.kycStatus!=="approved"||user.isVerified!==true)return send(res,403,{error:"Your farmer verification must be approved before subscribing."});const approvedListing=await db.collection("listings").findOne({sellerId:String(user._id),status:"active"});if(!approvedListing)return send(res,403,{error:"Submit your produce and wait for at least one product listing to be approved before subscribing."});
   const reference="HL-"+String(user._id)+"-"+Date.now();
   const response=await fetch("https://api.paystack.co/transaction/initialize",{method:"POST",headers:{"Authorization":"Bearer "+process.env.PAYSTACK_SECRET_KEY,"Content-Type":"application/json"},body:JSON.stringify({email:user.email,amount:500000,currency:"NGN",reference,callback_url:(process.env.APP_URL||"https://harvestlink-nigeria.vercel.app")+"/?subscription=verify&reference="+encodeURIComponent(reference),metadata:{userId:String(user._id),purpose:"farmer_monthly_subscription"}})});
   const result=await response.json();if(!response.ok||!result.status)return send(res,502,{error:result.message||"Could not start subscription payment."});
   await db.collection("subscriptions").insertOne({userId:String(user._id),email:user.email,reference,amountNgn:5000,status:"pending",createdAt:new Date()});
   return send(res,200,{authorizationUrl:result.data.authorization_url,reference});
  }
  if(path==="subscription/verify"&&method==="POST"){
   const session=readCookie(req,userCookie);if(!session)return send(res,401,{error:"Sign in to verify payment."});if(!process.env.PAYSTACK_SECRET_KEY)return send(res,503,{error:"Subscription payments are not configured."});
   const reference=clean((req.body||{}).reference,180);if(!reference)return send(res,400,{error:"Payment reference is required."});
   const sub=await db.collection("subscriptions").findOne({reference,userId:String(session.id)});if(!sub)return send(res,404,{error:"Subscription reference not found for this account."});
   if(sub.status==="active"&&sub.expiresAt)return send(res,200,{ok:true,expiresAt:sub.expiresAt,message:"This payment has already been applied."});
   if(sub.status!=="pending")return send(res,409,{error:"This subscription payment is no longer pending."});
   const check=await fetch("https://api.paystack.co/transaction/verify/"+encodeURIComponent(reference),{headers:{"Authorization":"Bearer "+process.env.PAYSTACK_SECRET_KEY}});
   const result=await check.json(),payment=result&&result.data;
   if(!check.ok||!result.status||!payment||payment.status!=="success"||payment.reference!==reference||Number(payment.amount)!==500000||String(payment.currency||"").toUpperCase()!=="NGN"||String(payment.metadata&&payment.metadata.userId||"")!==String(session.id))return send(res,402,{error:"Payment has not been confirmed for this subscription."});
   const expiresAt=new Date(Date.now()+30*24*60*60*1000),now=new Date();
   const applied=await db.collection("subscriptions").updateOne({_id:sub._id,status:"pending"},{$set:{status:"active",paidAt:now,expiresAt,paymentChannel:payment.channel,verifiedReference:reference}});
   if(!applied.matchedCount){const current=await db.collection("subscriptions").findOne({_id:sub._id,userId:String(session.id)});if(current&&current.status==="active"&&current.expiresAt)return send(res,200,{ok:true,expiresAt:current.expiresAt,message:"This payment has already been applied."});return send(res,409,{error:"This payment is already being processed. Refresh your subscription status."});}
   await db.collection("payment_transactions").updateOne({reference},{$setOnInsert:{reference,userId:String(session.id),amountNgn:5000,status:"success",provider:"paystack",verifiedAt:now,paymentChannel:payment.channel}},{upsert:true});
   return send(res,200,{ok:true,expiresAt,message:"Subscription activated for 30 days."});
  }
  const admin=readCookie(req,adminCookie);if(!admin||admin.role!=="admin")return send(res,401,{error:"Administrator sign-in required."});
  if(path==="admin/change-password"&&method==="POST"){
   const b=req.body||{},current=String(b.currentPassword||""),next=String(b.newPassword||"");if(next.length<12)return send(res,400,{error:"Use at least 12 characters for an administrator password."});
   const account=await db.collection("admin_accounts").findOne({email:admin.email,active:{$ne:false}}),valid=account?checkPassword(current,account.passwordHash):(admin.id==="primary"&&current===String(process.env.ADMIN_PASSWORD||""));
   if(!valid)return send(res,401,{error:"Current password is incorrect."});
   if(account)await db.collection("admin_accounts").updateOne({_id:account._id},{$set:{passwordHash:hashPassword(next),updatedAt:new Date()}});
   else await db.collection("admin_accounts").insertOne({email:admin.email,passwordHash:hashPassword(next),adminType:"primary",active:true,createdAt:new Date(),updatedAt:new Date()});
   await audit(db,admin.email,"changed-password","admin_accounts",admin.id);return send(res,200,{ok:true,message:"Administrator password updated."});
  }
  if(path==="admin/subadmins"&&method==="GET"){const rows=await db.collection("admin_accounts").find({adminType:"subadmin"},{projection:{passwordHash:0}}).sort({createdAt:-1}).toArray();return send(res,200,{items:rows.map(out)});}
  if(path==="admin/subadmins"&&method==="POST"){
   if(admin.adminType==="subadmin")return send(res,403,{error:"Only the primary administrator can create sub-admins."});const b=req.body||{},email=clean(b.email,254).toLowerCase(),password=String(b.password||""),name=clean(b.name,140);
   if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return send(res,400,{error:"Enter a valid email address."});if(password.length<12)return send(res,400,{error:"Sub-admin password must contain at least 12 characters."});if(!name)return send(res,400,{error:"Name is required."});
   if(email===clean(process.env.ADMIN_EMAIL,254).toLowerCase()||await db.collection("admin_accounts").findOne({email}))return send(res,409,{error:"An administrator with this email already exists."});
   const row={email,name,passwordHash:hashPassword(password),adminType:"subadmin",active:true,createdAt:new Date(),updatedAt:new Date()},result=await db.collection("admin_accounts").insertOne(row);await audit(db,admin.email,"created","admin_accounts",result.insertedId,{email});return send(res,201,{ok:true,item:{id:String(result.insertedId),email,name,adminType:"subadmin",active:true}});
  }
  const subadminMatch=path.match(/^admin\/subadmins\/([^/]+)$/);
  if(subadminMatch&&method==="PATCH"){
   if(admin.adminType==="subadmin")return send(res,403,{error:"Only the primary administrator can manage sub-admins."});const b=req.body||{},update={updatedAt:new Date()};
   if(typeof b.active==="boolean")update.active=b.active;if(b.newPassword){if(String(b.newPassword).length<12)return send(res,400,{error:"Use at least 12 characters."});update.passwordHash=hashPassword(String(b.newPassword));}
   const result=await db.collection("admin_accounts").updateOne(idFilter(subadminMatch[1]),{$set:update, $setOnInsert:{}});if(!result.matchedCount)return send(res,404,{error:"Sub-admin not found."});await audit(db,admin.email,"updated","admin_accounts",subadminMatch[1]);return send(res,200,{ok:true});
  }

  if(path==="admin/messages"&&method==="GET"){
   const rows=await db.collection("chat_conversations").find({}).sort({updatedAt:-1}).limit(200).toArray();
   const messages=await db.collection("chat_messages").find({conversationId:{$in:rows.map(x=>String(x._id))}}).sort({createdAt:1}).limit(3000).toArray();
   return send(res,200,{conversations:rows.map(out),messages:messages.map(out)});
  }
  const adminSession=readCookie(req,adminCookie);if(!adminSession||adminSession.role!=="admin")return send(res,401,{error:"Administrator sign-in required."});
  const docMatch=path.match(/^admin\/users\/([^/]+)\/document$/);
  if(docMatch&&method==="GET"){const u=await db.collection("users").findOne(idFilter(docMatch[1]),{projection:{idDocumentData:1,idDocumentUrl:1,idType:1,kycStatus:1,name:1}});if(!u)return send(res,404,{error:"User not found."});return send(res,200,{documentData:u.idDocumentData||null,facePhotoData:(await db.collection("users").findOne(idFilter(docMatch[1]),{projection:{profileImageData:1}}))?.profileImageData||null,documentUrl:u.idDocumentUrl||null,idType:u.idType||null,kycStatus:u.kycStatus||null,name:u.name||null});}
  if(path==="admin/dashboard"&&method==="GET"){
   await seedMarketData(db);
   const [listings,users,orders,reports,requests,activity,filters,categories,subscriptions]=await Promise.all([
    db.collection("listings").find({}).sort({createdAt:-1}).limit(500).toArray(),db.collection("users").find({},{projection:{idDocumentData:0,profileImageData:0}}).sort({createdAt:-1}).limit(500).toArray(),db.collection("orders").find({}).sort({createdAt:-1}).limit(500).toArray(),db.collection("reports").find({}).sort({createdAt:-1}).limit(500).toArray(),db.collection("buyer_requests").find({}).sort({createdAt:-1}).limit(500).toArray(),db.collection("admin_audit_logs").find({}).sort({createdAt:-1}).limit(500).toArray(),db.collection("filter_definitions").find({}).sort({order:1}).toArray(),db.collection("product_categories").find({}).sort({order:1}).toArray(),db.collection("subscriptions").find({}).sort({createdAt:-1}).limit(500).toArray()]);
   return send(res,200,{listings:listings.map(out),users:users.map(out),orders:orders.map(out),reports:reports.map(out),requests:requests.map(out),activity:activity.map(out),filters:filters.map(out),categories:categories.map(out),subscriptions:subscriptions.map(out)});
  }
  const parts=path.split("/"),entity=parts[1],id=parts[2];
  if(parts[0]!=="admin"||!["listings","users","orders","reports","requests","filters","categories","subscriptions"].includes(entity))return send(res,404,{error:"Not found."});
  const col=({listings:"listings",users:"users",orders:"orders",reports:"reports",requests:"buyer_requests",filters:"filter_definitions",categories:"product_categories",subscriptions:"subscriptions"})[entity];
  if(method==="POST"&&!id&&entity==="orders"){
    const b=req.body||{};const listingId=clean(b.listingId,100),listing=listingId?await db.collection("listings").findOne(idFilter(listingId)):null;
    const quantity=Number(b.quantity||0),totalNgn=Number(b.totalNgn||0);if(!clean(b.productName||listing?.name)||quantity<=0||totalNgn<0)return send(res,400,{error:"Product, positive quantity and order total are required."});
    const row={orderNumber:"HL-"+Date.now().toString(36).toUpperCase(),listingId:listing?String(listing._id):null,farmerId:listing?.sellerId||clean(b.farmerId,100)||null,productName:clean(b.productName||listing?.name,160),listingName:clean(b.productName||listing?.name,160),buyerName:clean(b.buyerName,160),buyerEmail:clean(b.buyerEmail,254).toLowerCase(),buyerId:clean(b.buyerId,100)||null,quantity,unit:clean(b.unit||listing?.unit||"kg",40),totalNgn,paymentStatus:["unpaid","pending","paid","refunded","failed"].includes(b.paymentStatus)?b.paymentStatus:"unpaid",status:["pending","confirmed","processing","ready_for_dispatch","in_transit","delivered","cancelled","disputed","completed"].includes(b.status)?b.status:"pending",adminNotes:clean(b.adminNotes,2000),createdAt:new Date(),updatedAt:new Date()};
    const r=await db.collection(col).insertOne(row);await audit(db,admin.email,"created",entity,r.insertedId,{orderNumber:row.orderNumber});return send(res,201,{order:out({_id:r.insertedId,...row})});
   }
   if(method==="POST"&&!id&&entity==="filters"){const b=req.body||{};if(!clean(b.name))return send(res,400,{error:"Filter name is required."});const row={name:clean(b.name,100),label:clean(b.label||b.name,120),type:["select","text","number","range","checkbox"].includes(b.type)?b.type:"select",options:Array.isArray(b.options)?b.options.map(x=>clean(x,100)).filter(Boolean).slice(0,100):[],subFilters:Array.isArray(b.subFilters)?b.subFilters.slice(0,50).map(x=>({name:clean(x.name,100),options:Array.isArray(x.options)?x.options.map(y=>clean(y,100)).filter(Boolean).slice(0,50):[]})):[],active:b.active!==false,order:Number(b.order||0),createdAt:new Date(),updatedAt:new Date()};const r=await db.collection(col).insertOne(row);await audit(db,admin.email,"created",entity,r.insertedId,{name:row.name});return send(res,201,{item:out({_id:r.insertedId,...row})});}
   if(method==="POST"&&!id&&entity==="categories"){const b=req.body||{};if(!clean(b.name))return send(res,400,{error:"Category name is required."});const row={name:clean(b.name,100),description:clean(b.description,500),active:b.active!==false,order:Number(b.order||0),createdAt:new Date(),updatedAt:new Date()};const r=await db.collection(col).insertOne(row);await audit(db,admin.email,"created",entity,r.insertedId,{name:row.name});return send(res,201,{item:out({_id:r.insertedId,...row})});}
   if(method==="POST"&&!id&&entity==="listings"){
   const b=req.body||{};if(!clean(b.name)||!clean(b.category))return send(res,400,{error:"Listing name and category are required."});
   const row={name:clean(b.name,160),category:clean(b.category,100),description:clean(b.description,4000),priceNgn:Number(b.priceNgn||0),unit:clean(b.unit||"kg",40),quantity:Number(b.quantity||0),location:clean(b.location,200),imageUrl:clean(b.imageUrl,2000),status:["active","draft","paused","sold_out","rejected"].includes(b.status)?b.status:"draft",sellerName:clean(b.sellerName,160),harvestDate:clean(b.harvestDate,30),createdAt:new Date(),updatedAt:new Date()};
   const r=await db.collection(col).insertOne(row);await audit(db,admin.email,"created",entity,r.insertedId,{name:row.name});return send(res,201,{listing:out({_id:r.insertedId,...row})});
  }
  if(id&&method==="PATCH"){
   const b=req.body||{};let allowed=entity==="listings"?["name","category","description","priceNgn","unit","quantity","location","imageUrl","status","sellerName","harvestDate"]:entity==="users"?["status","role","name","phone","kycStatus","isVerified","adminNotes","farmName","location","crops"]:entity==="orders"?["status","paymentStatus","adminNotes"]:entity==="filters"?["name","label","type","options","subFilters","active","order"]:entity==="categories"?["name","description","active","order"]:entity==="subscriptions"?["status","expiresAt","adminNotes"]:["status","adminNotes"];
   const update={};for(const k of allowed)if(Object.prototype.hasOwnProperty.call(b,k))update[k]=b[k];
   if(entity==="requests"&&Object.prototype.hasOwnProperty.call(update,"status")&&!["open","in_progress","closed","cancelled","successful","unsuccessful","rejected"].includes(update.status))return send(res,400,{error:"Invalid buyer request status."});
   if(entity==="users"&&Object.prototype.hasOwnProperty.call(update,"kycStatus")&&!["pending","approved","rejected"].includes(update.kycStatus))return send(res,400,{error:"Invalid KYC decision."});
   if(entity==="users"&&update.kycStatus==="approved"){update.status="active";update.isVerified=true;update.verifiedAt=new Date();}
   if(entity==="users"&&update.kycStatus==="rejected"){update.isVerified=false;update.status="rejected";}
    if(entity==="listings"&&update.status==="rejected"){const r=await db.collection(col).deleteOne(idFilter(id));if(!r.deletedCount)return send(res,404,{error:"Listing not found."});await audit(db,admin.email,"rejected-and-deleted",entity,id);return send(res,200,{ok:true,deleted:true});}
   update.updatedAt=new Date();const r=await db.collection(col).updateOne(idFilter(id),{$set:update});if(!r.matchedCount)return send(res,404,{error:"Record not found."});
   await audit(db,admin.email,"updated",entity,id,update);return send(res,200,{ok:true});
  }
  if(id&&method==="DELETE"&&["listings","filters","categories"].includes(entity)){const r=await db.collection(col).deleteOne(idFilter(id));if(!r.deletedCount)return send(res,404,{error:"Record not found."});await audit(db,admin.email,"deleted",entity,id);return send(res,200,{ok:true});}
  return send(res,405,{error:"Method not allowed."});
 }catch(e){console.error("HarvestLink API error",e);return send(res,500,{error:"A server error occurred. Check Vercel function logs for details."});}
};
