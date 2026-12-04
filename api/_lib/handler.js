const { MongoClient, ObjectId } = require("mongodb");
const crypto = require("crypto");
let clientPromise;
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
function hashPassword(password,salt=crypto.randomBytes(16).toString("hex")){const hash=crypto.scryptSync(password,salt,64).toString("hex");return salt+":"+hash;}
function checkPassword(password,stored){if(!stored||!stored.includes(":"))return false;const [salt,hash]=stored.split(":");const candidate=crypto.scryptSync(password,salt,64);const actual=Buffer.from(hash,"hex");return candidate.length===actual.length&&crypto.timingSafeEqual(candidate,actual);}
function clean(v,max=250){return String(v??"").trim().slice(0,max);}
module.exports=async function handler(req,res,path){
 res.setHeader("Cache-Control","no-store");
 const method=req.method;
 if(method==="OPTIONS")return res.status(204).end();
 // Authenticate admin independently from MongoDB so database connectivity cannot block sign-in.
 if(path==="admin/login"&&method==="POST"){
  if(!process.env.ADMIN_EMAIL||!process.env.ADMIN_PASSWORD||!process.env.ADMIN_SESSION_SECRET)return send(res,503,{error:"Admin credentials are not configured in Vercel. Check ADMIN_EMAIL, ADMIN_PASSWORD and ADMIN_SESSION_SECRET."});
  const b=req.body||{},email=clean(b.email,254).toLowerCase(),expected=clean(process.env.ADMIN_EMAIL,254).toLowerCase();
  const ea=Buffer.from(email),eb=Buffer.from(expected),pa=Buffer.from(String(b.password||"")),pb=Buffer.from(String(process.env.ADMIN_PASSWORD));
  if(ea.length!==eb.length||!crypto.timingSafeEqual(ea,eb)||pa.length!==pb.length||!crypto.timingSafeEqual(pa,pb))return send(res,401,{error:"Invalid email or password."});
  setCookie(res,adminCookie,token({email:expected,role:"admin"}));return send(res,200,{ok:true,email:expected});
 }
 if(path==="admin/session"&&method==="GET"){const s=readCookie(req,adminCookie);return s&&s.role==="admin"?send(res,200,{authenticated:true,email:s.email}):send(res,401,{authenticated:false});}
 if(path==="admin/logout"&&method==="POST"){clearCookie(res,adminCookie);return send(res,200,{ok:true});}
 if(!process.env.MONGODB_URI)return send(res,503,{error:"Database is not configured. Add MONGODB_URI in Vercel."});
 let db;
 try{
  db=(await dbClient()).db(dbName);
  if(path==="health"&&method==="GET"){await db.command({ping:1});return send(res,200,{status:"ok",database:dbName,mongo:"connected"});}
  if(path==="listings"&&method==="GET"){
   const rows=await db.collection("listings").find({status:"active"}).sort({createdAt:-1}).limit(100).toArray();
   const verified=await db.collection("users").find({role:"farmer",status:"active",kycStatus:"approved",isVerified:true},{projection:{name:1,farmName:1}}).toArray();
   const names=new Set(verified.flatMap(u=>[u.name,u.farmName].filter(Boolean).map(n=>String(n).trim().toLowerCase())));
   return send(res,200,{listings:rows.map(x=>({...out(x),isVerified:names.has(String(x.sellerName||"").trim().toLowerCase())}))});
  }
  if(path==="farmers"&&method==="GET"){
   const rows=await db.collection("users").find({role:"farmer",status:"active",kycStatus:"approved",isVerified:true},{projection:{name:1,farmName:1,location:1,crops:1,profileImageUrl:1,verifiedAt:1,createdAt:1}}).sort({verifiedAt:-1}).limit(100).toArray();
   return send(res,200,{farmers:rows.map(out)});
  }
  if(path==="requests"&&method==="POST"){
   const b=req.body||{};for(const k of ["crop","quantity","location"])if(!clean(b[k]))return send(res,400,{error:"Crop, quantity and delivery location are required."});
   const row={crop:clean(b.crop,120),quantity:clean(b.quantity,100),location:clean(b.location,160),notes:clean(b.notes,2000),status:"open",createdAt:new Date()};
   const r=await db.collection("buyer_requests").insertOne(row);return send(res,201,{ok:true,id:String(r.insertedId)});
  }
  if(path==="auth/register"&&method==="POST"){
   const b=req.body||{},email=clean(b.email,254).toLowerCase(),password=String(b.password||"");
   if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return send(res,400,{error:"Enter a valid email address."});
   if(password.length<10)return send(res,400,{error:"Use a password with at least 10 characters."});
   if(!["farmer","buyer"].includes(b.role))return send(res,400,{error:"Choose farmer or buyer account type."});
   const users=db.collection("users");if(await users.findOne({email}))return send(res,409,{error:"An account with this email already exists."});
   const isFarmer=b.role==="farmer";
   const row={name:clean(b.name,140),email,phone:clean(b.phone,40),role:b.role,accountType:b.role,status:isFarmer?"pending_kyc":"active",kycStatus:isFarmer?"pending":"not_required",isVerified:false,passwordHash:hashPassword(password),createdAt:new Date(),updatedAt:new Date()};
   if(!row.name||!row.phone)return send(res,400,{error:"Full name and phone number are required."});
   if(isFarmer){
    row.farmName=clean(b.farmName,160);row.location=clean(b.location,200);row.farmSize=clean(b.farmSize,100);row.crops=clean(b.crops,1000);row.idType=clean(b.idType,60);row.idNumber=clean(b.idNumber,100);row.idDocumentUrl=clean(b.idDocumentUrl,2000);row.kycSubmittedAt=new Date();
    if(!row.farmName||!row.location||!row.crops||!row.idType||!row.idNumber)return send(res,400,{error:"Complete the farm and identity verification fields before submitting."});
   }
   const r=await users.insertOne(row);setCookie(res,userCookie,token({id:String(r.insertedId),email,role:b.role}));
   const safe=out({_id:r.insertedId,...row});delete safe.kycDocumentUrl;return send(res,201,{ok:true,user:safe,message:isFarmer?"Account created. Your KYC is pending admin review.":"Account created successfully."});
  }
  if(path==="auth/login"&&method==="POST"){
   const b=req.body||{},email=clean(b.email,254).toLowerCase(),user=await db.collection("users").findOne({email});
   if(!user||!checkPassword(String(b.password||""),user.passwordHash))return send(res,401,{error:"Invalid email or password."});
   if(user.status==="suspended"||user.status==="rejected")return send(res,403,{error:"This account is restricted. Contact HarvestLink support."});
   setCookie(res,userCookie,token({id:String(user._id),email,role:user.role}));
   return send(res,200,{ok:true,user:out(user),message:user.role==="farmer"&&user.kycStatus!=="approved"?"Signed in. Your farmer profile is awaiting KYC approval.":"Signed in successfully."});
  }
  if(path==="auth/session"&&method==="GET"){
   const s=readCookie(req,userCookie);if(!s)return send(res,401,{authenticated:false});
   const user=await db.collection("users").findOne(idFilter(s.id));return user?send(res,200,{authenticated:true,user:out(user)}):send(res,401,{authenticated:false});
  }
  if(path==="auth/logout"&&method==="POST"){clearCookie(res,userCookie);return send(res,200,{ok:true});}
  const admin=readCookie(req,adminCookie);if(!admin||admin.role!=="admin")return send(res,401,{error:"Administrator sign-in required."});
  if(path==="admin/dashboard"&&method==="GET"){
   const [listings,users,orders,reports,requests,activity]=await Promise.all([
    db.collection("listings").find({}).sort({createdAt:-1}).limit(500).toArray(),db.collection("users").find({}).sort({createdAt:-1}).limit(500).toArray(),db.collection("orders").find({}).sort({createdAt:-1}).limit(500).toArray(),db.collection("reports").find({}).sort({createdAt:-1}).limit(500).toArray(),db.collection("buyer_requests").find({}).sort({createdAt:-1}).limit(500).toArray(),db.collection("admin_audit_logs").find({}).sort({createdAt:-1}).limit(500).toArray()]);
   return send(res,200,{listings:listings.map(out),users:users.map(out),orders:orders.map(out),reports:reports.map(out),requests:requests.map(out),activity:activity.map(out)});
  }
  const parts=path.split("/"),entity=parts[1],id=parts[2];
  if(parts[0]!=="admin"||!["listings","users","orders","reports","requests"].includes(entity))return send(res,404,{error:"Not found."});
  const col=({listings:"listings",users:"users",orders:"orders",reports:"reports",requests:"buyer_requests"})[entity];
  if(method==="POST"&&!id&&entity==="listings"){
   const b=req.body||{};if(!clean(b.name)||!clean(b.category))return send(res,400,{error:"Listing name and category are required."});
   const row={name:clean(b.name,160),category:clean(b.category,100),description:clean(b.description,4000),priceNgn:Number(b.priceNgn||0),unit:clean(b.unit||"kg",40),quantity:Number(b.quantity||0),location:clean(b.location,200),imageUrl:clean(b.imageUrl,2000),status:["active","draft","paused","sold_out","rejected"].includes(b.status)?b.status:"draft",sellerName:clean(b.sellerName,160),harvestDate:clean(b.harvestDate,30),createdAt:new Date(),updatedAt:new Date()};
   const r=await db.collection(col).insertOne(row);await audit(db,admin.email,"created",entity,r.insertedId,{name:row.name});return send(res,201,{listing:out({_id:r.insertedId,...row})});
  }
  if(id&&method==="PATCH"){
   const b=req.body||{};let allowed=entity==="listings"?["name","category","description","priceNgn","unit","quantity","location","imageUrl","status","sellerName","harvestDate"]:entity==="users"?["status","role","name","phone","kycStatus","isVerified","adminNotes","farmName","location","crops"]:entity==="orders"?["status","paymentStatus","adminNotes"]:["status","adminNotes"];
   const update={};for(const k of allowed)if(Object.prototype.hasOwnProperty.call(b,k))update[k]=b[k];
   if(entity==="requests"&&Object.prototype.hasOwnProperty.call(update,"status")&&!["open","in_progress","closed","cancelled"].includes(update.status))return send(res,400,{error:"Invalid buyer request status."});
   if(entity==="users"&&Object.prototype.hasOwnProperty.call(update,"kycStatus")&&!["pending","approved","rejected"].includes(update.kycStatus))return send(res,400,{error:"Invalid KYC decision."});
   if(entity==="users"&&update.kycStatus==="approved"){update.status="active";update.isVerified=true;update.verifiedAt=new Date();}
   if(entity==="users"&&update.kycStatus==="rejected"){update.isVerified=false;update.status="rejected";}
   update.updatedAt=new Date();const r=await db.collection(col).updateOne(idFilter(id),{$set:update});if(!r.matchedCount)return send(res,404,{error:"Record not found."});
   await audit(db,admin.email,"updated",entity,id,update);return send(res,200,{ok:true});
  }
  if(id&&method==="DELETE"&&entity==="listings"){const r=await db.collection(col).deleteOne(idFilter(id));if(!r.deletedCount)return send(res,404,{error:"Listing not found."});await audit(db,admin.email,"deleted",entity,id);return send(res,200,{ok:true});}
  return send(res,405,{error:"Method not allowed."});
 }catch(e){console.error("HarvestLink API error",e);return send(res,500,{error:"A server error occurred. Check Vercel function logs for details."});}
};