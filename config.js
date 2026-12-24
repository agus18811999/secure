/* SecureFlow — public configuration. Never put service account keys or user secrets here. */
export const CONFIG = Object.freeze({
  firebase: {
    apiKey: "AIzaSyCCqi5XUwElUr5AHRS49c1t32Ru2Huu6bA",
    authDomain: "flow-d8213.firebaseapp.com",
    projectId: "flow-d8213",
    databaseURL: "https://flow-d8213-default-rtdb.asia-southeast1.firebasedatabase.app/",
    storageBucket: "flow-d8213.firebasestorage.app",
    messagingSenderId: "167928868406",
    appId: "1:167928868406:web:97a38a8630a2124b627297"
  },
  appsScriptUrl: "https://script.google.com/macros/s/AKfycby6-pLcg8F_KzdzIEo4jsdi35IaiLa6d9g6LJQ8btSNc6f2aMWjnH67ISA4vrUJ8f1m/exec", // Optional public /exec health endpoint; never send vault data to Apps Script.
  firebaseVersion: "12.19.0", // version pinned; verify/update deliberately in deployment
  autoLockMinutes: 5,
  kdfIterations: 600000,
  encryptionVersion: 1,
  maxRecords: 2000,
  maxRecordBytes: 65536,
  maxBackupBytes: 12000000,
  debug: false,
  clipboardSeconds: 25,
  cachePlaintext: false,
  externalBreachCheck: false
});
export const configured = () => !CONFIG.firebase.apiKey.startsWith("REPLACE") && !CONFIG.firebase.projectId.startsWith("YOUR_");
let sdkPromise;
export async function firebaseServices() {
  if (!configured()) throw new Error("CONFIG_REQUIRED");
  if (!window.isSecureContext) throw new Error("HTTPS_REQUIRED");
  if (!sdkPromise) sdkPromise = (async () => {
    const base = "https://www.gstatic.com/firebasejs/" + CONFIG.firebaseVersion + "/";
    const [app, auth, db] = await Promise.all([import(base+"firebase-app.js"), import(base+"firebase-auth.js"), import(base+"firebase-database.js")]);
    const instance = app.initializeApp(CONFIG.firebase);
    return {app:instance, auth:auth.getAuth(instance), db:db.getDatabase(instance), A:auth, D:db};
  })().catch(e=>{sdkPromise=undefined;throw e});
  return sdkPromise;
}
export function measure(label, start) {
  if(CONFIG.debug) console.info("[SecureFlow] "+label, Math.round(performance.now()-start)+" ms");
}
export function safeError(e) {
  const code = e?.code || e?.message || "";
  const map = {"auth/invalid-credential":"Email atau kata sandi tidak sesuai.","auth/invalid-email":"Alamat email tidak valid.","auth/email-already-in-use":"Email telah terdaftar.","auth/weak-password":"Kata sandi akun terlalu lemah.","auth/too-many-requests":"Terlalu banyak percobaan. Coba lagi nanti.","auth/popup-closed-by-user":"Jendela masuk ditutup.","auth/network-request-failed":"Koneksi tidak tersedia.","auth/requires-recent-login":"Autentikasi ulang diperlukan.","auth/invalid-action-code":"Tautan sudah tidak valid atau telah digunakan.","auth/expired-action-code":"Tautan sudah kedaluwarsa.","auth/unauthorized-domain":"Domain hosting belum diizinkan di Firebase.","auth/operation-not-allowed":"Metode masuk belum diaktifkan.","CONFIG_REQUIRED":"Lengkapi Firebase Web Configuration dalam config.js.","HTTPS_REQUIRED":"Gunakan HTTPS atau localhost.","PERMISSION_DENIED":"Akses ditolak. Periksa sesi, verifikasi email, dan Firebase Rules.","CONFLICT":"Data berubah di perangkat lain. Muat ulang dan coba kembali.","LOCKED":"Vault telah terkunci.","INVALID_BACKUP":"Backup tidak valid atau kata sandi backup salah.","BAD_KEY":"Master password/recovery key salah atau data rusak.","OFFLINE":"Koneksi Firebase diperlukan untuk menyimpan perubahan.","LIMIT":"Batas ukuran/jumlah data terlampaui.","INVALID_RECORD":"Format data tidak didukung."};
  return map[code] || "Operasi gagal. Periksa koneksi dan coba kembali.";
}
export async function backendHealth() {
  if(!CONFIG.appsScriptUrl) return {ok:false, status:"not-configured"};
  const u = new URL(CONFIG.appsScriptUrl);
  if(u.protocol!=="https:" || u.hostname!=="script.google.com") return {ok:false,status:"invalid-url"};
  u.searchParams.set("action","health");
  const controller = new AbortController(), timer=setTimeout(()=>controller.abort(),7000), t=performance.now();
  try { const res=await fetch(u,{credentials:"omit",cache:"no-store",redirect:"follow",signal:controller.signal}); const data=await res.json(); return {ok:res.ok && data.ok===true,status:data.ok?"online":"unavailable"}; }
  catch {return {ok:false,status:"unavailable"};} finally {clearTimeout(timer);measure("Apps Script health",t);}
}

/* Cryptography. Versioned AES-GCM envelopes, AAD bound to vault identity and record ID.
   All sensitive operations run locally. Import of this module does not contact Firebase. */
const enc = new TextEncoder(), dec = new TextDecoder("utf-8",{fatal:true});
const subtle = () => globalThis.crypto.subtle;
export const bytes = n => crypto.getRandomValues(new Uint8Array(n));
export const b64 = b => {let s="";for(let i=0;i<b.length;i+=8192)s+=String.fromCharCode(...b.subarray(i,i+8192));return btoa(s)};
export const unb64 = s => {if(typeof s!=="string"||s.length>CONFIG.maxBackupBytes*2||! /^[A-Za-z0-9+/]*={0,2}$/.test(s))throw new Error("INVALID_RECORD");return Uint8Array.from(atob(s),c=>c.charCodeAt(0))};
export const uid = () => Array.from(bytes(16),x=>x.toString(16).padStart(2,"0")).join("");
export const aad = (...parts) => JSON.stringify(["SecureFlow",1,...parts]);
async function derive(pass, salt, iterations=CONFIG.kdfIterations) {
  if(!Number.isInteger(iterations)||iterations<600000||iterations>2000000||salt.length!==16||typeof pass!=="string"||pass.length>1024) throw new Error("INVALID_RECORD");
  const raw=enc.encode(pass); try { const base=await subtle().importKey("raw",raw,"PBKDF2",false,["deriveKey"]);return await subtle().deriveKey({name:"PBKDF2",hash:"SHA-256",salt,iterations},base,{name:"AES-GCM",length:256},false,["encrypt","decrypt"]); } finally{raw.fill(0)}
}
async function seal(key, raw, context) {
  const iv=bytes(12);const ct=await subtle().encrypt({name:"AES-GCM",iv,additionalData:enc.encode(context),tagLength:128},key,raw);
  return {v:1,iv:b64(iv),ct:b64(new Uint8Array(ct))};
}
async function open(key, box, context) {
  if(box?.v!==1)throw new Error("INVALID_RECORD");
  const iv=unb64(box.iv),ct=unb64(box.ct);if(iv.length!==12||ct.length<16)throw new Error("INVALID_RECORD");
  return new Uint8Array(await subtle().decrypt({name:"AES-GCM",iv,additionalData:enc.encode(context),tagLength:128},key,ct));
}
async function wrap(key, password, context) {
  const salt=bytes(16),iterations=CONFIG.kdfIterations, kek=await derive(password,salt,iterations);
  const raw=new Uint8Array(await subtle().exportKey("raw",key));try{return {salt:b64(salt),iterations,...await seal(kek,raw,context)}}finally{raw.fill(0)}
}
async function unwrap(box,password,context) {
  let raw;try {const kek=await derive(password,unb64(box.salt),box.iterations);raw=await open(kek,box,context);if(raw.length!==32)throw Error();return await subtle().importKey("raw",raw,"AES-GCM",true,["encrypt","decrypt"])} catch {throw new Error("BAD_KEY")}finally{raw?.fill(0)}
}
export const VaultCrypto=Object.freeze({
  async create(accountId,password,withRecovery=true){
    const key=await subtle().generateKey({name:"AES-GCM",length:256},true,["encrypt","decrypt"]);
    const vaultId=uid(), recovery=withRecovery?Array.from(bytes(32),x=>x.toString(16).padStart(2,"0")).join("").match(/.{8}/g).join("-"):null;
    const cryptoData={v:1,vaultId,master:await wrap(key,password,aad(accountId,vaultId,"master"))};
    if(recovery)cryptoData.recovery=await wrap(key,recovery,aad(accountId,vaultId,"recovery"));
    return {key,cryptoData,recovery};
  },
  async unlock(accountId,meta,password,recovery=false){
    if(meta?.v!==1||typeof meta.vaultId!=="string")throw new Error("BAD_KEY");
    return unwrap(meta[recovery?"recovery":"master"],recovery?password.trim().toLowerCase():password,aad(accountId,meta.vaultId,recovery?"recovery":"master"));
  },
  async rewrap(key,accountId,meta,password){return {...meta,master:await wrap(key,password,aad(accountId,meta.vaultId,"master"))}},
  async rotateRecovery(key,accountId,meta) {
    const recovery=Array.from(bytes(32),x=>x.toString(16).padStart(2,"0")).join("").match(/.{8}/g).join("-");
    return {cryptoData:{...meta,recovery:await wrap(key,recovery,aad(accountId,meta.vaultId,"recovery"))},recovery};
  },
  async encryptRecord(key,accountId,vaultId,id,data,revision=1){
    const raw=enc.encode(JSON.stringify(data));try{if(raw.length>CONFIG.maxRecordBytes)throw new Error("LIMIT");return {...await seal(key,raw,aad(accountId,vaultId,id,revision)),revision}}finally{raw.fill(0)}
  },
  async decryptRecord(key,accountId,vaultId,id,box){
    const raw=await open(key,box,aad(accountId,vaultId,id,box.revision));try{return JSON.parse(dec.decode(raw))}finally{raw.fill(0)}
  },
  async backup(payload,password){
    const raw=enc.encode(JSON.stringify(payload));try{if(raw.length>CONFIG.maxBackupBytes*.65)throw new Error("LIMIT");const salt=bytes(16),iterations=CONFIG.kdfIterations,key=await derive(password,salt,iterations);return {format:"SecureFlow encrypted backup",version:1,salt:b64(salt),iterations,...await seal(key,raw,aad("portable-backup"))}}finally{raw.fill(0)}
  },
  async restore(box,password){
    let raw;try{if(box?.format!=="SecureFlow encrypted backup"||box.version!==1)throw Error();const key=await derive(password,unb64(box.salt),box.iterations);raw=await open(key,box,aad("portable-backup"));return JSON.parse(dec.decode(raw))}catch{throw new Error("INVALID_BACKUP")}finally{raw?.fill(0)}
  }
});
export function randomIndex(n) {
  if(!Number.isInteger(n)||n<1||n>0x100000000)throw Error("Invalid pool");
  const limit=Math.floor(0x100000000/n)*n,buf=new Uint32Array(1);do{crypto.getRandomValues(buf)}while(buf[0]>=limit);return buf[0]%n;
}
export function generatePassword(length=24,groups=["ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz","0123456789","!@#$%^&*()-_+=?"],exclude=""){
  const sets=groups.map(s=>Array.from(new Set([...s].filter(c=>!exclude.includes(c)))));if(sets.some(s=>!s.length))throw Error("INVALID_RECORD");
  if(!Number.isInteger(length)||length<sets.length||length<4||length>128||!sets.length)throw Error("INVALID_RECORD");
  const pool=[...new Set(sets.flat())];if(pool.length<2)throw Error("INVALID_RECORD");
  // Uniform draws from the union; rejection ensures all enabled groups appear.
  for(let attempt=0;attempt<10000;attempt++){const p=Array.from({length},()=>pool[randomIndex(pool.length)]);if(sets.every(s=>p.some(c=>s.includes(c))))return p.join("")}
  throw Error("INVALID_RECORD");
}
export function strength(value){
  const s=String(value||"");let pool=(/[a-z]/.test(s)?26:0)+(/[A-Z]/.test(s)?26:0)+(/\d/.test(s)?10:0)+(/[^a-zA-Z0-9]/.test(s)?32:0);
  let bits=pool?Math.round(s.length*Math.log2(pool)):0;
  const predictable=/password|qwerty|12345|admin|letmein|welcome|abcdef|98765|iloveyou|(.)\1{3,}/i.test(s)||new Set(s).size<4;
  if(predictable)bits=Math.min(bits,27);if(s.length<8)bits=Math.min(bits,24);if(s.length<12)bits=Math.min(bits,53);
  const score=bits<28?0:bits<45?1:bits<60?2:bits<85?3:4;
  return {score,bits,label:["Very Weak","Weak","Fair","Strong","Very Strong"][score],predictable};
}
