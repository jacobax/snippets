const A0=Uint8Array,A1=setTimeout,A2=clearTimeout;let m;
const F=()=>m??=(()=>{const t=new TextEncoder,e=new A0(0),n=new Map(Object.entries({TLS_AES_128_GCM_SHA256:{id:4865,keyLen:16,ivLen:12,hash:"SHA-256",tls13:!0},TLS_AES_256_GCM_SHA384:{id:4866,keyLen:32,ivLen:12,hash:"SHA-384",tls13:!0},TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:{id:49199,keyLen:16,ivLen:4,hash:"SHA-256",kex:"ECDHE"},TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:{id:49200,keyLen:32,ivLen:4,hash:"SHA-384",kex:"ECDHE"},TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:{id:49195,keyLen:16,ivLen:4,hash:"SHA-256",kex:"ECDHE"},TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:{id:49196,keyLen:32,ivLen:4,hash:"SHA-384",kex:"ECDHE"}}).map(([,t])=>[t.id,t])),r=new Map([[29,"X25519"],[23,"P-256"]]),s=[2052,2053,2054,1025,1281,1537,1027,1283,1539],a=(...t)=>{const e=t=>{const n=[];for(const r of t)r instanceof A0?n.push(...r):Array.isArray(r)?n.push(...e(r)):"number"==typeof r&&n.push(r);return n};return new A0(e(t))},i=t=>[t>>8&255,255&t],o=(t,e)=>t[e]<<8|t[e+1],c=(t,e)=>t[e]<<16|t[e+1]<<8|t[e+2],h=(...t)=>{const e=t.filter(t=>t&&t.length>0),n=e.reduce((t,e)=>t+e.length,0),r=new A0(n);let s=0;for(const t of e)r.set(t,s),s+=t.length;return r},l=t=>crypto.getRandomValues(new A0(t)),u=(t,e)=>{if(!t||!e||t.length!==e.length)return!1;let n=0;for(let r=0;r<t.length;r++)n|=t[r]^e[r];return 0===n},w=t=>"SHA-512"===t?64:"SHA-384"===t?48:32;async function f(t,e,n){const r=await crypto.subtle.importKey("raw",e,{name:"HMAC",hash:t},!1,["sign"]);return new A0(await crypto.subtle.sign("HMAC",r,n))}async function y(t,e){return new A0(await crypto.subtle.digest(t,e))}async function p(e,n,r,s,a="SHA-256"){const i=h(t.encode(n),r);let o=new A0(0),c=i;for(;o.length<s;){c=await f(a,e,c);const t=await f(a,e,h(c,i));o=h(o,t)}return o.slice(0,s)}async function d(t,e,n){return e&&e.length||(e=new A0(w(t))),f(t,e,n)}async function g(e,n,r,s,o){const c=t.encode("tls13 "+r);return async function(t,e,n,r){const s=w(t),a=Math.ceil(r/s);let i=new A0(0),o=new A0(0);for(let r=1;r<=a;r++)o=await f(t,e,h(o,n,[r])),i=h(i,o);return i.slice(0,r)}(e,n,a(i(o),c.length,c,s.length,s),o)}async function b(t="P-256"){if("X25519"===t){const t=await crypto.subtle.generateKey({name:"X25519"},!0,["deriveBits"]);return{kp:t,pk:new A0(await crypto.subtle.exportKey("raw",t.publicKey))}}const e=await crypto.subtle.generateKey({name:"ECDH",namedCurve:t},!0,["deriveBits"]);return{kp:e,pk:new A0(await crypto.subtle.exportKey("raw",e.publicKey))}}async function m(t,e,n="P-256"){if("X25519"===n){const n=await crypto.subtle.importKey("raw",e,{name:"X25519"},!1,[]);return new A0(await crypto.subtle.deriveBits({name:"X25519",public:n},t,256))}const r=await crypto.subtle.importKey("raw",e,{name:"ECDH",namedCurve:n},!1,[]),s="P-384"===n?384:"P-521"===n?528:256;return new A0(await crypto.subtle.deriveBits({name:"ECDH",public:r},t,s))}async function A(t,e,n,r){const s=await crypto.subtle.importKey("raw",t,{name:"AES-GCM"},!1,["encrypt"]);return new A0(await crypto.subtle.encrypt({name:"AES-GCM",iv:e,additionalData:r,tagLength:128},s,n))}async function k(t,e,n,r){const s=await crypto.subtle.importKey("raw",t,{name:"AES-GCM"},!1,["decrypt"]);return new A0(await crypto.subtle.decrypt({name:"AES-GCM",iv:e,additionalData:r,tagLength:128},s,n))}function U(t,e,n=771){return a(t,i(n),i(e.length),e)}function L(t,e){return a(t,[(n=e.length)>>16&255,n>>8&255,255&n],e);var n}class S{constructor(){this.b=new A0(0)}feed(t){this.b=h(this.b,t)}next(){if(this.b.length<5)return null;const t=this.b[0],e=o(this.b,1),n=o(this.b,3);if(this.b.length<5+n)return null;const r=this.b.slice(5,5+n);return this.b=this.b.slice(5+n),{type:t,version:e,length:n,fragment:r}}}class v{constructor(){this.b=new A0(0)}feed(t){this.b=h(this.b,t)}next(){if(this.b.length<4)return null;const t=this.b[0],e=c(this.b,1);if(this.b.length<4+e)return null;const n=this.b.slice(4,4+e),r=this.b.slice(0,4+e);return this.b=this.b.slice(4+e),{type:t,length:e,body:n,raw:r}}}function C(t){let e=0;const n=o(t,e);e+=2;const r=t.slice(e,e+32);e+=32;const s=t[e++],a=t.slice(e,e+s);e+=s;const i=o(t,e);e+=2;const c=t[e++];let h=n,l=null;if(e<t.length){const n=o(t,e);e+=2;const r=e+n;for(;e+4<=r;){const n=o(t,e);e+=2;const r=o(t,e);e+=2;const s=t.slice(e,e+r);if(e+=r,43===n&&r>=2)h=o(s,0);else if(51===n&&r>=4){const t=o(s,0),e=o(s,2);l={group:t,key:s.slice(4,4+e)}}}}const w=new A0([207,33,173,116,229,154,97,17,190,29,140,2,30,101,184,145,194,162,17,22,122,187,140,94,7,158,9,226,200,168,51,156]);return{version:n,sr:r,sid:a,cs:i,comp:c,sv:h,ks:l,isHRR:u(r,w),isTls13:772===h}}function T(t,e=0){let n=0;if(e){const e=t[n++];n+=e}if(n+3>t.length)return null;const r=c(t,n);if(n+=3,!r||n+3>t.length)return null;const s=c(t,n);return n+=3,s?t.slice(n,n+s):null}const x=t=>t&&1===t[0]&&112===t[1];const P=t=>{const e=new A0(8);return new DataView(e.buffer).setBigUint64(0,t,!1),e},M=(t,e)=>{const n=t.slice(),r=P(e);for(let t=0;t<8;t++)n[n.length-8+t]^=r[t];return n},E=(t,n,r,s)=>Promise.all([g(t,n,"key",e,r),g(t,n,"iv",e,s)]);return{TlsClient:class{constructor(t,e={}){if(this.sk=t,this.sn=e.serverName||"",this.s13=!1!==e.tls13,this.s12=!1!==e.tls12,!this.s13&&!this.s12)throw 0;this.to=e.timeout??3e4,this.cr=l(32),this.sr=null,this.hk=[],this.hc=!1,this.cs=null,this.cc=null,this.is13=!1,this.ms=null,this.hs=null,this.cwk=null,this.swk=null,this.cwi=null,this.swi=null,this.chk=null,this.shk=null,this.chi=null,this.shi=null,this.cak=null,this.sak=null,this.cai=null,this.sai=null,this.csn=0n,this.ssn=0n,this.rp=new S,this.hp=new v,this.kps=new Map,this.ekp=null,this.sc=!1}rh(t){this.hk.push(t)}ts(){return 1===this.hk.length?this.hk[0]:h(...this.hk)}gfc(t){return n.get(t)||null}async rc(t){if(!this.to)return t.read();let e;const n=t.read(),r=await Promise.race([n,new Promise(t=>e=A1(t,this.to,0))]).finally(()=>A2(e));if(r)return r;try{await t.cancel("err")}catch{}try{await n}catch{}throw 0}async pr(t,e){for(;;){let n;for(;n=this.rp.next();)if(await e(n))return;const{value:r,done:s}=await this.rc(t);if(s)throw 0;this.rp.feed(r)}}async ph(t,e,n){for(let t;t=this.hp.next();)if(await e(t))return;return this.pr(t,async t=>{if(21===t.type){if(x(t.fragment))return;throw 0}if(22===t.type){this.hp.feed(t.fragment);for(let t;t=this.hp.next();)if(await e(t))return 1}},n)}async ac(t){if(!t?.length)throw 0;this.sc=!0}async handshake(){const[e,n]=await Promise.all([b("P-256"),b("X25519")]);this.kps=new Map([[23,e],[29,n]]),this.ekp=e.kp;const r=this.sk.readable.getReader(),o=this.sk.writable.getWriter();try{const c=function(e,n,r,{tls13:o=!0,tls12:c=!0}={}){n=(t=>{if("["===(t=String(t??"").trim())[0]&&"]"===t[t.length-1]&&(t=t.slice(1,-1)),!t||t.includes(":"))return"";const e=t.split(".");if(4!==e.length)return t;for(const n of e){if(""===n||n.length>3)return t;let e=0;for(let r=0;r<n.length;r++){const s=n.charCodeAt(r)-48;if(s<0||s>9)return t;e=10*e+s}if(e>255)return t}return""})(n);const l=[];o&&l.push(4865,4866),c&&l.push(49199,49200,49195,49196);const u=a(...l.flatMap(i)),w=[a(255,1,0,1,0)];if(n){const e=t.encode(n),r=a(0,i(e.length),e);w.push(a(i(0),i(r.length+2),i(r.length),r))}w.push(a(i(11),0,2,1,0)),w.push(a(i(10),0,6,0,4,0,29,0,23));const f=a(...s.flatMap(i));if(w.push(a(i(13),i(f.length+2),i(f.length),f)),o&&r){let t;if(w.push(c?a(i(43),0,5,4,3,4,3,3):a(i(43),0,3,2,3,4)),w.push(a(i(45),0,2,1,1)),r?.x25519&&r?.p256)t=h(a(0,29,i(r.x25519.length),r.x25519),a(0,23,i(r.p256.length),r.p256));else if(r?.x25519)t=a(0,29,i(r.x25519.length),r.x25519);else if(r?.p256)t=a(0,23,i(r.p256.length),r.p256);else{if(!(r instanceof A0))throw 0;t=a(0,23,i(r.length),r)}w.push(a(i(51),i(t.length+2),i(t.length),t))}const y=h(...w);return L(1,a(i(771),e,0,i(u.length),u,1,0,i(y.length),y))}(this.cr,this.sn,{x25519:n.pk,p256:e.pk},{tls13:this.s13,tls12:this.s12});this.rh(c),await o.write(U(22,c,769));const l=await this.rsh(r);if(l.isHRR)throw 0;if(l.ks?.group&&this.kps.has(l.ks.group)){const t=this.kps.get(l.ks.group);this.ekp=t.kp}l.isTls13?await this.h13(r,o,l):await this.h12(r,o),this.hc=!0}finally{r.releaseLock(),o.releaseLock()}}async rsh(t){for(;;){const{value:e,done:n}=await this.rc(t);if(n)throw 0;let r;for(this.rp.feed(e);r=this.rp.next();){if(21===r.type){if(x(r.fragment))continue;throw 0}if(22!==r.type)continue;let t;for(this.hp.feed(r.fragment);t=this.hp.next();){if(2!==t.type)continue;this.rh(t.raw);const e=C(t.body);if(this.sr=e.sr,this.cs=e.cs,this.cc=this.gfc(e.cs),this.is13=e.isTls13,!this.cc)throw 0;return e}}}}async h12(t,e){let n=null;if(await this.ph(t,async t=>{switch(t.type){case 11:{this.rh(t.raw);const e=T(t.body);if(!e)throw 0;await this.ac(e);break}case 12:this.rh(t.raw),n=function(t){let e=0;e++;const n=o(t,e);e+=2;const r=t[e++];return{nc:n,spk:t.slice(e,e+r)}}(t.body);break;case 14:return this.rh(t.raw),1;case 13:throw 0;default:this.rh(t.raw)}},"err"),!this.sc||!n)throw 0;const i=r.get(n.nc);if(!i)throw 0;const l=this.kps.get(n.nc);if(!l)throw 0;const w=await m(l.kp.privateKey,n.spk,i),f=L(16,a(l.pk.length,l.pk));this.rh(f);const d=this.cc.hash;this.ms=await p(w,"master secret",h(this.cr,this.sr),48,d);const g=this.cc.keyLen,b=this.cc.ivLen,A=await p(this.ms,"key expansion",h(this.sr,this.cr),2*g+2*b,d);this.cwk=A.slice(0,g),this.swk=A.slice(g,2*g),this.cwi=A.slice(2*g,2*g+b),this.swi=A.slice(2*g+b,2*g+2*b),await e.write(U(22,f)),await e.write(U(20,a(1)));const k=L(20,await p(this.ms,"client finished",await y(d,this.ts()),12,d));this.rh(k),await e.write(U(22,await this.e12(k,22)));let S=!1;await this.pr(t,async t=>{if(21===t.type){if(x(t.fragment))return;throw 0}if(20===t.type)return void(S=!0);if(22!==t.type||!S)return;const e=await this.d12(t.fragment,22);if(20!==e[0])return;const n=c(e,1),r=e.slice(4,4+n),s=await p(this.ms,"server finished",await y(d,this.ts()),12,d);if(!u(r,s))throw 0;return 1},"err")}async h13(t,n,s){const a=r.get(s.ks?.group);if(!a||!s.ks?.key?.length)throw 0;const i=this.cc.hash,o=w(i),c=this.cc.keyLen,l=this.cc.ivLen,p=await m(this.ekp.privateKey,s.ks.key,a),b=await d(i,null,new A0(o)),A=await g(i,b,"derived",await y(i,e),o);this.hs=await d(i,A,p);const k=await y(i,this.ts()),S=await g(i,this.hs,"c hs traffic",k,o),v=await g(i,this.hs,"s hs traffic",k,o);[this.chk,this.chi]=await E(i,S,c,l),[this.shk,this.shi]=await E(i,v,c,l);const C=await g(i,v,"finished",e,o);let P=!1;const M=async t=>{switch(t.type){case 8:case 15:default:this.rh(t.raw);break;case 11:{const e=T(t.body,1);if(!e)throw 0;await this.ac(e),this.rh(t.raw);break}case 13:throw 0;case 20:{const e=await f(i,C,await y(i,this.ts()));if(!u(e,t.body))throw 0;this.rh(t.raw),P=!0;break}}};await this.pr(t,async t=>{if(20===t.type||22===t.type)return;if(21===t.type){if(x(t.fragment))return;throw 0}if(23!==t.type)return;const e=await this.d13h(t.fragment),n=e[e.length-1],r=e.slice(0,-1);if(22===n){this.hp.feed(r);for(let t;t=this.hp.next();)if(await M(t),P)return 1}},"err");const H=await y(i,this.ts()),D=await g(i,this.hs,"derived",await y(i,e),o),R=await d(i,D,new A0(o)),_=await g(i,R,"c ap traffic",H,o),W=await g(i,R,"s ap traffic",H,o);[this.cak,this.cai]=await E(i,_,c,l),[this.sak,this.sai]=await E(i,W,c,l);const I=await g(i,S,"finished",e,o),$=L(20,await f(i,I,await y(i,this.ts())));this.rh($),await n.write(U(23,await this.e13h(h($,[22])))),this.csn=0n,this.ssn=0n}async e12(t,e){const n=this.csn++,r=P(n),s=h(r,[e],i(771),i(t.length)),a=l(8);return h(a,await A(this.cwk,h(this.cwi,a),t,s))}async d12(t,e){const n=this.ssn++,r=P(n),s=t.slice(0,8),a=t.slice(8);return k(this.swk,h(this.swi,s),a,h(r,[e],i(771),i(a.length-16)))}async e13h(t){const e=M(this.chi,this.csn++),n=a(23,3,3,i(t.length+16));return A(this.chk,e,t,n)}async d13h(t){const e=M(this.shi,this.ssn++),n=a(23,3,3,i(t.length));return k(this.shk,e,t,n)}async e13(t){const e=h(t,[23]),n=M(this.cai,this.csn++),r=a(23,3,3,i(e.length+16));return A(this.cak,n,e,r)}async d13(t){const e=M(this.sai,this.ssn++),n=a(23,3,3,i(t.length)),r=await k(this.sak,e,t,n);return{data:r.slice(0,-1),type:r[r.length-1]}}async write(t){if(!this.hc)throw 0;const e=this.sk.writable.getWriter();try{this.is13?await e.write(U(23,await this.e13(t))):await e.write(U(23,await this.e12(t,23)))}finally{e.releaseLock()}}async read(){for(;;){let t;for(;t=this.rp.next();){if(21===t.type){if(0===t.fragment[1])return null;throw 0}if(23!==t.type)continue;if(!this.is13)return this.d12(t.fragment,23);const{data:e,type:n}=await this.d13(t.fragment);if(23===n)return e;if(22!==n)continue;let r;for(this.hp.feed(e);r=this.hp.next();)if(4!==r.type&&24===r.type)throw 0}const e=this.sk.readable.getReader();try{const{value:t,done:n}=await this.rc(e);if(n)return null;this.rp.feed(t)}finally{e.releaseLock()}}}close(){this.sk.close()}async cn(){if(!this.hc)return;const w=this.sk.writable.getWriter();try{let c;if(this.is13){const e=h(a(1,0),[21]),n=M(this.cai,this.csn++),r=a(23,3,3,i(e.length+16));c=U(23,await A(this.cak,n,e,r))}else{c=U(21,await this.e12(a(1,0),21))}await w.write(c)}finally{w.releaseLock()}}}}})();
export const TlsClient=F().TlsClient;

function tlsShut(x) {
  try {
    const p = x.close();
    if (p && p.catch) p.catch(() => {});
  } catch {}
}

function tlsStream(c, rest) {
  let first = rest && rest.byteLength ? rest : null;
  return {
    readable: new ReadableStream({
      start(k) {
        if (first) {
          k.enqueue(first);
          first = null;
        }
      },
      async pull(k) {
        try {
          const d = await c.read();
          if (d) k.enqueue(d);
          else k.close();
        } catch (e) {
          k.error(e);
        }
      },
      cancel() {
        tlsShut(c);
      },
    }),
    writable: new WritableStream({
      write: (d) => c.write(d),
      close() {
        return c.cn().catch(() => {});
      },
      abort() {
        tlsShut(c);
      },
    }),
    close() {
      tlsShut(c);
    },
  };
}

export async function tlsProxy(sock, host, req) {
  let c = null;
  try {
    c = new TlsClient(sock, { serverName: host });
    await c.handshake();
    await c.write(req);
    let buf = new Uint8Array(0);
    for (;;) {
      const d = await c.read();
      if (!d || !d.byteLength) throw new Error('eof');
      const m = new Uint8Array(buf.length + d.length);
      m.set(buf);
      m.set(d, buf.length);
      buf = m;
      if (buf.length >= 12 && buf[9] !== 50) throw new Error('reject');
      let pos = -1;
      for (let i = 0; i + 3 < buf.length; i++) {
        if (buf[i] === 13 && buf[i + 1] === 10 && buf[i + 2] === 13 && buf[i + 3] === 10) {
          pos = i + 4;
          break;
        }
      }
      if (pos >= 0) {
        c.to = 0;
        return tlsStream(c, buf.subarray(pos));
      }
      if (buf.length > 8192) throw new Error('big');
    }
  } catch (e) {
    tlsShut(c || sock);
    throw e;
  }
}
