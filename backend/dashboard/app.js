"use strict";
const $ = id => document.getElementById(id);
let key = "", offset = 0, generation = 0;
const limit = 25, maxBytes = 8 * 1024 * 1024;
const messages = {401:"API anahtarı geçersiz veya iptal edilmiş.",403:"Erişim reddedildi.",404:"Rapor bulunamadı.",413:"Dosya boyutu sınırı aşıldı.",422:"JSON raporu beklenen şemaya uymuyor.",429:"Çok fazla istek. Biraz sonra dene.",503:"Rapor veritabanı şu anda kullanılamıyor."};
function message(id, text, error=false){$(id).textContent=text;$(id).classList.toggle("error",error);}
async function api(path, options={}){
  const token=key, epoch=generation;
  const response=await fetch(path,{...options,headers:{"X-API-Key":token,...options.headers},cache:"no-store",credentials:"omit",redirect:"error"});
  if(epoch!==generation) throw new Error("Oturum değişti.");
  if(!response.ok) throw new Error(messages[response.status] || "İstek başarısız.");
  return response.json();
}
function cell(row,value){const td=document.createElement("td");td.textContent=String(value??"—");row.append(td);return td;}
function date(value){const d=new Date(value);return Number.isNaN(d.getTime())?"—":d.toLocaleString("tr-TR");}
function reset(){$("nav").hidden=true;$("sidebar").classList.remove("open");$("menu").setAttribute("aria-expanded","false");generation++;key="";offset=0;$("key").value="";$("rows").replaceChildren();$("findings").replaceChildren();$("severity").replaceChildren();$("detailId").textContent="";$("detailNotice").textContent="";$("detail").hidden=true;$("file").value="";$("workspace").hidden=true;$("login").hidden=false;$("logout").hidden=true;$("connectionDot").classList.remove("online");$("connectionLabel").textContent="Bağlı değil";message("loginStatus","");message("status","");}
function view(name){
  if(!key || $("workspace").hidden)return;
  const labels={overview:["Genel bakış","Son yüklenen raporların ve bulguların görünümü."],reports:["Rapor geçmişi","Kaydedilmiş raporları incele."],import:["Rapor yükle","Normalize JSON raporunu içe aktar."]};
  $("heading").textContent=labels[name][0];$("crumb").textContent=labels[name][0];$("subtitle").textContent=labels[name][1];
  $("overview").hidden=name!=="overview";$("reports").hidden=name==="import";$("import").hidden=name!=="import";$("detail").hidden=true;
  document.querySelectorAll("[data-view]").forEach(b=>b.setAttribute("aria-current",b.dataset.view===name?"page":"false"));
  $("sidebar").classList.remove("open");$("menu").setAttribute("aria-expanded","false");
}
function render(data){const items=data.items;$("rows").replaceChildren();$("reportCount").textContent=items.length;$("findingCount").textContent=items.reduce((s,r)=>s+r.finding_count,0);$("errorCount").textContent=items.reduce((s,r)=>s+Number(r.scanner_error_count),0);
  if(!items.length){const row=document.createElement("tr");const td=cell(row,"Henüz rapor yok.");td.colSpan=5;$("rows").append(row);}
  for(const r of items){const row=document.createElement("tr");cell(row,r.id.slice(0,12));cell(row,date(r.created_at));cell(row,r.finding_count);cell(row,r.scanner_error_count);const td=cell(row,"");const b=document.createElement("button");b.className="secondary";b.textContent="Aç";b.addEventListener("click",()=>detail(r.id));td.append(b);$("rows").append(row);}
  $("prev").disabled=offset===0;$("next").disabled=items.length<limit;$("page").textContent="Sayfa "+(offset/limit+1);
}
let loading=false;
async function refresh(newOffset=offset){if(loading)return;loading=true;const epoch=generation;try{const data=await api("/v1/reports?limit="+limit+"&offset="+newOffset);if(epoch!==generation)return;offset=newOffset;render(data);message("status","");}catch(e){if(epoch===generation)message("status",e.message,true);}finally{loading=false;}}
async function detail(id){const epoch=generation;try{const data=await api("/v1/reports/"+encodeURIComponent(id));if(epoch!==generation)return;$("detailId").textContent=data.id+" · "+date(data.created_at);$("findings").replaceChildren();$("severity").replaceChildren();const counts=new Map();for(const f of data.report.findings){counts.set(f.severity,(counts.get(f.severity)||0)+1);const row=document.createElement("tr");cell(row,f.severity);cell(row,f.engine);cell(row,f.rule_id);cell(row,(f.path??"—")+(f.line?":"+f.line:""));$("findings").append(row);}for(const [s,n] of counts){const span=document.createElement("span");span.className=["CRITICAL","HIGH"].includes(s)?s.toLowerCase():"";span.textContent=s+" · "+n;$("severity").append(span);}$("detailNotice").textContent=data.report.findings.length+" bulgu · "+data.report.scanner_error_count+" tarayıcı hatası";$("detail").hidden=false;$("detail").scrollIntoView({block:"start"});message("status","");}catch(e){if(epoch===generation)message("status",e.message,true);}}
$("loginForm").addEventListener("submit",async e=>{e.preventDefault();const button=e.submitter;button.disabled=true;generation++;const epoch=generation;key=$("key").value.trim();$("key").value="";message("loginStatus","Bağlanıyor…");try{const data=await api("/v1/reports?limit="+limit+"&offset=0");if(epoch!==generation)return;offset=0;render(data);$("login").hidden=true;$("workspace").hidden=false;$("nav").hidden=false;$("logout").hidden=false;$("connectionLabel").textContent="Bağlı";$("connectionDot").classList.add("online");view("overview");}catch(e){if(epoch===generation){key="";message("loginStatus",e.message,true);}}finally{button.disabled=false;}});
$("importForm").addEventListener("submit",async e=>{e.preventDefault();const file=$("file").files[0];if(!file)return;if(file.size>maxBytes){message("status",messages[413],true);return;}const epoch=generation;const button=e.submitter;button.disabled=true;try{const text=await file.text();JSON.parse(text);if(epoch!==generation)return;const data=await api("/v1/reports",{method:"POST",headers:{"Content-Type":"application/json"},body:text});if(epoch!==generation)return;$("file").value="";view("reports");await refresh(0);if(epoch!==generation)return;message("status","Rapor kaydedildi: "+data.analysis.finding_count+" bulgu.");}catch(e){if(epoch===generation)message("status",e instanceof SyntaxError?"Geçersiz JSON dosyası.":e.message,true);}finally{button.disabled=false;}});
document.querySelectorAll("[data-view]").forEach(b=>b.addEventListener("click",()=>view(b.dataset.view)));
$("heroUpload").addEventListener("click",()=>view("import"));$("refresh").addEventListener("click",()=>refresh());$("prev").addEventListener("click",()=>refresh(Math.max(0,offset-limit)));$("next").addEventListener("click",()=>refresh(offset+limit));$("closeDetail").addEventListener("click",()=>{$("detail").hidden=true;});$("logout").addEventListener("click",reset);$("menu").addEventListener("click",()=>{const opened=$("sidebar").classList.toggle("open");$("menu").setAttribute("aria-expanded",String(opened));});
window.addEventListener("pagehide",reset);
