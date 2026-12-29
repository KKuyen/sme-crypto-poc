'use strict';
(()=>{
const $=s=>document.querySelector(s),E=s=>String(s??'').replace(/[&<>"']/g,c=>`&#${c.charCodeAt(0)};`);
const STATE={Draft:'Nháp',Submitted:'Chờ duyệt',Approved:'Đã duyệt',Rejected:'Bị từ chối'};
const ROLE={user:'Nhân viên',manager:'Quản lý',admin:'Quản trị',partner:'Đối tác'};
const EVENT={created:'tạo tài liệu',updated:'sửa nội dung',file_uploaded:'tải tệp lên',file_downloaded:'tải tệp về',pii_viewed:'xem thông tin cá nhân',submitted:'gửi duyệt',approved:'duyệt',rejected:'từ chối',reopened:'mở lại'};
const COMPANY={'tenant-a':'Công ty A','tenant-b':'Công ty B','tenant-c':'Công ty C'};
const PAGE=20;let me=null,timer;
const has=r=>me.roles.includes(r),writer=()=>has('user')||has('manager');
const when=t=>t?new Date(t).toLocaleString('vi-VN',{dateStyle:'short',timeStyle:'short'}):'Dữ liệu mẫu';
const size=n=>n<1024?n+' B':n<1048576?Math.round(n/1024)+' KB':(n/1048576).toFixed(1).replace('.',',')+' MB';
const tag=s=>`<span class="tag ${E(s)}">${E(STATE[s]||s)}</span>`;
function toast(t,bad){const x=$('#toast');x.textContent=t;x.className=bad?'bad':'';clearTimeout(timer);timer=setTimeout(()=>x.textContent='',bad?7000:3500)}
class Fail extends Error{constructor(r,j){super(j.error&&typeof j.error==='string'?j.error:r.status===429?'Thao tác quá nhanh, thử lại sau giây lát':r.status===422?'Dữ liệu nhập chưa hợp lệ':'Có lỗi xảy ra ('+r.status+')');this.status=r.status;this.mfa=r.headers.get('x-step-up')==='mfa'}}
async function api(path,opt={}){
  const r=await fetch('/api/'+path,{...opt,headers:{'X-App':'1',...(opt.json?{'Content-Type':'application/json'}:{}),...opt.headers},body:opt.json?JSON.stringify(opt.json):opt.body});
  if(!r.ok){let j={};try{j=await r.json()}catch{}const f=new Fail(r,j);if(r.status===401&&!f.mfa&&path!=='me'){location.href='/login?next='+encodeURIComponent(location.pathname);return new Promise(()=>{})}throw f}
  return opt.raw?r:r.json()}
const go=p=>{history.pushState(null,'',p);route()};
document.addEventListener('click',e=>{const a=e.target.closest('a[data-go]');if(a&&!e.metaKey&&!e.ctrlKey){e.preventDefault();go(a.getAttribute('href'))}});
addEventListener('popstate',()=>route());
function ask(title,text,ok,opt={}){return new Promise(res=>{const d=$('#ask');
  d.innerHTML=`<form method="dialog"><h2>${E(title)}</h2><p>${E(text)}</p>${opt.note?`<textarea id="why" aria-label="Lý do" required maxlength="500" placeholder="Nêu rõ cần sửa gì"></textarea>`:''}<div class="row"><button value="" formnovalidate>Hủy</button><button value="ok" class="${opt.danger?'danger':'main'}">${E(ok)}</button></div></form>`;
  d.returnValue='';d.onclose=()=>res(d.returnValue==='ok'?(opt.note?$('#why').value.trim():true):null);d.showModal()})}
function top(){const p=location.pathname,on=x=>p===x?'aria-current="page"':'';
  $('#top').innerHTML=`<div class="bar"><b>Quản lý tài liệu</b><nav aria-label="Chính"><a data-go href="/" ${on('/')}>Tài liệu</a>${has('manager')?`<a data-go href="/review" ${on('/review')}>Chờ tôi duyệt</a>`:''}</nav><div class="who">${E(me.name)}<br><span>${E(me.roles.map(r=>ROLE[r]).filter(Boolean).join(', '))}, ${E(COMPANY[me.tenant]||me.tenant)}</span></div><button id="out">Đăng xuất</button></div>`;
  $('#out').onclick=async()=>{const r=await fetch('/logout',{method:'POST',headers:{'X-App':'1'}});location.href=(await r.json()).url}}
function show(html,title){$('#main').innerHTML=html;document.title=title+' | Quản lý tài liệu';scrollTo(0,0)}
function gate(){$('#top').innerHTML='';show(`<section class="panel gate"><h1>Quản lý tài liệu</h1><p>Soạn, gửi duyệt và lưu trữ hợp đồng của công ty bạn. Tệp và thông tin cá nhân được mã hóa trước khi lưu.</p>${new URLSearchParams(location.search).has('loi')?'<p class="note Rejected">Đăng nhập chưa thành công. Hãy thử lại.</p>':''}<a class="btn main" href="/login?next=${encodeURIComponent(location.pathname)}">Đăng nhập</a></section>`,'Đăng nhập')}

async function list(review){
  let state='',q='',off=0,run=0;
  show(`<div class="row between"><h1>${review?'Chờ tôi duyệt':'Tài liệu'}</h1>${!review&&writer()?'<a data-go class="btn main" href="/new">Tạo tài liệu</a>':''}</div>
  ${review?'<p class="mute">Tài liệu người khác trong công ty đã gửi. Bạn không duyệt được tài liệu của chính mình.</p><div class="field"></div>':`<div class="filters"><input id="q" type="search" placeholder="Tìm theo tên tài liệu" aria-label="Tìm theo tên"><select id="st" aria-label="Trạng thái"><option value="">Mọi trạng thái</option>${Object.entries(STATE).map(([k,v])=>`<option value="${k}">${v}</option>`).join('')}</select></div>`}<div id="rows"><p class="mute">Đang tải…</p></div>`,review?'Chờ tôi duyệt':'Tài liệu');
  const load=async()=>{const n=++run;let d;try{d=await api('docs?'+new URLSearchParams({sort:'new',limit:PAGE,offset:off,state,q,view:review?'review':''}))}catch(e){if(n===run&&$('#rows'))$('#rows').innerHTML=`<p class="note Rejected">${E(e.message)}</p>`;return}
    if(n!==run||!$('#rows'))return;
    $('#rows').innerHTML=!d.items.length?`<div class="panel empty"><h2>${q||state?'Không có tài liệu khớp':review?'Không còn tài liệu nào chờ duyệt':'Chưa có tài liệu nào'}</h2>${!q&&!state&&!review&&writer()?'<p class="mute">Tạo tài liệu đầu tiên, đính kèm tệp rồi gửi duyệt.</p><a data-go class="btn main" href="/new">Tạo tài liệu</a>':''}</div>`:
    `<div class="scroll"><table><thead><tr><th>Tên tài liệu</th><th>Trạng thái</th><th class="hide">Người tạo</th><th class="hide">Cập nhật</th></tr></thead><tbody>${d.items.map(x=>`<tr><td><a data-go href="/docs/${x.id}">${E(x.title)}</a><div class="mute">Số ${x.id}${x.file_name?', có tệp đính kèm':''}${me.tenant!==x.tenant_id?', '+E(COMPANY[x.tenant_id]||x.tenant_id):''}</div></td><td>${tag(x.state)}</td><td class="hide">${E(x.owner_name)}</td><td class="hide nw">${E(when(x.updated_at))}</td></tr>`).join('')}</tbody></table></div>
    <div class="row between gap"><p class="mute">${off+1}–${off+d.items.length} trên ${d.total} tài liệu</p><div class="row"><button id="prev" ${off?'':'disabled'}>Trước</button><button id="next" ${off+PAGE<d.total?'':'disabled'}>Sau</button></div></div>`;
    if($('#prev')){$('#prev').onclick=()=>{off-=PAGE;load()};$('#next').onclick=()=>{off+=PAGE;load()}}};
  if(!review){let t;$('#q').oninput=e=>{clearTimeout(t);t=setTimeout(()=>{q=e.target.value.trim();off=0;load()},250)};$('#st').onchange=e=>{state=e.target.value;off=0;load()}}
  load()}

async function form(id){
  let d={title:''},pii='';
  if(id){d=await api('docs/'+id);if(d.file_name===undefined)d.file_name=null;pii=(await api(`docs/${id}/pii`)).pii}
  show(`<h1>${id?'Sửa tài liệu':'Tạo tài liệu'}</h1><form id="f" class="panel gap">
  <div class="field"><label for="t">Tên tài liệu</label><input id="t" required maxlength="200" value="${E(d.title)}" placeholder="Ví dụ: Hợp đồng thuê văn phòng 2027"></div>
  <div class="field"><label for="p">Thông tin cá nhân của các bên</label><textarea id="p" maxlength="2000" placeholder="Họ tên, số căn cước, số điện thoại">${E(pii)}</textarea><p class="hint">Phần này được mã hóa. Mỗi lần có người mở xem đều được ghi vào lịch sử.</p></div>
  <div class="field"><label for="u">Tệp đính kèm</label><input id="u" type="file" accept=".pdf,.docx,.xlsx,.png,.jpg,.jpeg"><p class="hint">${d.file_name?`Đang có: ${E(d.file_name)}. Chọn tệp mới để thay. `:''}PDF, DOCX, XLSX, PNG hoặc JPG, tối đa 10 MB.</p></div>
  <div class="row"><button class="main" id="save">${id?'Lưu thay đổi':'Lưu bản nháp'}</button><a data-go class="btn" href="${id?'/docs/'+id:'/'}">Hủy</a></div></form>`,id?'Sửa tài liệu':'Tạo tài liệu');
  let made=id;
  $('#f').onsubmit=async e=>{e.preventDefault();const file=$('#u').files[0],b=$('#save');
    if(file&&file.size>10485760)return toast('Tệp lớn hơn 10 MB',1);b.disabled=true;
    try{const json={title:$('#t').value,pii:$('#p').value};
      if(made)await api('docs/'+made,{method:'PUT',json});else made=(await api('docs',{method:'POST',json})).id;
      if(file)await api(`docs/${made}/file`,{method:'PUT',body:file,headers:{'X-Filename':encodeURIComponent(file.name),'Content-Type':'application/octet-stream'}});
      toast('Đã lưu');go('/docs/'+made)}catch(x){toast((made&&!id?'Đã lưu bản nháp nhưng chưa tải được tệp: ':'')+x.message,1);b.disabled=false}}}

async function detail(id){
  let d,h;try{d=await api('docs/'+id);h=await api(`docs/${id}/history`)}catch(e){if(e.status===403)return show(`<div class="panel empty"><h1>Bạn không có quyền xem tài liệu này</h1><p class="mute">Tài liệu thuộc người khác, thuộc công ty khác hoặc không tồn tại. Lần truy cập này đã được ghi lại.</p><a data-go class="btn" href="/">Về danh sách</a></div>`,'Không có quyền');throw e}
  const mine=d.owner_sub===me.sub,open=d.state==='Draft'||d.state==='Rejected',can={edit:open&&(mine||has('manager')),send:open&&mine,del:d.state==='Draft'&&mine,judge:d.state==='Submitted'&&has('manager')&&!mine,reopen:has('admin')&&d.state!=='Draft',pii:mine||has('manager'),file:d.file_name&&(mine||has('manager')||has('partner'))};
  const why=d.state==='Rejected'&&h.items.find(x=>x.action==='rejected'&&x.detail);
  show(`<p class="mute"><a data-go href="/">Tài liệu</a> / Số ${d.id}</p><div class="row between gap"><h1>${E(d.title)}</h1>${tag(d.state)}</div>
  ${d.tenant_id!==me.tenant?`<p class="note Rejected">Tài liệu này thuộc ${E(COMPANY[d.tenant_id]||d.tenant_id)}, không phải công ty của bạn.</p>`:''}
  ${why?`<p class="note Rejected"><b>Lý do từ chối:</b> ${E(why.detail)}</p>`:''}
  <div class="row gap">${can.judge?'<button class="main" data-do="approve">Duyệt</button><button class="danger" data-do="reject">Từ chối</button>':''}${can.send?'<button class="main" data-do="submit">Gửi duyệt</button>':''}${can.edit?`<a data-go class="btn" href="/docs/${id}/edit">Sửa</a>`:''}${can.del?'<button class="danger" data-do="delete">Xóa</button>':''}${can.reopen?'<button data-do="reopen">Mở lại để sửa</button>':''}</div>
  <div class="two"><div><section class="panel"><h2>Thông tin chung</h2><dl><dt>Người tạo</dt><dd>${E(d.owner_name)}</dd><dt>Công ty</dt><dd>${E(COMPANY[d.tenant_id]||d.tenant_id)}</dd><dt>Ngày tạo</dt><dd>${E(when(d.created_at))}</dd><dt>Tệp đính kèm</dt><dd>${d.file_name?`${E(d.file_name)} <span class="mute">(${size(d.file_size)})</span>${can.file?'<br><button data-do="download" class="gap">Tải về</button>':''}`:'<span class="mute">Không có</span>'}</dd></dl></section>
  ${can.pii?'<section class="panel"><h2>Thông tin cá nhân của các bên</h2><p class="mute">Đang được mã hóa. Mở xem sẽ được ghi vào lịch sử.</p><button data-do="pii" class="gap">Xem thông tin</button><div id="pii"></div></section>':''}</div>
  <section class="panel"><h2>Lịch sử</h2>${h.items.length?`<ul class="log">${h.items.map(x=>`<li><b>${E(x.actor_name||'Hệ thống')}</b> ${E(EVENT[x.action]||x.action)}${x.detail?`<br>${E(x.detail)}`:''}<div class="mute">${E(when(x.at))}</div></li>`).join('')}</ul>`:'<p class="mute">Chưa có hoạt động nào.</p>'}</section></div>`,d.title);
  $('#main').querySelectorAll('[data-do]').forEach(b=>b.onclick=async()=>{const a=b.dataset.do;b.disabled=true;
    try{if(a==='pii'){const r=await api(`docs/${id}/pii`);$('#pii').innerHTML=`<div class="secret">${E(r.pii||'Không có thông tin.')}</div>`;b.hidden=true;return}
      if(a==='download'){const r=await api(`docs/${id}/file`,{raw:1}),u=URL.createObjectURL(await r.blob()),l=document.createElement('a');l.href=u;l.download=d.file_name;l.click();setTimeout(()=>URL.revokeObjectURL(u),5000);return detail(id)}
      if(a==='delete'){if(!await ask('Xóa bản nháp?','Tài liệu và tệp đính kèm sẽ bị xóa hẳn, không khôi phục được.','Xóa',{danger:1}))return;await api('docs/'+id,{method:'DELETE'});toast('Đã xóa');return go('/')}
      let note='';if(a==='reject'&&!(note=await ask('Từ chối tài liệu?','Người tạo sẽ thấy lý do này và có thể sửa rồi gửi lại.','Từ chối',{note:1,danger:1})))return;
      if(a==='submit'&&!await ask('Gửi duyệt?','Sau khi gửi, bạn không sửa được cho đến khi có kết quả.','Gửi duyệt'))return;
      await api(`approvals/${id}/${a}`,{method:'POST',json:{note}});toast({submit:'Đã gửi duyệt',approve:'Đã duyệt',reject:'Đã từ chối',reopen:'Đã mở lại'}[a]);detail(id)}
    catch(e){if(e.mfa){if(await ask('Cần xác thực thêm','Việc này cần mã xác thực từ ứng dụng OTP của bạn. Xác thực xong hãy bấm lại "Mở lại để sửa".','Tiếp tục'))location.href='/login?mfa=1&next=/docs/'+id;return}toast(e.message,1)}
    finally{b.disabled=false}})}

async function route(){
  if(!me){try{me=await api('me')}catch{return gate()}}
  top();const p=location.pathname,m=p.match(/^\/docs\/(\d+)(\/edit)?$/);
  try{if(p==='/new')await form();else if(p==='/review')await list(true);else if(m)await(m[2]?form(m[1]):detail(m[1]));else await list(false)}
  catch(e){show(`<div class="panel empty"><h1>Chưa mở được trang</h1><p class="mute">${E(e.message)}</p><a data-go class="btn" href="/">Về danh sách</a></div>`,'Lỗi')}
  $('#main').focus({preventScroll:true})}
route();
})();
