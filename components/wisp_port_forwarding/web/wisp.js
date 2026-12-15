// Mount beside the native entity table, reusing ESPHome V3 tab styles.
(() => {
  const start = async () => {
    const host = document.createElement('section');
    host.id = 'wisp-manager';
    const app = document.querySelector('esp-app');
    // Keep the panel outside Lit's managed entity-table template.
    // The entity column is shared with the native OTA panel.
    const mount = () => {
      const column = app?.shadowRoot?.querySelector('#col_entities');
      const table = column?.querySelector('esp-entity-table');
      if (!table) return false;
      if (host.parentNode !== column || table.nextElementSibling !== host) {
        table.after(host);
      }
      return true;
    };
    const stylesheet = document.createElement('link');
    stylesheet.rel = 'stylesheet';
    stylesheet.href = '/0.css';
    host.append(stylesheet);
    if (app) {
      await customElements.whenDefined('esp-app');
      await app.updateComplete;
    }
    if (!mount()) document.body.prepend(host);
    // Native updates can recreate the OTA section; preserve our form state.
    if (app?.shadowRoot) {
      new MutationObserver(mount).observe(app.shadowRoot, {childList:true, subtree:true});
    }
    const el = (tag, text, parent) => {
      const node = document.createElement(tag);
      if (text) node.textContent = text;
      if (parent) parent.append(node);
      return node;
    };
    const title = el('div','WISP Port Forwarding',host);
    title.className = 'tab-header';
    title.addEventListener('dblclick', () => document.dispatchEvent(
      new CustomEvent('entity-tab-header-double-clicked')));
    const panel = el('div','',host);
    panel.className = 'tab-container';
    const message = el('p','',panel);
    message.setAttribute('role','status');
    const apStatus = el('p','',panel);
    const performance = el('div','',panel);
    const list = el('div','',panel);
    const clients = el('div','',panel);
    const form = el('form','',panel);
    const field = (label,type) => {
      const wrapper=el('label',label,form);
      const input=el(type==='select'?'select':'input','',wrapper);
      if(type!=='select') input.type=type;
      return input;
    };
    const protocol=field('Protocol','select');
    for(const [v,t] of [[6,'TCP'],[17,'UDP']]) {const o=el('option',t,protocol);o.value=v;}
    const port=field('External port','number'), target=field('IP or MAC address','text'), dest=field('Internal port','number');
    for(const n of [port,dest]) {n.min=1;n.max=65535;n.required=true;}
    target.required=true;target.maxLength=17;
    const client=field('Connected client','select');
    el('option','Select a client',client).value='';
    client.onchange=()=>{if(client.value) target.value=client.value;};
    const enabled=field('Enabled','checkbox');enabled.checked=true;
    const save=el('button','Save',form);save.type='submit';
    const cancel=el('button','Cancel',form);cancel.type='button';cancel.hidden=true;
    let original=null, busy=false, refreshing=false, lastData='';
    let followPort=true;
    port.oninput=()=>{if(followPort) dest.value=port.value;};
    dest.oninput=()=>{followPort=!dest.value||dest.value===port.value;};
    const edit=r=>{original=r;protocol.value=r?.protocol??6;port.value=r?.port??'';target.value=r?.target??'';client.value='';dest.value=r?.dest??'';enabled.checked=r?.enabled??true;followPort=!r||r.port===r.dest;cancel.hidden=!r;};
    cancel.onclick=()=>edit(null);
    async function command(action,r,old) {
      if(busy)return;
      busy=true;save.disabled=true;
      try {
        const q=new URLSearchParams({confirm:'wisp',action,old_protocol:old?.protocol??0,old_port:old?.port??0,protocol:r.protocol,port:r.port,target:r.target,dest:r.dest,enabled:r.enabled?'1':'0'});
        const response=await fetch('/wisp/api?'+q,{method:'POST',cache:'no-store'});
        if(!response.ok)throw Error('HTTP '+response.status);
        message.textContent='Request queued; check the rule list for the result.';
        await new Promise(resolve=>setTimeout(resolve,1500));
        const result=await refresh();
        if(result?.result==='saved' && action==='save') {
          const rule=result.rules.find(x=>x.protocol===r.protocol && x.port===r.port);
          if(rule?.status==='CONFLICT') message.textContent='Saved but inactive: conflicting forwarding rule. Only one external port per protocol and internal endpoint is supported.';
          edit(null);
        }
      } catch(e){message.textContent=e.message;} finally{busy=false;save.disabled=false;}
    }
    form.onsubmit=e=>{e.preventDefault();command('save',{protocol:+protocol.value,port:+port.value,target:target.value.trim(),dest:+dest.value,enabled:enabled.checked},original);};
    async function refresh(){
      if(refreshing)return;
      refreshing=true;
      try {
        const response=await fetch('/wisp/api',{cache:'no-store'});
        if(!response.ok)throw Error('HTTP '+response.status);
        const data=await response.json();
        const serialized=JSON.stringify(data);
        if(serialized===lastData)return data;
        lastData=serialized;
        apStatus.textContent = typeof data.ap_up==='boolean'
          ? 'Access point: '+(data.ap_up?'Up':'Down')+' (requested '+(data.ap_requested?'on':'off')+')' : '';
        performance.replaceChildren();
        if(data.performance) {
          el('strong','Performance diagnostics (60 s snapshot)',performance);
          const labels={heap_free:'Free heap (bytes)',heap_min:'Minimum heap (bytes)',heap_largest:'Largest free block (bytes)',dhcp_max_ms:'Maximum DHCP lookup (ms)',reconcile_max_us:'Maximum reconciliation (µs)',reconcile_count:'Reconciliations',skipped:'Skipped reconciliations',queue_failed:'Reconciliation queue failures',arp_failed:'ARP queue failures',json_count:'JSON snapshots',json_max_us:'Maximum JSON build (µs)',uptime_s:'Uptime (s)',reset_reason:'ESP-IDF reset reason (code)'};
          for(const [key,label] of Object.entries(labels)) el('div',label+': '+data.performance[key],performance);
        }
        list.replaceChildren();
        for(const r of data.rules){
          const row=el('div','',list);row.className='wisp-rule';
          el('span',(r.protocol===6?'TCP':'UDP')+' '+r.port+' → '+r.target+(r.target.includes(':')?' ('+(r.ip==='0.0.0.0'?'No IP':r.ip)+')':'')+':'+r.dest+' ['+r.status+']',row);
          if(r.status==='CONFLICT') {
            const resolved=r.ip;
            const other=data.rules.find(x=>x!==r && x.enabled && x.protocol===r.protocol && x.dest===r.dest && x.ip===resolved && resolved!=='0.0.0.0' && x.status==='ACTIVE');
            el('small',other?'Destination already served by external port '+other.port+'. This rule remains inactive until the conflict clears.':'Conflicting mapping: this rule is not active.',row);
          }
          if(r.dynamic){
            const b=el('button','Edit',row);b.onclick=()=>edit(r);
            const t=el('button',r.enabled?'Disable':'Enable',row);t.onclick=()=>command('save',{...r,enabled:!r.enabled},r);
            const d=el('button','Delete',row);d.onclick=()=>{if(confirm('Delete this forwarding rule?'))command('delete',r,r);};
          }else el('small','Static YAML rule',row);
        }
        const selected=client.value;client.replaceChildren();
        el('option','Select a client',client).value='';
        clients.replaceChildren();
        el('strong','Connected Clients',clients);
        for(const c of data.clients){
          const description=c.mac+' — '+(c.ip==='0.0.0.0'?'Unknown IP':c.ip)+' ['+(c.source||'Unknown')+']';
          el('div',description,clients);
          el('option',description,client).value=c.mac;
        }
        if(!data.clients.length)el('div','No connected clients',clients);
        // Preserve the selection only while that client is still available.
        client.value=data.clients.some(c=>c.mac===selected)?selected:'';
        if(data.result)message.textContent='Last operation: '+data.result;
        return data;
      }catch(e){message.textContent=e.message;}finally{refreshing=false;}
    }
    refresh();setInterval(()=>{if(!busy&&!document.hidden)refresh();},3000);
  };
  if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',start,{once:true});else start();
})();
