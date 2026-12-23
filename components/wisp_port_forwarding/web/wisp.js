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
    const addRule=el('button','Add forwarding rule',panel);
    addRule.type='button';
    const form = el('form','',panel);
    form.hidden=true;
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
    const describeClient=c=>c.mac+' — '+(c.ip==='0.0.0.0'?'Unknown IP':c.ip)+' ['+(c.source||'Unknown')+']';
    // Rebuild options independently of the form fields so polling never replaces a draft.
    function fillClients(select,items,reserved=[]) {
      const selected=select.value;
      select.replaceChildren();
      el('option','Select a client',select).value='';
      for(const c of items) {
        const taken=reserved.some(row=>row.mac===c.mac);
        const option=el('option',describeClient(c)+(taken?' · Reserved':''),select);
        option.value=c.mac;
        option.disabled=taken;
        option.selected=!taken && c.mac===selected;
      }
    }
    const client=field('Client','select');
    el('option','Select a client',client).value='';
    client.onchange=()=>{if(client.value) target.value=client.value;};
    const enabled=field('Enabled','checkbox');enabled.checked=true;
    const save=el('button','Save',form);save.type='submit';
    const cancel=el('button','Cancel',form);cancel.type='button';
    let original=null, busy=false, refreshing=false, lastData='';
    let followPort=true;
    port.oninput=()=>{if(followPort) dest.value=port.value;};
    dest.oninput=()=>{followPort=!dest.value||dest.value===port.value;};
    // Inventory refreshes rebuild the rows only. Keep the current draft intact.
    function edit(r) {
      if(busy)return;
      original=r;
      protocol.value=r?.protocol??6;
      port.value=r?.port??'';
      target.value=r?.target??'';
      client.value='';
      dest.value=r?.dest??'';
      enabled.checked=r?.enabled??true;
      followPort=!r||r.port===r.dest;
      addRule.hidden=true;
      form.hidden=false;
      port.focus();
    }
    function closeRule() {
      original=null;
      form.hidden=true;
      addRule.hidden=false;
      addRule.focus();
    }
    addRule.onclick=()=>edit(null);
    cancel.onclick=closeRule;
    async function command(action,r,old,fromEditor=false) {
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
          if(fromEditor && rule?.dynamic && rule.dest===r.dest && rule.enabled===r.enabled &&
             rule.target.toUpperCase()===r.target.toUpperCase()) closeRule();
        }
      } catch(e){message.textContent=e.message;} finally{busy=false;save.disabled=false;}
    }
    form.onsubmit=e=>{e.preventDefault();command('save',{protocol:+protocol.value,port:+port.value,target:target.value.trim(),dest:+dest.value,enabled:enabled.checked},original,true);};
    // Keep the reservation editor alive while the inventory refreshes.
    let reservations;
    function createReservations() {
      const area=el('section','',panel);
      area.className='wisp-dhcp';
      el('strong','DHCP reservations',area);
      const note=el('p','',area), rows=el('div','',area);
      const add=el('button','Add reservation',area);
      const editor=el('form','',area);
      editor.hidden=true;
      const input=(name,max)=>{
        const item=el('input','',el('label',name,editor));
        item.maxLength=max; item.autocomplete='off';
        return item;
      };
      const picker=el('select','',el('label','Client',editor));
      const mac=input('MAC address',17), ip=input('IPv4 address',15), label=input('Hostname (label)',31);
      mac.required=ip.required=true;
      mac.placeholder='02:00:00:00:00:01';
      const submit=el('button','Save reservation',editor);
      const close=el('button','Cancel',editor);close.type='button';
      let current, revision, editing;
      close.onclick=()=>{editor.hidden=true;};
      function selectClient(row) {
        picker.value=row?.mac||'';
        mac.value=row?.mac||'';
        ip.value=row?.ip==='0.0.0.0'?'':row?.ip||'';
      }
      picker.onchange=()=>selectClient(current.clients.find(c=>c.mac===picker.value));
      mac.oninput=()=>{picker.value='';};
      function open(row,edit=false) {
        editing=edit; revision=current.reservation_revision;
        selectClient(row);
        picker.parentElement.hidden=edit;
        mac.readOnly=edit;
        label.value=row?.hostname||'';
        editor.hidden=false;
        (mac.value?ip:mac).focus();
      }
      add.onclick=()=>open();
      const status=el('p','',area);status.setAttribute('role','status');
      async function change(action,row,rev) {
        if(busy)return;
        busy=true; submit.disabled=close.disabled=add.disabled=true;
        try {
          const q=new URLSearchParams({confirm:'wisp',action,revision:rev,mac:row.mac,ip:row.ip,hostname:row.hostname});
          const response=await fetch('/wisp/api?'+q,{method:'POST',cache:'no-store'});
          if(!response.ok)throw Error('HTTP '+response.status);
          status.textContent='Reservation queued…';
          for(let attempt=0;attempt<5;attempt++) {
            await new Promise(resolve=>setTimeout(resolve,450));
            const state=await refresh();
            if(!state?.reservations)continue;
            const found=state.reservations.find(x=>x.mac===row.mac);
            if(action==='unreserve'?!found:found && !found.yaml && found.ip===row.ip && found.hostname===row.hostname) {
              editor.hidden=true;
              status.textContent=action==='unreserve'?'Reservation removed.':'Reservation saved. The client must renew to change address.';
              return;
            }
          }
          status.textContent=current.result || 'Check the reservation list and try again.';
        } catch(e) {status.textContent=e.message;}
        finally {busy=false; submit.disabled=close.disabled=add.disabled=false;}
      }
      editor.onsubmit=e=>{
        e.preventDefault();
        change(editing?'update_reservation':'reserve',
          {mac:mac.value.trim().toUpperCase(),ip:ip.value.trim(),hostname:label.value.trim()},revision);
      };
      return {open, render(data) {
        current=data; rows.replaceChildren();
        fillClients(picker,data.clients,data.reservations);
        const first=data.pool_first;
        const start=data.pool_start || '192.168.77.'+first;
        const end=data.pool_end || '192.168.77.'+(first+15);
        ip.placeholder=start;
        note.textContent='Pool '+start+' – '+end+' · Applies at DHCP renewal.'+
          (data.ethernet_lan?' YAML entries are read-only.':'');
        add.hidden=!data.reservation_editable;
        if(!data.reservations.length)el('p','No reservations',rows);
        for(const row of data.reservations) {
          const line=el('div','',rows);line.className='wisp-rule';
          el('span',(row.hostname?row.hostname+' · ':'')+row.mac+' → '+row.ip,line);
          if(row.yaml)el('small','YAML',line);
          else if(data.reservation_editable) {
            el('button','Edit',line).onclick=()=>open(row,true);
            el('button','Delete',line).onclick=()=>{
              if(confirm('Remove the DHCP reservation for '+row.mac+'?'))
                change('unreserve',row,data.reservation_revision);
            };
          }
        }
      }};
    }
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
          if ('lan_poll_us' in data.performance) Object.assign(labels, {
            lan_poll_us:'Maximum LAN poll (µs)', lan_wait_us:'Maximum LAN callback wait (µs)',
            lan_work_us:'Maximum LAN callback runtime (µs)', lan_busy:'LAN polls skipped (pending)',
            lan_failed:'LAN callback queue failures'
          });
          for(const [key,label] of Object.entries(labels)) el('div',label+': '+data.performance[key],performance);
        }
        list.replaceChildren();
        for(const r of data.rules){
          const row=el('div','',list);row.className='wisp-rule';
          el('span',(r.protocol===6?'TCP':'UDP')+' '+r.port+' → '+r.target+(r.target.includes(':')?' ('+(r.ip==='0.0.0.0'?'No IP':r.ip)+')':'')+':'+r.dest+' ['+r.status+']',row);
          if(r.reason) {
            const details=[];
            if(r.reason!=='ACTIVE') details.push(r.reason);
            if(r.arp_candidates) details.push(r.arp_candidates);
            if(data.ethernet_lan && r.target.includes(':')) {
              const leased=r.lease && r.lease!=='0.0.0.0';
              details.push('DHCP lease '+(leased?r.lease:'unknown'));
              if(leased && r.ip!=='0.0.0.0' && r.ip!==r.lease) details.push('ARP and lease differ');
            }
            if(r.changed_ms) details.push('Last change at uptime '+(r.changed_ms/1000).toFixed(1)+' s');
            if(r.gaps) {
              const duration=r.gap_open?'open':((r.gap_end_ms-r.gap_start_ms)>>>0)+' ms';
              details.push('Last gap #'+r.gaps+': '+r.gap_reason+' ('+duration+')');
              if(r.checks || r.retry_probe==='WAIT') details.push('Renewal checks '+r.checks+' · Extra ARP '+r.retry_probe);
              if(r.ack_age_ms>=0) details.push('ACK '+r.ack_age_ms+' ms before gap');
            }
            if(details.length)el('small',details.join(' · '),row);
          }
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
        if(data.reservations) {
          if(!reservations)reservations=createReservations();
          reservations.render(data);
        }
        fillClients(client,data.clients);
        clients.replaceChildren();
        el('strong',data.ethernet_lan?'Ethernet ARP neighbors':'Connected Clients',clients);
        for(const c of data.clients){
          const line=el('div','',clients);line.className='wisp-rule';
          el('span',describeClient(c),line);
          if(data.reservation_editable && !data.reservations.some(x=>x.mac===c.mac))
            el('button','Reserve',line).onclick=()=>reservations.open(c);
        }
        if(!data.clients.length)el('div',data.ethernet_lan?'No cached neighbors':'No connected clients',clients);
        if(data.result)message.textContent='Last operation: '+data.result;
        return data;
      }catch(e){message.textContent=e.message;}finally{refreshing=false;}
    }
    refresh();setInterval(()=>{if(!busy&&!document.hidden)refresh();},3000);
  };
  if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',start,{once:true});else start();
})();
