const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const script = fs.readFileSync(require.resolve('../hy2bridge/web/transports.js'), 'utf8');
const all = ['xhttp-h2','xhttp-h3','xhttp-split','masque-h2','masque-h3'];
const options = (profiles = all) => ({
  enabled: true,
  transport_profiles: Object.fromEntries(profiles.map(id => [id, true]))
});

class Element {
  children = [];
  events = {};
  dataset = {};
  value = '';
  disabled = false;
  checked = false;
  addEventListener(type, fn) { this.events[type] = fn; }
  fire(type) { return this.events[type](); }
  append(...nodes) { this.children.push(...nodes); }
  focus() { this.focused = true; }
  setAttribute(k, v) { this[k] = v; }
  removeAttribute(k) { delete this[k]; }
  setCustomValidity(message) { this.message = message; }
}

function setup(fetch = async () => options()) {
  const elements = new Map();
  const inputs = [];
  const get = id => {
    if (!elements.has(id)) elements.set(id, new Element());
    return elements.get(id);
  };
  const window = {};
  const document = {
    getElementById: get,
    createElement: tag => {
      const e = new Element();
      if (tag === 'input') inputs.push(e);
      return e;
    }
  };
  vm.runInNewContext(script, {window, document});
  const protocol = get('protocol');
  protocol.value = 'vless';
  get('vpn_port').defaultValue = get('vpn_port').value = '443';
  get('masque_port').value = '8443';
  const form = {elements:{namedItem:get}};
  const api = async path => {
    assert.equal(path, '/api/fleet/provision/options');
    return fetch();
  };
  let invalidated = 0;
  const profile = window.RimeTransports.create(form, api, () => {invalidated++;});
  const check = id => inputs.find(box => box.dataset.transport === id);
  const select = async (mode = 'profiles') => {
    protocol.value = mode;
    protocol.fire('change');
    await new Promise(resolve => setImmediate(resolve));
  };
  const choose = ids => {
    for (const item of inputs) item.checked = ids.includes(item.dataset.transport);
    get('transport-panel').fire('change');
  };
  const payload = () => {
    const data = {protocol:protocol.value, vpn_port:Number(get('vpn_port').value), masque_port:get('masque_port').value};
    if (!profile.prepare(data)) return null;
    return JSON.parse(JSON.stringify(data));
  };
  return {get, profile, select, check, choose, payload, ...window.RimeTransports, invalidated:()=>invalidated};
}

test('legacy deployments do not send new profile options', async () => {
  const h=setup();
  for(const protocol of ['vless','hysteria2']){
    await h.select(protocol);
    assert.deepEqual(h.payload(),{protocol,vpn_port:443});
    assert.equal(h.get('transport-panel').hidden,true);
    assert.equal(h.get('masque_port').disabled,true);
  }
});

test('all 31 nonempty XHTTP and MASQUE selections emit only the active ports', async () => {
  const h=setup();
  await h.select();
  assert.equal(h.check('xhttp-h2').checked,true);
  for(let mask=1;mask<32;mask++){
    const ids=all.filter((_,i)=>mask & (1<<i));
    const xhttp=ids.some(id=>id.startsWith('xhttp-'));
    const masque=ids.some(id=>id.startsWith('masque-'));
    h.choose(ids);
    assert.equal(h.get('vpn_port').disabled,!xhttp);
    assert.equal(h.get('masque_port').disabled,!masque);
    assert.deepEqual(h.payload(),{protocol:'vless',vpn_port:xhttp?443:8443,
      transport_profiles:ids,...(masque?{masque_port:8443}:{})});
  }
  h.choose(['xhttp-split']);
  assert.equal(h.get('vpn-port-hint').textContent,'TCP и UDP');
  await h.select('vless');
  assert.deepEqual(h.payload(),{protocol:'vless',vpn_port:443});
});

test('empty choices and port collisions fail visibly and can be corrected', async () => {
  const h=setup();
  await h.select();
  h.choose([]);
  assert.equal(h.payload(),null);
  assert.ok(h.get('transport-error').focused);
  h.choose(['xhttp-h2','masque-h3']);
  h.get('masque_port').value='443';
  h.get('masque_port').fire('input');
  assert.equal(h.payload(),null);
  assert.ok(h.get('masque_port').message);
  h.choose(['masque-h3']);
  assert.equal(h.get('masque_port').message,'');
  assert.equal(h.payload().masque_port,443);
});

test('availability is checked before a host-key request, with no silent replacement', async () => {
  const h=setup(async()=>options(['xhttp-h3','masque-h2']));
  await h.select();
  assert.equal(h.check('xhttp-h2').disabled,true);
  assert.equal(h.check('xhttp-h3').checked,true);
  h.choose(['xhttp-h3','masque-h2']);
  assert.equal(h.profile.revalidate(h.payload(),options()),true);
  assert.equal(h.profile.revalidate(h.payload(),options(['masque-h2'])),false);
  assert.equal(h.check('xhttp-h3').disabled,true);
  assert.ok(h.get('transport-error').focused);
  assert.deepEqual(h.payload().transport_profiles,['masque-h2']);
});

test('unknown and disabled server settings cannot publish any profiles', async () => {
  for(const value of [{enabled:true,protocols:{vless:true}}, {...options(),enabled:false}, options([])]){
    const h=setup(async()=>value);
    await h.select();
    assert.equal(h.payload(),null);
    assert.equal(h.get('transport-retry').hidden,false);
  }
});

test('switching mode invalidates an in-flight options request', async () => {
  let finish;
  const h=setup(()=>new Promise(resolve=>{finish=resolve;}));
  await h.select();
  assert.equal(h.payload(),null);
  await h.select('hysteria2');
  finish(options());
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(h.get('transport-panel').hidden,true);
  assert.deepEqual(h.payload(),{protocol:'hysteria2',vpn_port:443});
  assert.equal(h.invalidated(),2);
});

test('unavailable server options allow retry and do not drop the current credentials', async () => {
  let attempts=0;
  const h=setup(async()=>{
    if(++attempts===1) throw new Error('Offline');
    return options();
  });
  h.get('password').value='synthetic-value';
  await h.select();
  assert.equal(h.get('transport-error').textContent,'Offline');
  assert.equal(h.payload(),null);
  h.get('transport-retry').fire('click');
  await new Promise(resolve=>setImmediate(resolve));
  assert.deepEqual(h.payload().transport_profiles,['xhttp-h2']);
  assert.equal(h.get('password').value,'synthetic-value');
});

test('failed jobs restore available choices, and transfers stay locked', async () => {
  const h=setup();
  await h.profile.restore({transport_profiles:['masque-h2','masque-h3'],masque_port:9443});
  assert.deepEqual(h.payload(),{protocol:'vless',vpn_port:9443,masque_port:9443,
    transport_profiles:['masque-h2','masque-h3']});
  h.get('protocol').value='vless';
  h.get('protocol').disabled=true;
  h.profile.reset();
  await h.profile.restore({move_node:'node',transport_profiles:all});
  assert.equal(h.get('transport-panel').hidden,true);
  assert.equal(h.get('vpn_port').disabled,false);
  assert.deepEqual(h.payload(),{protocol:'vless',vpn_port:443});
});

test('a profile list in the node card only contains well-known labels', () => {
  const h=setup();
  const labels=h.labels({transport_profiles:['unknown','xhttp-split','masque-h3']});
  assert.deepEqual(Array.from(labels),['XHTTP Split','MASQUE HTTP/3']);
  assert.deepEqual(Array.from(h.labels({settings:{transport_profiles:['xhttp-h2']}})),['XHTTP HTTP/2']);
  assert.equal(h.labels({}).length,0);
  assert.deepEqual(Array.from(h.protocols({transport_profiles:all})),['XHTTP','MASQUE']);
  assert.deepEqual(Array.from(h.protocols({transport_profiles:['masque-h3']})),['MASQUE']);
});
