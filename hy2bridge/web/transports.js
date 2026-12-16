"use strict";

(() => {
  const families = [
    {title: 'VLESS · XHTTP', variants: [
      ['xhttp-h2', 'HTTP/2', 'Поток по TCP'],
      ['xhttp-h3', 'HTTP/3', 'Передача по QUIC'],
      ['xhttp-split', 'Split', 'Отправка по HTTP/3, приём по HTTP/2']
    ]},
    {title: 'MASQUE · CONNECT-IP', variants: [
      ['masque-h2', 'HTTP/2', 'IP-туннель по TCP'],
      ['masque-h3', 'HTTP/3', 'IP-туннель по QUIC']
    ]}
  ];
  const names = new Map(families.flatMap(group => group.variants.map(([id, version]) =>
    [id, (id.startsWith('xhttp') ? 'XHTTP ' : 'MASQUE ') + version])));
  function codes(node) {
    const values = node?.transport_profiles ?? node?.settings?.transport_profiles;
    return Array.isArray(values) ? values.filter(id => names.has(id)) : [];
  }
  function labels(node) {
    return codes(node).map(key => names.get(key));
  }
  function protocols(node) {
    const items=codes(node);
    return [has(items,'xhttp') && 'XHTTP', has(items,'masque') && 'MASQUE'].filter(Boolean);
  }
  const has = (values, family) => values.some(id => id.startsWith(family + '-'));

  function create(form, api, invalidate) {
    const byId = id => document.getElementById(id);
    const protocol = form.elements.namedItem('protocol');
    const vpn = form.elements.namedItem('vpn_port');
    const masque = form.elements.namedItem('masque_port');
    const panel = byId('transport-panel');
    const status = byId('transport-status');
    const error = byId('transport-error');
    const retry = byId('transport-retry');
    const controls = [];
    let generation = 0, loading = false, available = null;

    function text(tag, value) {
      const item = document.createElement(tag);
      item.textContent = value;
      return item;
    }

    for (const {title, variants} of families) {
      const group = document.createElement('fieldset');
      group.append(text('legend', title));
      for (const [id, name, description] of variants) {
        const label = document.createElement('label');
        const input = document.createElement('input');
        input.type = 'checkbox';
        input.dataset.transport = id;
        input.disabled = true;
        const body = document.createElement('span');
        const hint = text('small', description);
        body.append(text('strong', name), hint);
        label.append(input, body);
        group.append(label);
        controls.push({id, input, hint, description});
      }
      byId('transport-choices').append(group);
    }

    const active = () => protocol.value === 'profiles' && !protocol.disabled;
    const selected = () => controls.filter(c => c.input.checked && !c.input.disabled).map(c => c.id);
    function network(values, family) {
      const tcp = values.includes(family + '-h2') || values.includes(family + '-split');
      const udp = values.includes(family + '-h3') || values.includes(family + '-split');
      return tcp && udp ? 'TCP и UDP' : tcp ? 'TCP' : 'UDP';
    }
    function validatePorts() {
      const collision = !vpn.disabled && !masque.disabled && vpn.value &&
        Number(vpn.value) === Number(masque.value);
      const problem = collision ? 'Для MASQUE и XHTTP укажите разные порты.' : '';
      byId('transport-port-error').textContent = problem;
      masque.setCustomValidity(problem);
      if (problem) masque.setAttribute('aria-invalid', 'true');
      else masque.removeAttribute('aria-invalid');
      return !problem;
    }
    function sync() {
      const multi = active();
      const values = selected();
      const showX = multi && has(values, 'xhttp');
      const showM = multi && has(values, 'masque');
      panel.hidden = !multi;
      byId('vpn-port-field').hidden = vpn.disabled = multi && !showX;
      byId('masque-port-field').hidden = masque.disabled = !showM;
      masque.required = showM;
      byId('transport-ports').hidden = vpn.disabled && masque.disabled;
      byId('vpn-port-label').textContent = showX ? 'Порт XHTTP' : 'VPN-порт';
      byId('vpn-port-hint').textContent = showX ? network(values, 'xhttp') :
        protocol.disabled ? 'Сохранённый порт ноды' : 'Свободный порт для новой службы';
      byId('masque-port-hint').textContent = showM ? network(values, 'masque') : '';
      validatePorts();
      if (!multi) return;
      const count = controls.filter(c => !c.input.disabled).length;
      status.textContent = loading ? 'Проверяем, какие профили доступны…' :
        count ? 'Выбрано ' + values.length + ' из ' + count + ' доступных' : '';
      panel.setAttribute('aria-busy', String(loading));
      retry.hidden = loading || available !== null && count === controls.length;
    }

    function configure(flags, chosen, useDefault) {
      available = flags || {};
      let first = null;
      for (const item of controls) {
        const allowed = available[item.id] === true;
        item.input.disabled = !allowed;
        item.input.checked = allowed && chosen.includes(item.id);
        item.hint.textContent = allowed ? item.description : 'Не настроено на панели';
        if (allowed && !first) first = item.input;
      }
      if (!first) error.textContent = 'Нет доступных профилей. Проверьте настройки установки на панели.';
      else if (chosen.some(id => !selected().includes(id))) {
        error.textContent = 'Часть профилей больше недоступна. Проверьте выбор перед продолжением.';
      } else if (useDefault) first.checked = true;
      sync();
    }

    async function load(chosen, useDefault) {
      const request = ++generation;
      loading = true;
      error.textContent = '';
      for (const item of controls) {
        item.input.disabled = true;
        item.hint.textContent = item.description;
      }
      sync();
      try {
        const options = await api('/api/fleet/provision/options');
        if (generation !== request || !active()) return;
        loading = false;
        configure(options.enabled && options.transport_profiles, chosen, useDefault);
      } catch (err) {
        if (generation !== request || !active()) return;
        loading = false;
        available = null;
        error.textContent = err.message || 'Не удалось проверить доступность профилей.';
        sync();
      }
    }

    function reset() {
      generation++;
      loading = false;
      available = null;
      error.textContent = '';
      for (const item of controls) item.input.checked = false;
      sync();
    }
    function restore(context) {
      if (context.move_node || !Array.isArray(context.transport_profiles) || !context.transport_profiles.length) {
        sync();
        return;
      }
      protocol.value = 'profiles';
      if (context.masque_port) masque.value = context.masque_port;
      if (!has(context.transport_profiles, 'xhttp')) vpn.value = vpn.defaultValue;
      return load(context.transport_profiles, false);
    }

    function prepare(data) {
      if (!active()) {
        delete data.masque_port;
        return true;
      }
      const values = selected();
      if (loading || !values.length) {
        if (!loading && !error.textContent) error.textContent = 'Выберите хотя бы один профиль подключения.';
        (loading ? status : error).focus();
        return false;
      }
      if (!validatePorts()) {
        masque.focus();
        return false;
      }
      data.protocol = 'vless';
      data.transport_profiles = values;
      if (has(values, 'masque')) data.masque_port = Number(masque.value);
      else delete data.masque_port;
      if (!has(values, 'xhttp')) data.vpn_port = data.masque_port;
      return true;
    }

    function revalidate(data, options) {
      const flags = options.transport_profiles;
      if (data.transport_profiles.every(id => flags?.[id] === true)) return true;
      configure(flags, data.transport_profiles, false);
      error.focus();
      return false;
    }

    protocol.addEventListener('change', () => {
      invalidate();
      if (!active()) {
        generation++;
        loading = false;
        sync();
        return;
      }
      load(selected(), available === null);
    });
    panel.addEventListener('change', () => {
      error.textContent = '';
      sync();
      if (!selected().length) error.textContent = 'Выберите хотя бы один профиль подключения.';
    });
    for (const port of [masque, vpn]) port.addEventListener('input', validatePorts);
    retry.addEventListener('click', () => {
      invalidate();
      load(selected(), available === null);
    });
    sync();
    return {reset, restore, prepare, revalidate, sync};
  }
  window.RimeTransports = {create, labels, protocols};
})();
