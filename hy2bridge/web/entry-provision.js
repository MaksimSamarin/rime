(() => {
  'use strict';

  function create(form, api, invalidate) {
    const byId = id => document.getElementById(id);
    const group = byId('deploy-route'), picker = byId('deploy-entry');
    const method = byId('entry-method'), info = byId('entry-info'), retry = byId('entry-retry');
    const password = byId('entry-password'), key = byId('entry-key'), phrase = byId('entry-phrase');
    const moving = () => !!form.elements.namedItem('move_node').value;
    let generation = 0, entries = [], expected = '', loading = false, failed = false;

    function clearSecrets() {
      for (const field of [password, key, phrase]) field.value = '';
    }
    function sync() {
      const entry = entries.find(item => item.id === picker.value);
      const enabled = !!entry && !moving() && !loading;
      const useKey = method.value === 'key';
      byId('entry-access').hidden = !enabled;
      byId('entry-pass-field').hidden = password.disabled = !enabled || useKey;
      byId('entry-key-field').hidden = byId('entry-phrase-field').hidden =
        key.disabled = phrase.disabled = !enabled || !useKey;
      password.required = !password.disabled;
      key.required = !key.disabled;
      byId('exit-ssh-title').textContent = enabled ? 'SSH выходной ноды' : 'Доступ по SSH';
      picker.disabled = loading || moving();
      retry.hidden = loading || (!failed && entries.length > 0 && (!expected || enabled));
      info.textContent = loading ? 'Проверяю доступные входы…' :
        enabled ? 'SSH на входе · ' + entry.username + ' · ' + entry.domain +
          '. IP и домен выше относятся к выходной ноде.' :
        expected ? 'Выбранный ранее вход недоступен. Обновите список или выберите другой маршрут.' :
        failed ? 'Не удалось загрузить входы. Прямая установка доступна.' :
        entries.length ? 'Панель подключится к новой ноде напрямую.' :
        'Нет доступных входов. Добавьте входной сервер в разделе «Туннели».';
    }
    function option(value, label) {
      const el = document.createElement('option');
      el.value = value;
      el.textContent = label;
      return el;
    }
    function reset() {
      generation++;
      entries = [];
      expected = '';
      loading = failed = false;
      group.hidden = true;
      picker.replaceChildren(option('', 'Напрямую'));
      picker.value = '';
      method.value = 'password';
      clearSecrets();
      sync();
    }
    async function load(id = picker.value || expected) {
      if (moving()) { reset(); return; }
      const request = ++generation;
      expected = id || '';
      loading = true;
      failed = false;
      group.hidden = false;
      clearSecrets();
      sync();
      try {
        const options = await api('/api/fleet/provision/options');
        if (request !== generation || moving()) return;
        entries = options.entries || [];
      } catch {
        if (request !== generation || moving()) return;
        entries = [];
        failed = true;
      }
      picker.replaceChildren(option('', 'Напрямую'),
        ...entries.map(e => option(e.id, 'Через ' + e.name + ' · ' + e.domain)));
      if (expected && !entries.some(e => e.id === expected)) {
        const missing = option(expected, 'Прежний вход недоступен');
        missing.disabled = true;
        picker.append(missing);
      }
      picker.value = expected;
      loading = false;
      sync();
    }
    function access(options) {
      if (moving()) return;
      if (loading && expected) throw new Error('Дождитесь проверки входного сервера.');
      if (!picker.value && !expected) return;
      const entry = entries.find(e => e.id === picker.value);
      if (!entry || !options.entries?.some(e => e.id === entry.id &&
          e.domain === entry.domain && e.username === entry.username)) {
        retry.hidden = false;
        throw new Error('Вход недоступен или изменился. Обновите список входов.');
      }
      if (method.value === 'key') {
        if (!key.value.trim()) throw new Error('Введите SSH-ключ входного сервера.');
        return {entry_id:entry.id, entry_private_key:key.value, entry_key_passphrase:phrase.value};
      }
      if (!password.value) throw new Error('Укажите пароль входного сервера.');
      return {entry_id:entry.id, entry_password:password.value};
    }
    picker.addEventListener('change', () => {
      invalidate();
      expected = picker.value;
      method.value = 'password';
      clearSecrets();
      sync();
    });
    method.addEventListener('change', () => { invalidate(); clearSecrets(); sync(); });
    retry.addEventListener('click', () => { invalidate(); load(); });
    return {load, reset, access};
  }
  window.RimeEntryProvision = {create};
})();
