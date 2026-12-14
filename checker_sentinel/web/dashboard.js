'use strict';

const number = new Intl.NumberFormat('ru-RU', {maximumFractionDigits: 2});
const clock = new Intl.DateTimeFormat('ru-RU', {hour: '2-digit', minute: '2-digit', second: '2-digit'});
const eventLabels = {
  blocked: ['Отклонено', 'danger'],
  would_block: ['Совпадение в shadow', 'warn'],
  disconnected: ['Разорвано', 'danger'],
  overload: ['Лимит соединений', 'warn'],
  idle: ['Простой', 'warn'],
  backend_connect_error: ['Ошибка подключения', 'warn'],
  relay_error: ['Ошибка передачи', 'warn'],
};
const reasons = {
  source_not_allowlisted: 'IP вне списка допуска',
  source_not_allowlisted_after_learning: 'IP вне списка после обучения',
  capacity_limit: 'Достигнут лимит одновременных соединений',
  idle_timeout: 'Истёк тайм-аут простоя',
  backend_connect_timeout: 'Бэкенд не ответил в отведённое время',
  backend_connect_failed: 'Подключение к бэкенду завершилось ошибкой',
  relay_io_error: 'Обмен данными завершился ошибкой',
};
const modeLabels = {
  enforce: ['Фильтрация', 'good'],
  shadow: ['Теневой режим', 'warn'],
  learn: ['Обучение', 'good'],
  observe: ['Наблюдение', ''],
};
const monitorStates = {
  observed: ['Снимок готов', 'good'],
  limited: ['Данные ограничены', 'warn'],
  error: ['Ошибка захвата', 'danger'],
};
const sourceErrors = {
  missing: 'ожидаем первый отчёт',
  unreadable: 'файл недоступен для чтения',
  invalid: 'формат или размер отчёта не поддерживается',
};
const anomalyLabels = {
  syn_ack_percent: 'Доля ответов SYN/ACK',
  rst_percent: 'Доля RST',
  syn_ack_p95_ms: 'Задержка p95',
};
const profileRules = {
  syn_ack_percent: ['min_ack_percent', '≥', '%'],
  syn_ack_p95_ms: ['max_p95_ms', '≤', 'мс'],
  rst_percent: ['max_rst_percent', '≤', '%'],
};
const packetSignals = {
  new_syn: 'Новые SYN',
  syn_burst: 'Всплеск SYN',
  rst_packets: 'Сброс TCP',
  syn_retransmissions: 'Повторный SYN',
  syn_ack_unmatched: 'SYN/ACK без исходного SYN',
};
const packetDirections = {incoming: 'Входящий', outgoing: 'Исходящий'};

const get = id => document.getElementById(id);
const numeric = value => typeof value === 'number' && Number.isFinite(value);
const format = value => numeric(value) ? number.format(value) : '—';
const records = values => Array.isArray(values) ? values.filter(value => value && typeof value === 'object') : [];
const lookup = (labels, key, fallback) => Object.hasOwn(labels, key) ? labels[key] : fallback;

function node(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = text;
  return element;
}

function badge([label, tone = '']) {
  return node('span', `badge ${tone}`, label);
}

function endpoint(value) {
  const address = value?.address;
  const port = value?.port;
  if (typeof address !== 'string' || address.length === 0) return numeric(port) ? `TCP ${port}` : '—';
  const host = address.includes(':') ? `[${address}]` : address;
  return numeric(port) ? `${host}:${port}` : host;
}

function stamp(value) {
  const time = Date.parse(value);
  if (!Number.isFinite(time)) return node('span', 'muted', '—');
  const element = node('time', '', clock.format(time));
  element.dateTime = new Date(time).toISOString();
  element.title = new Date(time).toLocaleString('ru-RU', {timeZoneName: 'short'});
  return element;
}

function ageSeconds(value) {
  const time = Date.parse(value);
  return Number.isFinite(time) ? Math.max(0, (Date.now() - time) / 1000) : 0;
}

function stale(source) {
  const {data} = source;
  const isGate = source.kind === 'gate';
  const interval = isGate ? data.report_interval_seconds ?? 30 : data.capture?.limits?.duration_seconds;
  const running = isGate ? data.status === 'running' : data.capture?.continuous === true;
  return running && numeric(interval) && ageSeconds(data.updated_at ?? source.file_updated_at) > Math.max(15, 2 * interval);
}

function metric(label, count, tone = '') {
  const card = node('div', `metric ${tone}`);
  card.append(node('p', 'metric-label', label), node('p', 'metric-number', format(count)));
  return card;
}

function overview(gateSources, monitorSources) {
  if (!gateSources.length && monitorSources.length === 1 && monitorSources[0].data.packet_log) {
    const data = monitorSources[0].data;
    const log = data.packet_log;
    get('overview-metrics').replaceChildren(
      metric('TCP-сервисы', records(data.services).length),
      metric('Пакеты за окно', log.packets),
      metric('Пакетов в секунду', log.packets_per_second),
      metric('Пакеты со скором 1', log.flagged_packets, 'warn'),
    );
    return;
  }
  const active = gateSources.filter(source => source.data.status === 'running' && !stale(source));
  const sum = (sources, valueFor) => sources.reduce((total, source) => {
    const value = valueFor(source.data);
    return total + (numeric(value) ? value : 0);
  }, 0);
  get('overview-metrics').replaceChildren(
    metric('Порты с отчётом прокси', gateSources.length),
    metric('Активные соединения', gateSources.length ? sum(active, data => data.active) : undefined),
    metric('Отклонено по IP', gateSources.length ? sum(gateSources, data => data.counts.blocked) : undefined, 'danger'),
    metric('Совпадения в shadow', gateSources.length ? sum(gateSources, data => data.counts.would_block) : undefined, 'warn'),
  );
}

function gatePolicy(data, id, opened) {
  const details = node('details', 'gate-policy');
  details.open = opened;
  details.dataset.gate = id;
  const toggle = node('summary', 'small', 'Правила допуска');
  toggle.dataset.gatePolicy = id;
  details.append(toggle);
  const limits = data.limits ?? {};
  const timing = [];
  if (numeric(limits.idle_seconds)) timing.push(`Простой ${format(limits.idle_seconds)} с`);
  if (numeric(limits.backend_timeout_seconds)) timing.push(`Подключение к бэкенду ${format(limits.backend_timeout_seconds)} с`);
  if (timing.length) details.append(node('p', 'small muted', timing.join(' · ')));
  const addresses = Array.isArray(data.allowed) ? data.allowed.filter(address => typeof address === 'string') : [];
  const label = addresses.length ? `Разрешённые IP (${format(addresses.length)})` : 'Список допуска пуст';
  details.append(node('p', 'small muted', label));
  if (addresses.length) details.append(node('p', 'mono small allowed-addresses', addresses.join(', ')));
  return details;
}

function gateCard(source, opened) {
  const data = source.data;
  const card = node('article', 'panel gate-card');
  const title = node('div', 'gate-title');
  title.append(node('h3', 'mono', endpoint(data.listen)), badge(lookup(modeLabels, data.mode, ['Режим неизвестен'])));
  const metadata = node('div', 'gate-meta small muted');
  const updated = node('span', '', 'Снимок ');
  updated.append(stamp(data.updated_at ?? source.file_updated_at));
  if (data.status === 'stopped') updated.append(' · Остановлен');
  if (stale(source)) updated.append(' · Устарел');
  metadata.append(node('span', 'mono', `Бэкенд ${endpoint(data.backend)}`), updated);
  const counts = data.counts;
  const counters = node('dl', 'gate-data');
  for (const [label, value] of [
    ['Принято', counts.accepted], ['До бэкенда', counts.forwarded], ['Отклонено по IP', counts.blocked],
    ['Совпадения в shadow', counts.would_block], ['Лимит соединений', counts.overload], ['Разрывы', counts.disconnected],
    ['Простой', counts.idle], ['Ошибки', counts.errors], ['IP в списке допуска', data.allowed?.length],
  ]) {
    const pair = node('div');
    pair.append(node('dt', '', label), node('dd', '', format(value)));
    counters.append(pair);
  }
  card.append(title, metadata, counters);
  const limit = data.limits?.capacity;
  if (numeric(data.active) && numeric(limit) && limit > 0) {
    const pool = node('div', 'pool');
    const label = node('div', 'pool-label small');
    label.append(node('span', 'muted', 'Активные соединения'), node('span', 'mono', `${format(data.active)} / ${format(limit)}`));
    const meter = node('meter');
    meter.max = limit;
    meter.value = data.active;
    meter.setAttribute('aria-label', 'Активные соединения');
    pool.append(label, meter);
    card.append(pool);
  }
  const learning = data.learning;
  if (learning && numeric(learning.rounds_total)) {
    card.append(node('p', 'learning muted small',
      `Раунды ${format(learning.rounds_completed)} из ${format(learning.rounds_total)} · для допуска ${format(learning.rounds_required)}`));
  }
  card.append(gatePolicy(data, source.id, opened));
  return card;
}

function textCell(text, className) {
  return node('td', className, text);
}

function thresholdCell(service) {
  const thresholds = node('td');
  const signals = records(service.anomalies);
  const configured = Object.entries(profileRules).filter(([, [field]]) => numeric(service.profile?.[field]));
  if (signals.length || configured.length) {
    const list = node('div', 'threshold-list');
    for (const signal of signals) {
      const gap = signal.comparison === 'above' ? '>' : signal.comparison === 'below' ? '<' : '·';
      const label = lookup(anomalyLabels, signal.metric, signal.metric ?? 'Порог');
      const unit = lookup(profileRules, signal.metric, [])[2] ?? '';
      list.append(node('div', 'threshold-signal', `${label} ${format(signal.value)} ${gap} ${format(signal.threshold)} ${unit}`.trim()));
    }
    for (const [metric, [field, comparison, unit]] of configured) {
      if (signals.some(signal => signal.metric === metric)) continue;
      const observation = service.profile_observations?.[metric];
      const limit = `${anomalyLabels[metric]} ${comparison} ${format(service.profile[field])} ${unit}`;
      const insufficient = observation?.status === 'insufficient_samples';
      const sampleCount = `мало данных (${format(observation?.samples)} / ${format(service.profile.min_syn)})`;
      list.append(node('div', insufficient ? 'threshold-signal' : 'muted', insufficient ? `${limit} · ${sampleCount}` : limit));
    }
    thresholds.append(list);
  } else {
    thresholds.append(node('span', 'small muted', service.profile ? '0 сигналов' : 'Профиль не задан'));
  }
  return thresholds;
}

function serviceRow(service) {
  const row = node('tr');
  const identity = textCell(endpoint(service), 'mono');
  const direction = lookup({inbound: 'Входящий сервис', outbound: 'Внешний исходящий'}, service.direction);
  if (direction) identity.append(node('span', 'cell-detail small muted', direction));
  const {syn_attempts_observed: attempts, syn_ack_matched: matched} = service;
  const ratio = numeric(attempts) && attempts > 0 && numeric(matched) ? `${format(matched * 100 / attempts)} %` : '—';
  const replies = textCell(ratio, 'mono');
  replies.append(node('span', 'cell-detail small muted', `${format(matched)} / ${format(attempts)}`));
  const timing = service.syn_to_syn_ack_ms?.p95;
  row.append(identity, textCell(format(service.incoming_packets), 'mono'), textCell(format(service.outgoing_packets), 'mono'),
    replies, textCell(format(service.rst_packets), 'mono'), textCell(numeric(timing) ? `${format(timing)} мс` : '—', 'mono'),
    thresholdCell(service));
  return row;
}

function renderScope(scope) {
  const details = [scope.interface, `TCP-слушатели ${format(scope.listener_count)}`, 'Входящие и ответы'];
  if (scope.egress) details.push('Исходящие к публичным адресам');
  if (Array.isArray(scope.excluded_ports) && scope.excluded_ports.length) {
    details.push(`Исключены порты ${scope.excluded_ports.join(', ')}`);
  }
  if (Array.isArray(scope.excluded_networks) && scope.excluded_networks.length) {
    details.push(`Исключены сети ${scope.excluded_networks.join(', ')}`);
  }
  return node('p', 'small muted', details.filter(Boolean).join(' · '));
}

function monitorCard(source) {
  const data = source.data;
  const panel = node('article', 'panel');
  const title = node('header', 'monitor-title');
  const identity = node('div');
  const mode = data.capture.mode === 'live' ? 'Захват на интерфейсе' : 'PCAP';
  identity.append(node('h3', '', source.name));
  const updated = node('p', 'small muted', `${mode} · Снимок `);
  updated.append(stamp(data.updated_at ?? source.file_updated_at));
  const duration = data.capture.limits?.duration_seconds;
  if (data.capture.mode === 'live' && data.capture.continuous !== true && numeric(duration)
      && ageSeconds(data.updated_at ?? source.file_updated_at) > Math.max(15, 2 * duration)) {
    updated.append(' · Исторические данные');
  }
  identity.append(updated);
  if (data.capture.scope && typeof data.capture.scope === 'object') identity.append(renderScope(data.capture.scope));
  title.append(identity, badge(stale(source) ? ['Снимок устарел', 'warn'] : lookup(monitorStates, data.observation_status, ['Снимок готов'])));
  panel.append(title);
  const services = records(data.services);
  if (services.length) {
    const scroll = node('div', 'table-scroll');
    const table = node('table');
    table.setAttribute('aria-label', `TCP-сервисы · ${source.name}`);
    const tableHead = node('thead');
    const columns = node('tr');
    for (const column of ['Сервис', 'Вход. пакеты', 'Исход. пакеты', 'Ответы SYN/ACK', 'RST', 'p95 SYN → SYN/ACK', 'Аномалии']) {
      columns.append(node('th', '', column));
    }
    const body = node('tbody');
    for (const service of services) body.append(serviceRow(service));
    tableHead.append(columns);
    table.append(tableHead, body);
    scroll.append(table);
    panel.append(scroll);
  } else {
    panel.append(node('p', 'empty-state', 'В этом окне захвата нет сервисов в выбранной области.'));
  }
  if (Array.isArray(data.warnings) && data.warnings.length) {
    const list = node('ul', 'warnings');
    for (const warning of data.warnings) list.append(node('li', '', warning));
    panel.append(list);
  }
  return panel;
}

function options(select, label, entries) {
  const choices = [['', label], ...entries];
  if (choices.length === select.options.length && choices.every(([key, text], index) => {
    const option = select.options[index];
    return key === option.value && text === option.text;
  })) return;
  const current = select.value;
  select.replaceChildren(...choices.map(([key, text]) => new Option(text, key)));
  if (entries.some(([key]) => key === current)) select.value = current;
}

const eventService = get('event-service');
const eventAction = get('event-action');
const packetService = get('packet-service');
const packetDirection = get('packet-direction');
const packetScore = get('packet-score');
let gateReports = [];
let packetLogs = [];

function renderPackets() {
  const rows = packetLogs.flatMap(({log}) => records(log.items)).filter(packet =>
    (!packetService.value || packetService.value === String(packet.service_port)) &&
    (!packetDirection.value || packetDirection.value === packet.direction) &&
    (!packetScore.value || packetScore.value === String(packet.score)));
  rows.sort((a, b) => (Date.parse(b.timestamp) || 0) - (Date.parse(a.timestamp) || 0));
  const visible = rows.slice(0, 200);
  get('packet-rows').replaceChildren(...visible.map(packet => {
    const row = node('tr');
    const time = node('td', 'mono');
    const score = node('td', 'mono');
    time.append(stamp(packet.timestamp));
    score.append(badge([format(packet.score), packet.score ? 'warn' : '']));
    const flags = Array.isArray(packet.flags) ? packet.flags.join(' ') : '';
    row.append(time, textCell(format(packet.service_port), 'mono'),
      textCell(lookup(packetDirections, packet.direction, '—')),
      textCell(endpoint(packet.source), 'mono'), textCell(endpoint(packet.destination), 'mono'),
      textCell(flags || '—', 'mono'), textCell(format(packet.ip_bytes), 'mono'), score,
      textCell(lookup(packetSignals, packet.signal, 'Без признаков'), 'muted'));
    return row;
  }));
  get('packet-count').textContent = rows.length ? `${format(visible.length)} из ${format(rows.length)}` : '';
  const empty = get('packet-empty');
  empty.hidden = rows.length > 0;
  if (!packetLogs.length) empty.textContent = 'Для просмотра пакетов запустите watch или monitor с параметром --packet-log 200.';
  else if (packetService.value || packetDirection.value || packetScore.value) empty.textContent = 'Для выбранных фильтров пакетов нет.';
  else empty.textContent = 'В последнем окне захвата не было TCP-пакетов выбранных сервисов.';
}

const windows = new Map();
const packetWindow = get('packet-window');
let latestMonitors = [];

let editing = false;
let operation;

async function change(request) {
  const response = await fetch('/api/control', {
    method: 'POST',
    headers: {'Content-Type': 'application/json', 'X-Sentinel': 'watch'},
    body: JSON.stringify(request),
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || 'Ошибка управления');
}

get('capture-form').addEventListener('input', () => { editing = true; });
get('capture-form').addEventListener('submit', async event => {
  event.preventDefault();
  const port = get('capture-port').value;
  try {
    await change({action: 'select', interface: get('capture-interface').value || 'any', port: port ? Number(port) : null});
    editing = false;
    packetWindow.value = '';
    packetService.value = '';
    get('action-feedback').textContent = 'Источник выбран. Новый отчёт появится после следующего окна.';
  } catch (error) {
    get('action-feedback').textContent = error.message;
  }
});

function blockButton(item, id, action) {
  const blocking = action === 'block';
  const label = blocking ? 'Заблокировать' : 'Снять блокировку';
  const button = node('button', blocking ? 'block' : '', label);
  button.onclick = () => {
    operation = {action, id};
    get('block-title').textContent = label;
    const target = endpoint({address: item.destination, port: item.port});
    const reason = lookup(packetSignals, item.signal, 'TCP') + ' · ' + item.count + ' / ' + item.threshold;
    get('block-detail').textContent = reason + '. ' + (blocking
      ? 'На 60 секунд отклонить все новые TCP-подключения с ' + item.source + ' к ' + target + '? Это затронет всех клиентов за этим IP.'
      : 'Разрешить новые подключения с ' + item.source + ' к ' + target + '?');
    get('apply-block').textContent = label;
    get('operator-key').value = '';
    get('block-error').textContent = '';
    get('block-confirm').showModal();
  };
  return button;
}

get('cancel-block').onclick = () => get('block-confirm').close();
get('block-confirm').onclose = () => { get('operator-key').value = ''; };
get('block-form').onsubmit = async event => {
  event.preventDefault();
  get('apply-block').disabled = true;
  try {
    await change({...operation, key: get('operator-key').value});
    get('block-confirm').close();
    get('action-feedback').textContent = operation.action === 'block' ? 'Блокировка включена на 60 секунд.' : 'Блокировка снята.';
  } catch (error) {
    get('block-error').textContent = error.message;
  } finally {
    get('apply-block').disabled = false;
  }
};

function renderIndicators(monitors, controls) {
  const form = get('capture-form');
  form.hidden = !controls;
  const data = monitors[0]?.data;
  const scope = data?.capture.scope;
  const logs = monitors.map(report => report.data.packet_log).filter(Boolean);
  if (controls) {
    options(get('capture-interface'), 'Все интерфейсы', controls.interfaces.filter(name => name !== 'any').map(name => [name, name]));
    if (!editing) {
      get('capture-interface').value = controls.interface === 'any' ? '' : controls.interface;
      get('capture-port').value = controls.port ?? '';
    }
    const ports = new Set(records(data?.services).map(service => service.port).filter(numeric));
    get('known-ports').replaceChildren(...Array.from(ports, port => new Option(String(port))));
    const current = scope && controls.interface === scope.interface && controls.port === scope.selected_port;
    if (current && get('action-feedback').textContent.startsWith('Источник выбран')) {
      get('action-feedback').textContent = '';
    }
    get('capture-current').textContent = scope ? 'В отчёте · ' + scope.interface + ' · ' + (scope.selected_port || 'все порты') : 'Идёт захват';
    get('active-blocks').replaceChildren(...controls.active.map(item => {
      const row = node('div', 'filters');
      row.append(node('span', 'mono', item.source + ' → ' + endpoint({address:item.destination, port:item.port}) + ' · ' + item.remaining + ' с'),
                 blockButton(item, item.id, 'unblock'));
      return row;
    }));
  }
  const metrics = ['rst_packets', 'syn_retransmissions', 'syn_ack_unmatched', 'syn_burst'];
  get('signal-summary').textContent = logs.some(log => log.signals)
    ? metrics.map(name => packetSignals[name] + ' ' + format(logs.reduce((sum, log) => sum + (log.signals?.[name] || 0), 0))).join(' · ')
    : 'В этом отчёте нет сводки признаков.';
  const limits = logs[0]?.thresholds;
  const policy = controls?.allow_ports.length
    ? 'Ручная блокировка новых соединений на 60 с · порты ' + controls.allow_ports.join(', ') + '. Порог считается по IP и сервису. Повторы возможны при потерях сети.'
    : 'Только наблюдение. Для ручной блокировки нужны --allow-block-port и --control-key.';
  get('block-policy').textContent = limits
    ? policy + ' За окно · SYN ≥ ' + limits.new_syn + ', RST ≥ ' + limits.rst_packets + ', повторы SYN ≥ ' + limits.syn_retransmissions + '.'
    : policy;
  const signals = logs.flatMap(log => records(log.indicators));
  const rows = signals.map(item => {
    const row = node('tr');
    const action = node('td');
    const candidate = Object.entries(controls?.candidates || {}).find(([, other]) =>
      ['source', 'destination', 'port', 'signal', 'count'].every(field => item[field] === other[field]));
    const active = controls?.active.some(other =>
      ['source', 'destination', 'port'].every(field => item[field] === other[field]));
    if (active) action.textContent = 'Заблокировано';
    else if (candidate) action.append(blockButton(item, candidate[0], 'block'));
    else if (item.eligible) action.textContent = 'Только наблюдение';
    else action.textContent = item.threshold ? 'Ниже порога' : 'Диагностика';
    row.append(textCell(item.source, 'mono'), textCell(endpoint({address:item.destination, port:item.port}), 'mono'),
      textCell(lookup(packetSignals, item.signal, 'TCP')), textCell(item.count + ' / ' + (item.threshold ?? '—'), item.eligible ? 'threshold-signal' : 'mono'), action);
    return row;
  });
  get('signal-rows').replaceChildren(...rows);
  get('signal-empty').hidden = rows.length > 0;
  get('signal-empty').textContent = 'Нет входящих SYN, сбросов или повторов для обнаруженных сервисов за окно.';

  const history = records(controls?.recent_thresholds);
  get('signal-history').hidden = history.length === 0;
  get('signal-history-title').textContent = 'Недавние превышения порогов · окон с событиями ' + history.length;
  get('signal-history-rows').replaceChildren(...history.flatMap(entry =>
    records(entry.indicators).map(item => {
      const row = node('tr');
      const time = node('td');
      time.append(stamp(entry.updated_at));
      row.append(time, textCell(entry.interface ?? '—', 'mono'), textCell(item.source, 'mono'),
        textCell(endpoint({address: item.destination, port: item.port}), 'mono'),
        textCell(lookup(packetSignals, item.signal, 'TCP')), textCell(item.count + ' / ' + item.threshold));
      return row;
    })
  ));
}

function updatePacketLogs(monitorReports) {
  latestMonitors = monitorReports;
  if (monitorReports.length === 1 && monitorReports[0].data.packet_log && monitorReports[0].data.updated_at) {
    const key = monitorReports[0].data.updated_at;
    windows.set(key, monitorReports);
    while (windows.size > 6) windows.delete(windows.keys().next().value);
  }
  options(packetWindow, 'Последнее', [...windows.keys()].reverse().map(key => [key, stamp(key).textContent]));
  showWindow();
}

function showWindow() {
  const monitorReports = windows.get(packetWindow.value) || latestMonitors;
  packetLogs = monitorReports.filter(source => source.data.packet_log && Array.isArray(source.data.packet_log.items))
    .map(source => ({name: source.name, log: source.data.packet_log}));
  const ports = new Set(packetLogs.flatMap(({log}) => records(log.items).map(packet => packet.service_port)).filter(numeric));
  for (const source of monitorReports) {
    for (const service of records(source.data.services)) if (numeric(service.port)) ports.add(service.port);
  }
  if (packetService.value) ports.add(Number(packetService.value));
  options(packetService, 'Все порты', [...ports].sort((a, b) => a - b).map(port => [String(port), String(port)]));
  get('packet-rates').replaceChildren(...packetLogs.map(({name, log}) => node('p', '',
    `${packetLogs.length > 1 ? name + ' · ' : ''}${format(log.packets_per_second)} пак./с за окно · ` +
    `пакетов ${format(log.packets)} · со скором 1 ${format(log.flagged_packets)}`)));
  renderPackets();
}

function renderEvents() {
  const rows = [];
  for (const report of gateReports) {
    if (eventService.value && eventService.value !== String(report.id)) continue;
    for (const event of records(report.data.events)) {
      if (eventAction.value && eventAction.value !== event.action) continue;
      rows.push({event, listener: report.data.listen});
    }
  }
  rows.sort((a, b) => (Date.parse(b.event.timestamp) || 0) - (Date.parse(a.event.timestamp) || 0));
  const visible = rows.slice(0, 100);
  const rendered = visible.map(({event, listener}) => {
    const row = node('tr');
    const time = node('td', 'mono');
    const decision = node('td');
    time.append(stamp(event.timestamp));
    decision.append(badge(lookup(eventLabels, event.action, ['Решение прокси'])));
    row.append(time, textCell(endpoint(listener), 'mono'), textCell(endpoint(event.client), 'mono'), decision,
      textCell(lookup(reasons, event.reason, event.reason ?? '—'), 'muted'));
    return row;
  });
  get('event-rows').replaceChildren(...rendered);
  get('event-count').textContent = rows.length ? `${format(visible.length)} из ${format(rows.length)}` : '';
  const empty = get('event-empty');
  empty.hidden = rows.length > 0;
  if (!gateReports.length) empty.textContent = 'Для журнала подключите отчёт прокси параметром --gate.';
  else if (gateReports.every(source => !Array.isArray(source.data.events))) empty.textContent = 'Журнал появится после запуска обновлённой версии gate.';
  else empty.textContent = eventService.value || eventAction.value ? 'Для выбранных фильтров событий нет.' : 'События появятся после решения прокси.';
}

function emptyPanel(message) {
  return node('p', 'panel full empty-state', message);
}

function render(sources) {
  const usable = sources.filter(source => source.state === 'ok');
  gateReports = usable.filter(source => source.kind === 'gate');
  const monitorReports = usable.filter(source => source.kind === 'monitor');
  overview(gateReports, monitorReports);
  const gates = get('gate-reports');
  const policies = new Set(Array.from(gates.querySelectorAll('details[open]'), item => item.dataset.gate));
  const focused = document.activeElement?.dataset.gatePolicy;
  gates.replaceChildren(...(gateReports.length ? gateReports.map(source => gateCard(source, policies.has(String(source.id))))
    : [emptyPanel('Отчёты прокси появятся после записи файлов gate.')]));
  if (focused !== undefined) gates.querySelector(`[data-gate-policy="${CSS.escape(focused)}"]`)?.focus({preventScroll: true});
  get('monitor-reports').replaceChildren(...(monitorReports.length ? monitorReports.map(monitorCard) : [emptyPanel('Для наблюдения подключите отчёт monitor параметром --monitor.')]));
  updatePacketLogs(monitorReports);
  get('source-issues').replaceChildren(...sources.filter(source => source.state !== 'ok' || stale(source)).map(source => {
    const details = source.state === 'ok' ? 'снимок устарел, проверьте процесс сбора' : lookup(sourceErrors, source.state, 'отчёт недоступен');
    return node('p', 'source-issue small', `${source.name} · ${details}`);
  }));
  options(eventService, 'Все порты', gateReports.map(source => [String(source.id), endpoint(source.data.listen)]));
  renderEvents();
}

options(eventAction, 'Все решения', Object.entries(eventLabels).map(([key, [label]]) => [key, label]));
eventService.addEventListener('change', renderEvents);
eventAction.addEventListener('change', renderEvents);
packetWindow.addEventListener('change', showWindow);
packetService.addEventListener('change', renderPackets);
packetDirection.addEventListener('change', renderPackets);
packetScore.addEventListener('change', renderPackets);

async function poll() {
  const indicator = get('connection-status');
  const controller = new AbortController();
  const deadline = setTimeout(() => controller.abort(), 5000);
  try {
    const response = await fetch('/api/snapshots', {cache: 'no-store', signal: controller.signal});
    if (!response.ok) throw new Error('HTTP error');
    const {sources, controls} = await response.json();
    if (!Array.isArray(sources)) throw new Error('Unexpected API result');
    render(sources);
    renderIndicators(sources.filter(source => source.state === 'ok' && source.kind === 'monitor'), controls);
    const issue = sources.some(source => source.state !== 'ok' || stale(source));
    indicator.textContent = issue ? 'Проверьте отчёты' : 'Связь с панелью';
    indicator.className = `connection ${issue ? 'warn' : 'good'}`;
    get('refresh-note').textContent = `Обновлено в ${clock.format(Date.now())}`;
  } catch {
    indicator.textContent = 'Панель недоступна';
    indicator.className = 'connection warn';
  } finally {
    clearTimeout(deadline);
    setTimeout(poll, 3000);
  }
}

poll();
