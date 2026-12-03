const $ = (id) => document.getElementById(id);
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const clone = (v) => JSON.parse(JSON.stringify(v));
const clamp = (v, a, b) => Math.max(a, Math.min(b, v));
const percent = (value) => Math.round(value * 100);
const shortText = (value, maxLength) => {
  const text = String(value ?? '');
  return text.length > maxLength ? text.slice(0, maxLength - 3) + '...' : text;
};
const ROLE_LABELS = {
  estacion: 'Estación de trabajo',
  servidor: 'Servidor',
  web: 'Servidor web',
  base_datos: 'Base de datos',
  iot: 'IoT',
  administracion: 'Administración'
};
const NODE_STATUS_LABELS = {
  healthy: 'Sano',
  infected: 'Comprometido',
  quarantined: 'Aislado y comprometido'
};
let catalog = null;
let scenario = null;
let presetKey = 'flat';
let importedSnapshot = null;
let selectedNode = null;
let result = null;
let tick = 0;
let playing = false;
let timer = null;
let drag = null;
let toastTimer = null;
let selectedEdge = null;

function notify(message) {
  $('toast').textContent = message;
  $('toast').classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => $('toast').classList.remove('show'), 3200);
}
function warning(message) {
  $('warning').hidden = !message;
  $('warning').textContent = message || '';
}
function options(values, chosen) {
  return values
    .map(([id, label]) => `<option value="${esc(id)}" ${id === chosen ? 'selected' : ''}>${esc(label)}</option>`)
    .join('');
}
function nodeOptions(chosen) {
  return options(scenario.nodes.map((node) => [node.id, node.name]), chosen);
}
function applyPreset(key) {
  if (key === 'imported' && importedSnapshot) {
    pause();
    presetKey = 'imported';
    scenario = clone(importedSnapshot);
    normalizeDefense();
    selectedNode = scenario.entry_id;
    selectedEdge = null;
    result = null;
    tick = 0;
    warning('');
    populateAll();
    notify('Escenario importado restaurado.');
    return;
  }

  if (!catalog.presets[key]) return;

  pause();
  presetKey = key;
  scenario = clone(catalog.presets[key]);
  scenario.attack = profile(scenario.attack_id);
  normalizeDefense();
  selectedNode = scenario.entry_id;
  selectedEdge = null;
  result = null;
  tick = 0;
  warning('');
  populateAll();
  notify(`Topología cargada: ${scenario.name}`);
}
function profile(id) {
  const item = catalog.attacks[id];
  return {
    base_success: item.base_success,
    detectability: item.detectability,
    attempts_per_tick: item.attempts_per_tick
  };
}
function normalizeDefense() {
  scenario.defense.visibility ??= 'all';
  scenario.defense.rules ??= {};

  for (const [id, meta] of Object.entries(catalog.rules)) {
    scenario.defense.rules[id] ??= {
      enabled: true,
      threshold: id === 'volume' ? (scenario.defense.alert_threshold ?? meta.threshold) : meta.threshold,
      window: meta.window
    };
  }
}
function renderRules() {
  const entries = Object.entries(catalog.rules);
  const enabledCount = entries.filter(([id]) => scenario.defense.rules[id].enabled).length;

  $('enabled-rules').textContent = `${enabledCount} / ${entries.length}`;
  $('rule-list').innerHTML = entries.map(([id, meta]) => {
    const rule = scenario.defense.rules[id];
    return `<div class="rule-card ${rule.enabled ? '' : 'muted-rule'}">
      <label class="toggle-row rule-toggle">
        <span><b>${esc(meta.name)}</b><small>${esc(meta.description)}</small></span>
        <input type="checkbox" data-rule-enabled="${esc(id)}" ${rule.enabled ? 'checked' : ''}>
      </label>
      <div class="rule-params">
        <div>
          <label for="rule-threshold-${esc(id)}">Cantidad mínima</label>
          <input type="number" id="rule-threshold-${esc(id)}" min="1" max="10" step="1" data-rule-threshold="${esc(id)}" value="${rule.threshold}" ${rule.enabled ? '' : 'disabled'}>
        </div>
        <div>
          <label for="rule-window-${esc(id)}">Durante (turnos)</label>
          <input type="number" id="rule-window-${esc(id)}" min="1" max="10" step="1" data-rule-window="${esc(id)}" value="${rule.window}" ${rule.enabled ? '' : 'disabled'}>
        </div>
      </div>
    </div>`;
  }).join('');
}
function populateAll() {
  if (presetKey === 'imported' && !$('preset').querySelector('option[value="imported"]')) {
    const option = document.createElement('option');
    option.value = 'imported';
    option.textContent = 'Escenario importado';
    $('preset').add(option);
  }

  $('preset').value = presetKey;
  $('scenario-name').value = scenario.name;
  $('entry').innerHTML = nodeOptions(scenario.entry_id);
  $('seed').value = scenario.seed;
  $('ticks').value = scenario.max_ticks;
  $('attack').value = scenario.attack_id;
  $('ids').checked = scenario.defense.ids_enabled;
  $('isolate').checked = scenario.defense.auto_isolate;
  $('visibility').value = scenario.defense.visibility;
  $('success').value = percent(scenario.attack.base_success);
  $('detection').value = percent(scenario.attack.detectability);
  $('attempts').value = scenario.attack.attempts_per_tick;
  $('sensitivity').value = percent(scenario.defense.sensitivity);
  $('edge-from').innerHTML = nodeOptions(scenario.entry_id);
  $('edge-to').innerHTML = nodeOptions(scenario.nodes.find((n) => n.id !== scenario.entry_id)?.id);

  clearEdgeSelection();
  renderAttackControls();
  renderRules();
  renderEdgeList();
  renderInspector();
  renderFrame();
}
function renderAttackControls() {
  const attack = catalog.attacks[scenario.attack_id];
  $('attack-help').textContent = attack.description;
  $('attack-compatibility').textContent = `Protocolos: ${attack.protocols.map((p) => p.toUpperCase()).join(', ')} | Debilidad: ${catalog.weaknesses[attack.weakness]}`;
  $('success-val').textContent = `${percent(scenario.attack.base_success)}%`;
  $('detection-val').textContent = `${percent(scenario.attack.detectability)}%`;
  $('attempts-val').textContent = scenario.attack.attempts_per_tick;
  $('sensitivity-val').textContent = `${percent(scenario.defense.sensitivity)}%`;
  $('isolate').disabled = !scenario.defense.ids_enabled;
}
function dirty() {
  if (result) notify('Configuración modificada. Ejecuta de nuevo para recalcular.');
  pause();
  result = null;
  tick = 0;
  renderFrame();
}
function nodeState(id) {
  if (!result) return 'healthy';

  const frame = result.frames[tick];
  if (frame.isolated.includes(id)) return 'quarantined';
  if (frame.compromised.includes(id)) return 'infected';
  return 'healthy';
}
function renderMap() {
  const svg = $('network');
  if (!scenario) return;

  const map = new Map(scenario.nodes.map((node) => [node.id, node]));
  const currentEdges = result ? result.frames[tick].edges : [];
  const activeKeys = new Map(currentEdges.map((edge) => [`${edge.source}|${edge.target}|${edge.protocol}`, edge.outcome]));

  const paths = scenario.edges.map((edge, index) => {
    const source = map.get(edge.source);
    const target = map.get(edge.target);
    if (!source || !target) return '';

    const dx = target.x - source.x;
    const dy = target.y - source.y;
    const length = Math.max(1, Math.hypot(dx, dy));
    const ux = dx / length;
    const uy = dy / length;
    const x1 = source.x + ux * 58;
    const y1 = source.y + uy * 28;
    const x2 = target.x - ux * 60;
    const y2 = target.y - uy * 28;
    const outcome = activeKeys.get(`${edge.source}|${edge.target}|${edge.protocol}`);
    const cls = outcome === 'success'
      ? 'success'
      : outcome === 'blocked'
        ? 'blocked-active'
        : outcome
          ? 'failed'
          : (!edge.allowed ? 'disabled' : '');
    const labelX = (x1 + x2) / 2;
    const labelY = (y1 + y2) / 2 - 7;

    return `<g data-edge-index="${index}" role="button" tabindex="0" aria-label="Editar enlace ${esc(edge.source)} a ${esc(edge.target)}">
      <path class="edge-path ${cls} ${selectedEdge === index ? 'selected' : ''}" d="M${x1} ${y1} L${x2} ${y2}" marker-end="url(#arrow)"/>
      <path class="edge-hit" d="M${x1} ${y1} L${x2} ${y2}"/>
      <text class="edge-label" x="${labelX}" y="${labelY}" text-anchor="middle">${esc(edge.protocol.toUpperCase())}</text>
    </g>`;
  }).join('');

  const nodes = scenario.nodes.map((node) => {
    const status = nodeState(node.id);
    const cls = status === 'healthy' ? '' : status;
    return `<g class="node" data-node="${esc(node.id)}" transform="translate(${node.x} ${node.y})" tabindex="0" role="button" aria-label="Editar ${esc(node.name)}">
      <rect class="node-outer ${cls} ${selectedNode === node.id ? 'selected' : ''}" x="-59" y="-28" rx="10" width="118" height="56"/>
      <circle class="node-status ${cls}" cx="-43" cy="-12" r="5"/>
      <text class="node-heading" x="-29" y="-7">${esc(shortText(node.name, 15))}</text>
      <text class="node-subtitle" x="-43" y="13">${esc(shortText(node.segment, 21))}</text>
    </g>`;
  }).join('');

  svg.innerHTML = `<defs>
    <marker id="arrow" markerWidth="7" markerHeight="7" refX="5" refY="3" orient="auto">
      <path d="M0 0 L6 3 L0 6" fill="none" stroke="#6f839e" stroke-width="1.3"/>
    </marker>
  </defs>${paths}${nodes}`;
}
function renderInspector() {
  if (!scenario) return;

  const node = scenario.nodes.find((item) => item.id === selectedNode);
  if (!node) {
    $('inspector').innerHTML = '<div class="empty">Selecciona un nodo en el mapa.</div>';
    return;
  }

  const status = nodeState(node.id);
  const statusLabel = NODE_STATUS_LABELS[status] || 'Sano';
  const securityPct = percent(node.security);

  $('inspector').innerHTML = `<div class="inspector-header">
    <div>
      <strong>${esc(node.name)}</strong><br>
      <small>${esc(node.id)}</small>
    </div>
    <span class="node-status-chip">${esc(statusLabel)}</span>
  </div>
  <div class="inspector-grid">
    <div>
      <label for="node-name">Nombre</label>
      <input id="node-name" maxlength="48" value="${esc(node.name)}">
    </div>
    <div>
      <label for="node-segment">Segmento</label>
      <input id="node-segment" maxlength="48" value="${esc(node.segment)}">
    </div>
    <div>
      <label for="node-role">Tipo de equipo</label>
      <select id="node-role">${options(catalog.roles.map((role) => [role, ROLE_LABELS[role] || role]), node.role)}</select>
    </div>
    <div>
      <label for="node-criticality">Criticidad</label>
      <select id="node-criticality">${options([1, 2, 3, 4, 5].map((value) => [String(value), `${value} / 5`]), String(node.criticality))}</select>
    </div>
    <div>
      <label for="node-security">Resistencia del equipo</label>
      <input id="node-security" type="range" min="0" max="100" value="${securityPct}">
      <small id="node-security-val">${securityPct}%</small>
    </div>
  </div>
  <label>Debilidades del nodo</label>
  <div class="weakness-list">${Object.entries(catalog.weaknesses).map(([key, label]) => `<label><input class="weakness-check" data-weakness="${esc(key)}" type="checkbox" ${node.weaknesses.includes(key) ? 'checked' : ''}> ${esc(label)}</label>`).join('')}</div>
  <button class="node-remove" id="remove-node" type="button">Eliminar este nodo y sus enlaces</button>`;
}
function clearEdgeSelection() {
  selectedEdge = null;
  $('edge-from').value = scenario.entry_id;
  $('edge-to').value = scenario.nodes.find((node) => node.id !== scenario.entry_id)?.id ?? '';
  $('edge-protocol').value = 'smb';
  $('edge-allowed').checked = true;
  $('edge-editor-title').textContent = 'Nuevo enlace';
  $('add-edge').textContent = '+ Añadir enlace';
  $('cancel-edge').hidden = true;
}
function selectEdge(index) {
  const edge = scenario.edges[index];
  if (!edge) return;

  selectedEdge = index;
  $('edge-from').value = edge.source;
  $('edge-to').value = edge.target;
  $('edge-protocol').value = edge.protocol;
  $('edge-allowed').checked = edge.allowed;
  $('edge-editor-title').textContent = `Editar enlace #${index + 1}`;
  $('add-edge').textContent = 'Guardar cambios del enlace';
  $('cancel-edge').hidden = false;
  renderEdgeList();
  renderMap();
}
function renderEdgeList() {
  $('edge-count').textContent = scenario.edges.length;
  $('edge-list').innerHTML = scenario.edges.map((edge, index) => {
    const label = `${esc(edge.source)} -> ${esc(edge.target)}`;
    return `<div class="edge-item ${selectedEdge === index ? 'selected' : ''}">
      <span title="${label}">${label} (${esc(edge.protocol.toUpperCase())})</span>
      <button data-edge-edit="${index}" type="button" title="Editar origen, destino, protocolo y permiso">Editar</button>
      <button class="${edge.allowed ? '' : 'deny'}" data-edge-toggle="${index}" type="button" title="Cambiar política">${edge.allowed ? 'ABIERTO' : 'BLOQ.'}</button>
      <button data-edge-del="${index}" type="button" title="Eliminar enlace">x</button>
    </div>`;
  }).join('') || '<div class="hint">Todavía no hay enlaces.</div>';
}
function renderFrame() {
  if (!scenario) return;

  const frame = result ? result.frames[tick] : null;
  const metrics = frame ? frame.metrics : null;

  $('m-nodes').textContent = scenario.nodes.length;
  $('m-compromised').textContent = metrics ? metrics.compromised : '-';
  $('m-blocked').textContent = metrics ? metrics.blocked : '-';
  $('m-alerts').textContent = metrics ? metrics.alerts : '-';
  $('m-coverage').textContent = metrics ? `${metrics.affected_pct}% de la red` : 'Aún no calculado';
  $('m-attempts').textContent = `${metrics ? metrics.attempts : '-'} intentos totales`;
  $('m-isolated').textContent = `${metrics ? metrics.isolations : '-'} nodos aislados`;
  $('topology-subtitle').textContent = `${scenario.nodes.length} nodos - ${scenario.edges.length} enlaces - ${scenario.name}`;

  const lastTick = result ? result.frames.length - 1 : 0;
  $('tick-label').textContent = result ? `TURNO ${tick} / ${lastTick}` : 'SIN EJECUTAR';
  $('run-status').textContent = result
    ? `${result.attack_name} - ${tick === lastTick ? 'Último turno' : 'Revisa el avance del ataque'}`
    : 'Configura la red e inicia el ataque';
  $('timeline').max = lastTick;
  $('timeline').value = tick;
  $('timeline').disabled = !result;
  $('last-tick').textContent = result ? `T${lastTick}` : 'T-';
  $('play').disabled = !result;
  $('play').textContent = playing ? 'Pausar' : 'Reproducir';
  $('next').disabled = !result || tick >= lastTick;
  $('previous').disabled = !result || tick === 0;
  $('reset-run').disabled = !result;
  $('export-result').disabled = !result;
  renderMap();

  if (result) {
    const seen = result.frames.slice(0, tick + 1).flatMap((item) => item.events);
    const alerts = seen.filter((item) => item.kind === 'alert');
    const events = seen.filter((item) => item.kind !== 'alert');

    $('events-count').textContent = events.length;
    $('alerts-count').textContent = alerts.length;
    $('events').innerHTML = events.length
      ? events.slice(-42).reverse().map(renderEvent).join('')
      : '<div class="empty">Aún no hay eventos.</div>';
    $('alerts').innerHTML = alerts.length
      ? alerts.slice(-15).reverse().map(renderEvent).join('')
      : `<div class="empty">${scenario.defense.ids_enabled ? 'El IDS todavía no ha generado alertas.' : 'El IDS está desactivado. Actívalo para recibir alertas.'}</div>`;

    const countText = (amount, singular, plural) => `${amount} ${amount === 1 ? singular : plural}`;
    const detectionText = !scenario.defense.ids_enabled
      ? 'El IDS está desactivado.'
      : metrics.alerts
        ? `El IDS generó ${countText(metrics.alerts, 'alerta', 'alertas')}. Primera alerta: turno ${metrics.first_detection}.`
        : 'El IDS no ha generado alertas hasta ahora.';
    const isolationText = !scenario.defense.auto_isolate || !scenario.defense.ids_enabled
      ? ''
      : `<p>${countText(metrics.isolations, 'equipo aislado', 'equipos aislados')}. Los equipos aislados ya no pueden iniciar nuevos intentos.</p>`;

    $('summary').innerHTML = `<div class="summary-heading">Resultados hasta el turno ${tick}</div>
      <div class="summary-impact"><strong>${metrics.compromised} de ${metrics.hosts}</strong> equipos comprometidos (${metrics.affected_pct}% de la red).</div>
      <p>Se realizaron ${countText(metrics.attempts, 'intento de conexión', 'intentos de conexión')};
      ${countText(metrics.blocked, 'fue bloqueado', 'fueron bloqueados')} por la red.</p>
      <p>${detectionText}</p>${isolationText}`;
  } else {
    $('events-count').textContent = '0';
    $('alerts-count').textContent = '0';
    $('events').innerHTML = '<div class="empty">Inicia el ataque para ver qué sucede con cada conexión.</div>';
    $('alerts').innerHTML = '<div class="empty">Aquí aparecerán las conductas que detecte el IDS.</div>';
    $('summary').textContent = 'Inicia el ataque para ver cuántos equipos alcanza y cómo responde la defensa.';
  }

  // Solo actualiza el chip de estado para no reconstruir los inputs del inspector al arrastrar nodos.
  const chip = $('inspector').querySelector('.node-status-chip');
  if (chip && selectedNode) {
    chip.textContent = NODE_STATUS_LABELS[nodeState(selectedNode)] || 'Sano';
  }
}
function renderEvent(event) {
  const signs = {
    entry: '>',
    success: '+',
    blocked: 'x',
    incompatible: '-',
    resisted: 'o',
    alert: '!',
    isolation: '#'
  };
  const priority = event.kind === 'alert' && event.severity ? ` | Prioridad ${esc(event.severity)}` : '';
  const protocol = event.protocol && event.kind !== 'alert' ? ` | ${esc(event.protocol.toUpperCase())}` : '';

  return `<article class="event">
    <div class="event-bullet ${esc(event.kind)}">${signs[event.kind] || '*'}</div>
    <div>
      <b>${esc(event.title)}</b>
      <p>${esc(event.description)}</p>
      <div class="event-meta">Turno ${event.tick}${protocol}${priority}</div>
    </div>
  </article>`;
}
function pause() {
  if (timer) clearInterval(timer);
  timer = null;
  playing = false;
}
function advance() {
  if (!result) return;
  if (tick >= result.frames.length - 1) {
    pause();
    renderFrame();
    return;
  }

  tick++;
  renderFrame();
  if (tick >= result.frames.length - 1) {
    pause();
    renderFrame();
  }
}
function play() {
  if (!result) return;
  if (playing) {
    pause();
    renderFrame();
    return;
  }
  if (tick === result.frames.length - 1) tick = 0;

  playing = true;
  renderFrame();
  timer = setInterval(advance, Number($('speed').value));
}
async function requestSimulation(conf) {
  const response = await fetch('/api/simulate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(conf)
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || 'Error al simular');
  return data;
}
async function run() {
  pause();
  $('run').disabled = true;
  warning('');
  try {
    const data = await requestSimulation(scenario);
    result = data;
    scenario = data.scenario;
    tick = 0;
    renderFrame();
    notify('Ataque iniciado. Puedes revisar lo que ocurrió en cada turno.');
    play();
  } catch (error) {
    warning(error.message);
  } finally {
    $('run').disabled = false;
  }
}
function downloadFile(name, value) {
  const blob = new Blob([JSON.stringify(value, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}
function setScenarioControls() {
  const bindValue = (selector, onChange) => {
    $(selector).addEventListener('change', onChange);
  };

  bindValue('preset', (event) => applyPreset(event.target.value));
  bindValue('scenario-name', (event) => {
    scenario.name = event.target.value;
    dirty();
  });
  bindValue('entry', (event) => {
    scenario.entry_id = event.target.value;
    dirty();
  });
  bindValue('seed', (event) => {
    scenario.seed = Number(event.target.value);
    dirty();
  });
  bindValue('ticks', (event) => {
    scenario.max_ticks = Number(event.target.value);
    dirty();
  });

  $('attack').addEventListener('change', (event) => {
    const attackId = event.target.value;
    scenario.attack_id = attackId;
    scenario.attack = profile(attackId);
    $('success').value = Math.round(scenario.attack.base_success * 100);
    $('detection').value = Math.round(scenario.attack.detectability * 100);
    $('attempts').value = scenario.attack.attempts_per_tick;
    renderAttackControls();
    dirty();
  });

  for (const [id, key, scale] of [['success', 'base_success', 100], ['detection', 'detectability', 100], ['attempts', 'attempts_per_tick', 1]]) {
    $(id).addEventListener('input', (event) => {
      scenario.attack[key] = Number(event.target.value) / scale;
      renderAttackControls();
      dirty();
    });
  }

  $('ids').addEventListener('change', (event) => {
    scenario.defense.ids_enabled = event.target.checked;
    renderAttackControls();
    dirty();
  });
  $('isolate').addEventListener('change', (event) => {
    scenario.defense.auto_isolate = event.target.checked;
    dirty();
  });
  $('sensitivity').addEventListener('input', (event) => {
    scenario.defense.sensitivity = Number(event.target.value) / 100;
    renderAttackControls();
    dirty();
  });
  $('visibility').addEventListener('change', (event) => {
    scenario.defense.visibility = event.target.value;
    dirty();
  });

  $('rule-list').addEventListener('change', (event) => {
    const target = event.target;
    const ruleId = target.dataset.ruleEnabled ?? target.dataset.ruleThreshold ?? target.dataset.ruleWindow;
    if (!ruleId || !scenario.defense.rules[ruleId]) return;

    if (target.dataset.ruleEnabled !== undefined) scenario.defense.rules[ruleId].enabled = target.checked;
    if (target.dataset.ruleThreshold !== undefined) scenario.defense.rules[ruleId].threshold = Number(target.value);
    if (target.dataset.ruleWindow !== undefined) scenario.defense.rules[ruleId].window = Number(target.value);
    if (ruleId === 'volume') scenario.defense.alert_threshold = scenario.defense.rules[ruleId].threshold;

    renderRules();
    dirty();
  });

  $('restore').addEventListener('click', () => applyPreset(presetKey));

  $('add-node').addEventListener('click', () => {
    if (scenario.nodes.length >= 50) {
      notify('Límite de 50 nodos.');
      return;
    }

    let index = 1;
    while (scenario.nodes.some((node) => node.id === `nodo-${index}`)) index++;

    const newNodeId = `nodo-${index}`;
    scenario.nodes.push({
      id: newNodeId,
      name: `NODO-${index}`,
      role: 'estacion',
      segment: 'Nuevo segmento',
      x: 125 + (index * 149) % 715,
      y: 80 + (index * 77) % 360,
      weaknesses: ['weak_credentials'],
      security: 0.3,
      criticality: 2
    });

    selectedNode = newNodeId;
    dirty();
    syncNodeSelectors();
    renderInspector();
    notify('Nodo añadido. Selecciónalo para definir sus debilidades.');
  });

  $('add-edge').addEventListener('click', () => {
    const source = $('edge-from').value;
    const target = $('edge-to').value;
    const protocol = $('edge-protocol').value;

    if (source === target) {
      notify('El origen y el destino deben ser distintos.');
      return;
    }

    const exists = scenario.edges.some((edge, index) => {
      return index !== selectedEdge && edge.source === source && edge.target === target && edge.protocol === protocol;
    });

    if (exists) {
      notify('Ya existe un enlace con ese origen, destino y protocolo.');
      return;
    }

    const update = { source, target, protocol, allowed: $('edge-allowed').checked };
    const editing = selectedEdge !== null;

    if (editing) {
      scenario.edges[selectedEdge] = update;
    } else {
      if (scenario.edges.length >= 200) {
        notify('Límite de 200 enlaces.');
        return;
      }
      scenario.edges.push(update);
    }

    clearEdgeSelection();
    dirty();
    renderEdgeList();
    notify(editing ? 'Enlace modificado.' : 'Enlace añadido.');
  });

  $('cancel-edge').addEventListener('click', () => {
    clearEdgeSelection();
    renderEdgeList();
    renderMap();
  });

  $('edge-list').addEventListener('click', (event) => {
    const target = event.target.closest('button');
    if (!target) return;

    if (target.dataset.edgeEdit !== undefined) {
      selectEdge(Number(target.dataset.edgeEdit));
      return;
    }

    if (target.dataset.edgeToggle !== undefined) {
      const index = Number(target.dataset.edgeToggle);
      scenario.edges[index].allowed = !scenario.edges[index].allowed;
      if (selectedEdge === index) $('edge-allowed').checked = scenario.edges[index].allowed;
    }

    if (target.dataset.edgeDel !== undefined) {
      const index = Number(target.dataset.edgeDel);
      scenario.edges.splice(index, 1);

      if (selectedEdge === index) {
        clearEdgeSelection();
      } else if (selectedEdge !== null && selectedEdge > index) {
        selectedEdge--;
      }
    }

    dirty();
    renderEdgeList();
  });

  $('inspector').addEventListener('change', (event) => {
    const target = event.target;
    const node = scenario.nodes.find((item) => item.id === selectedNode);
    if (!node) return;

    const fields = {
      'node-name': 'name',
      'node-segment': 'segment',
      'node-role': 'role',
      'node-criticality': 'criticality',
      'node-security': 'security'
    };

    if (target.classList.contains('weakness-check')) {
      const weakness = target.dataset.weakness;
      node.weaknesses = target.checked
        ? [...new Set([...node.weaknesses, weakness])]
        : node.weaknesses.filter((item) => item !== weakness);
      dirty();
      return;
    }

    const key = fields[target.id];
    if (!key) return;

    node[key] = key === 'criticality'
      ? Number(target.value)
      : key === 'security'
        ? Number(target.value) / 100
        : target.value;

    dirty();
    if (key === 'name') syncNodeSelectors();
    if (key === 'security') $('node-security-val').textContent = `${Math.round(node.security * 100)}%`;
  });

  $('inspector').addEventListener('input', (event) => {
    if (event.target.id === 'node-security') {
      $('node-security-val').textContent = `${event.target.value}%`;
    }
  });

  $('inspector').addEventListener('click', (event) => {
    if (event.target.id !== 'remove-node') return;
    if (scenario.nodes.length <= 2) {
      notify('La topología requiere al menos 2 nodos.');
      return;
    }

    const removedNodeId = selectedNode;
    scenario.nodes = scenario.nodes.filter((node) => node.id !== removedNodeId);
    scenario.edges = scenario.edges.filter((edge) => edge.source !== removedNodeId && edge.target !== removedNodeId);

    if (scenario.entry_id === removedNodeId) scenario.entry_id = scenario.nodes[0].id;
    selectedNode = scenario.entry_id;

    clearEdgeSelection();
    dirty();
    syncNodeSelectors();
    renderEdgeList();
    renderInspector();
    notify('Nodo y enlaces eliminados.');
  });

  $('run').addEventListener('click', run);
  $('play').addEventListener('click', play);
  $('next').addEventListener('click', () => {
    pause();
    advance();
  });
  $('previous').addEventListener('click', () => {
    pause();
    tick = Math.max(0, tick - 1);
    renderFrame();
  });
  $('reset-run').addEventListener('click', () => {
    pause();
    tick = 0;
    renderFrame();
  });
  $('timeline').addEventListener('input', (event) => {
    pause();
    tick = Number(event.target.value);
    renderFrame();
  });
  $('speed').addEventListener('change', () => {
    if (playing) {
      pause();
      play();
    }
  });

  $('save').addEventListener('click', () => downloadFile('monkeynet-escenario-v2.3.json', scenario));
  $('export-result').addEventListener('click', () => {
    if (result) downloadFile('monkeynet-resultado-v2.3.json', result);
  });
  $('import-trigger').addEventListener('click', () => $('import-file').click());

  $('import-file').addEventListener('change', async (event) => {
    const file = event.target.files[0];
    if (!file) return;

    try {
      if (file.size > 250000) throw new Error('Archivo demasiado grande (máx. 250 KB).');
      const data = JSON.parse(await file.text());
      const simulation = await requestSimulation(data);
      scenario = simulation.scenario;
      normalizeDefense();
      pause();
      result = null;
      tick = 0;
      selectedNode = scenario.entry_id;
      selectedEdge = null;
      importedSnapshot = clone(scenario);
      presetKey = 'imported';
      populateAll();
      notify('Escenario JSON importado y validado.');
      warning('');
    } catch (error) {
      warning(`Importación rechazada: ${error.message}`);
    } finally {
      event.target.value = '';
    }
  });

  const svg = $('network');
  svg.addEventListener('pointerdown', (event) => {
    const edgeGroup = event.target.closest('[data-edge-index]');
    if (edgeGroup) {
      selectEdge(Number(edgeGroup.dataset.edgeIndex));
      return;
    }

    const nodeGroup = event.target.closest('[data-node]');
    if (!nodeGroup) return;

    const id = nodeGroup.dataset.node;
    selectedNode = id;
    renderInspector();
    renderMap();

    const node = scenario.nodes.find((item) => item.id === id);
    drag = {
      id,
      startX: node.x,
      startY: node.y,
      clientX: event.clientX,
      clientY: event.clientY,
      moved: false
    };

    svg.setPointerCapture(event.pointerId);
  });

  svg.addEventListener('pointermove', (event) => {
    if (!drag) return;

    const box = svg.getBoundingClientRect();
    const x = drag.startX + (event.clientX - drag.clientX) * 960 / box.width;
    const y = drag.startY + (event.clientY - drag.clientY) * 500 / box.height;
    const node = scenario.nodes.find((item) => item.id === drag.id);
    if (!node) return;

    const nx = Math.round(clamp(x, 65, 895));
    const ny = Math.round(clamp(y, 40, 460));
    if (Math.hypot(nx - drag.startX, ny - drag.startY) > 4) drag.moved = true;
    if (drag.moved) {
      node.x = nx;
      node.y = ny;
      renderMap();
    }
  });

  svg.addEventListener('pointerup', () => {
    if (!drag) return;
    const moved = drag.moved;
    drag = null;
    if (moved) dirty();
    else renderMap();
  });

  svg.addEventListener('pointercancel', () => {
    if (drag?.moved) dirty();
    drag = null;
  });

  svg.addEventListener('keydown', (event) => {
    const edgeGroup = event.target.closest('[data-edge-index]');
    if (edgeGroup && (event.key === 'Enter' || event.key === ' ')) {
      event.preventDefault();
      selectEdge(Number(edgeGroup.dataset.edgeIndex));
      return;
    }

    const nodeGroup = event.target.closest('[data-node]');
    if (nodeGroup && (event.key === 'Enter' || event.key === ' ')) {
      event.preventDefault();
      selectedNode = nodeGroup.dataset.node;
      renderInspector();
      renderMap();
    }
  });
}
function syncNodeSelectors() {
  const source = $('edge-from').value;
  const target = $('edge-to').value;

  $('entry').innerHTML = nodeOptions(scenario.entry_id);
  $('edge-from').innerHTML = nodeOptions(
    scenario.nodes.some((node) => node.id === source) ? source : scenario.entry_id
  );
  $('edge-to').innerHTML = nodeOptions(
    scenario.nodes.some((node) => node.id === target)
      ? target
      : scenario.nodes.find((node) => node.id !== scenario.entry_id)?.id
  );
}
async function init() {
  try {
    const response = await fetch('/api/catalog');
    if (!response.ok) throw new Error('No se pudo leer el catálogo local.');

    catalog = await response.json();
    $('preset').innerHTML = options(Object.entries(catalog.presets).map(([key, value]) => [key, value.name]), 'flat');
    $('attack').innerHTML = options(Object.entries(catalog.attacks).map(([key, value]) => [key, value.name]));
    $('edge-protocol').innerHTML = options(catalog.protocols.map((protocol) => [protocol, protocol.toUpperCase()]));
    $('visibility').innerHTML = options(Object.entries(catalog.visibility));

    setScenarioControls();
    applyPreset('flat');
  } catch (error) {
    warning(`Error iniciando interfaz: ${error.message}`);
  }
}
init();
