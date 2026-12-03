from __future__ import annotations

import hashlib
from copy import deepcopy
from typing import Any

from .presets import ATTACKS, PROTOCOLS, ROLES, WEAKNESSES
from .detection import Detector, RULES, VISIBILITY, rule_defaults, visible


class ScenarioError(ValueError):
    """Escenario inválido: fallo de validación de entrada."""


def assert_valid(condition: bool, message: str) -> None:
    if not condition:
        raise ScenarioError(message)


def number(value: Any, minimum: float, maximum: float, label: str) -> float:
    assert_valid(type(value) in (int, float) and minimum <= value <= maximum, f"{label}: fuera de rango")
    return float(value)


def integer(value: Any, minimum: int, maximum: int, label: str) -> int:
    assert_valid(type(value) is int and minimum <= value <= maximum, f"{label}: valor entero inválido")
    return value


def text(value: Any, label: str, length: int = 48) -> str:
    assert_valid(isinstance(value, str) and 1 <= len(value.strip()) <= length, f"{label}: texto inválido")
    return value.strip()


def validate_scenario(raw: Any) -> dict[str, Any]:
    assert_valid(isinstance(raw, dict), "El escenario debe ser un objeto JSON")
    name = text(raw.get("name"), "Nombre", 72)
    description = text(raw.get("description", "Escenario personalizado"), "Descripción", 220)
    nodes = raw.get("nodes")
    edges = raw.get("edges")
    assert_valid(isinstance(nodes, list) and 2 <= len(nodes) <= 50, "La red requiere entre 2 y 50 nodos")
    assert_valid(isinstance(edges, list) and len(edges) <= 200, "Máximo 200 enlaces")
    clean_nodes = []
    ids: set[str] = set()
    for item in nodes:
        assert_valid(isinstance(item, dict), "Nodo mal formado")
        nid = text(item.get("id"), "ID de nodo", 32)
        assert_valid(nid.isascii() and all(c.isalnum() or c in "-_" for c in nid), "ID de nodo: solo letras, números, - y _")
        assert_valid(nid not in ids, f"ID de nodo duplicado: {nid}")
        ids.add(nid)
        role = item.get("role")
        assert_valid(role in ROLES, f"Rol inválido en {nid}")
        weaknesses = item.get("weaknesses", [])
        assert_valid(isinstance(weaknesses, list) and len(weaknesses) <= len(WEAKNESSES) and
                     len(set(str(x) for x in weaknesses)) == len(weaknesses) and
                     all(x in WEAKNESSES for x in weaknesses), f"Debilidades inválidas en {nid}")
        clean_nodes.append({"id": nid, "name": text(item.get("name"), "Nombre de nodo", 48),
                            "role": role, "segment": text(item.get("segment"), "Segmento", 48),
                            "x": number(item.get("x"), 35, 925, "Posición X"),
                            "y": number(item.get("y"), 35, 465, "Posición Y"),
                            "security": number(item.get("security"), 0, 1, "Resistencia"),
                            "criticality": integer(item.get("criticality"), 1, 5, "Criticidad"),
                            "weaknesses": list(weaknesses)})
    clean_edges = []
    edge_keys: set[tuple[str, str, str]] = set()
    for item in edges:
        assert_valid(isinstance(item, dict), "Enlace mal formado")
        source, target, protocol = item.get("source"), item.get("target"), item.get("protocol")
        assert_valid(source in ids and target in ids and source != target, "Enlace con origen o destino inválido")
        assert_valid(protocol in PROTOCOLS, "Protocolo del enlace inválido")
        assert_valid(type(item.get("allowed")) is bool, "El permiso del enlace debe ser booleano")
        key = (source, target, protocol)
        assert_valid(key not in edge_keys, "Enlace duplicado")
        edge_keys.add(key)
        clean_edges.append({"source": source, "target": target, "protocol": protocol, "allowed": item["allowed"]})
    entry_id = raw.get("entry_id")
    assert_valid(entry_id in ids, "Selecciona un punto de entrada válido")
    attack_id = raw.get("attack_id")
    assert_valid(attack_id in ATTACKS, "Tipo de ataque desconocido")
    overrides = raw.get("attack", {})
    assert_valid(isinstance(overrides, dict), "Los parámetros del ataque deben ser un objeto")
    defaults = ATTACKS[attack_id]
    attack = {
        "base_success": number(overrides.get("base_success", defaults["base_success"]), 0, 1, "Éxito base"),
        "detectability": number(overrides.get("detectability", defaults["detectability"]), 0, 1, "Detectabilidad"),
        "attempts_per_tick": integer(overrides.get("attempts_per_tick", defaults["attempts_per_tick"]), 1, 5, "Intentos por turno"),
    }
    defense = raw.get("defense")
    assert_valid(isinstance(defense, dict), "Defensa inválida")
    assert_valid(type(defense.get("ids_enabled")) is bool and type(defense.get("auto_isolate")) is bool,
                 "Las opciones IDS y aislamiento deben ser booleanas")
    old_threshold = integer(defense.get("alert_threshold", 3), 1, 10, "Umbral de alerta")
    raw_rules = defense.get("rules", {})
    assert_valid(isinstance(raw_rules, dict), "Las reglas NIDS deben ser un objeto")
    assert_valid(set(raw_rules) <= set(RULES), "Hay una regla de detección desconocida")
    clean_rules = rule_defaults(old_threshold)
    for rule_id, override in raw_rules.items():
        assert_valid(isinstance(override, dict), f"Regla {rule_id}: objeto inválido")
        assert_valid(set(override) <= {"enabled", "threshold", "window"}, f"Regla {rule_id}: campo desconocido")
        default = clean_rules[rule_id]
        assert_valid(type(override.get("enabled", default["enabled"])) is bool,
                     f"Regla {rule_id}: enabled debe ser booleano")
        clean_rules[rule_id] = {
            "enabled": override.get("enabled", default["enabled"]),
            "threshold": integer(override.get("threshold", default["threshold"]), 1, 10,
                                 f"Regla {rule_id}: umbral"),
            "window": integer(override.get("window", default["window"]), 1, 10,
                              f"Regla {rule_id}: ventana"),
        }
    visibility = defense.get("visibility", "all")
    assert_valid(isinstance(visibility, str) and visibility in VISIBILITY, "Cobertura del sensor inválida")
    clean_defense = {"ids_enabled": defense["ids_enabled"], "auto_isolate": defense["auto_isolate"],
                     "sensitivity": number(defense.get("sensitivity"), 0, 1, "Sensibilidad IDS"),
                     "alert_threshold": old_threshold, "visibility": visibility, "rules": clean_rules}
    return {"name": name, "description": description, "nodes": clean_nodes, "edges": clean_edges,
            "entry_id": entry_id, "attack_id": attack_id, "attack": attack,
            "defense": clean_defense, "max_ticks": integer(raw.get("max_ticks"), 1, 60, "Turnos máximos"),
            "seed": integer(raw.get("seed"), 0, 999999999, "Semilla")}


def draw(seed: int, purpose: str, *components: object) -> float:
    tag = "|".join([str(seed), purpose] + [str(x) for x in components])
    h = hashlib.sha256(tag.encode("utf-8")).digest()
    return int.from_bytes(h[:8], "big") / 2**64


def simulate(raw: dict[str, Any]) -> dict[str, Any]:
    cfg = validate_scenario(raw)
    nodes = {n["id"]: n for n in cfg["nodes"]}
    attack_def = ATTACKS[cfg["attack_id"]]
    defense = cfg["defense"]
    detector = Detector(defense["rules"], cfg["attack"], defense, cfg["seed"], draw)
    compromised = {cfg["entry_id"]}
    isolated: set[str] = set()
    attempted: set[tuple[str, str, str]] = set()
    pending_isolation: set[str] = set()
    totals = {"attempts": 0, "successful_moves": 0, "blocked": 0, "incompatible": 0,
              "resisted": 0, "alerts": 0, "isolations": 0, "observed_attempts": 0,
              "unobserved_attempts": 0}
    first_detection = None
    all_events: list[dict[str, Any]] = []
    frames: list[dict[str, Any]] = []

    def emit(tick: int, kind: str, title: str, explanation: str,
             source: str | None = None, target: str | None = None,
             protocol: str | None = None, **additional: Any) -> dict[str, Any]:
        event = {"id": len(all_events) + 1, "tick": tick, "kind": kind, "title": title,
                 "description": explanation, "source": source, "target": target, "protocol": protocol,
                 **additional}
        all_events.append(event)
        return event

    def frame(tick: int, batch: list[dict[str, Any]], traversals: list[dict[str, Any]]) -> None:
        frames.append({"tick": tick, "compromised": sorted(compromised), "isolated": sorted(isolated),
                       "events": deepcopy(batch), "edges": deepcopy(traversals),
                       "metrics": {**totals, "hosts": len(nodes), "compromised": len(compromised),
                                   "affected_pct": round(100 * len(compromised) / len(nodes), 1),
                                   "first_detection": first_detection,
                                   "rule_matches": sum(detector.trigger_count.values()),
                                   "detections_by_rule": dict(detector.alert_count),
                                   "critical_affected": sum(nodes[n]["criticality"] for n in compromised)}})

    event = emit(0, "entry", "Equipo inicial comprometido",
                 f"El ataque comienza en {nodes[cfg['entry_id']]['name']}.",
                 target=cfg["entry_id"])
    frame(0, [event], [])
    for tick in range(1, cfg["max_ticks"] + 1):
        batch: list[dict[str, Any]] = []
        traversals: list[dict[str, Any]] = []
        for nid in sorted(pending_isolation):
            if nid not in isolated:
                isolated.add(nid)
                totals["isolations"] += 1
                batch.append(emit(tick, "isolation", "Equipo aislado",
                                  f"Se aisló {nodes[nid]['name']} tras una alerta. "
                                  "Ya no puede iniciar nuevos intentos, pero sigue comprometido.", source=nid))
        pending_isolation.clear()
        sources = sorted(compromised - isolated)
        attempted_this_tick = False
        for source in sources:
            candidates = sorted(
                (e for e in cfg["edges"] if e["source"] == source and
                 (e["source"], e["target"], e["protocol"]) not in attempted and
                 e["target"] not in compromised),
                key=lambda e: (e["target"], e["protocol"]),
            )
            for edge in candidates[:cfg["attack"]["attempts_per_tick"]]:
                attempted_this_tick = True
                target, protocol = edge["target"], edge["protocol"]
                attempted.add((source, target, protocol))
                totals["attempts"] += 1
                target_node = nodes[target]
                if not edge["allowed"]:
                    totals["blocked"] += 1
                    outcome, title = "blocked", "Conexión bloqueada"
                    detail = (f"La red impidió que {nodes[source]['name']} se conectara "
                              f"a {target_node['name']} por {protocol.upper()}.")
                elif protocol not in attack_def["protocols"]:
                    totals["incompatible"] += 1
                    outcome, title = "incompatible", "Protocolo no compatible"
                    detail = (f"El ataque no pudo llegar a {target_node['name']} desde {nodes[source]['name']}: "
                              f"no funciona por {protocol.upper()}.")
                elif attack_def["weakness"] not in target_node["weaknesses"]:
                    totals["incompatible"] += 1
                    outcome, title = "incompatible", "El equipo no tiene la debilidad"
                    detail = (f"El ataque no pudo afectar a {target_node['name']}: "
                              f"no tiene '{WEAKNESSES[attack_def['weakness']]}'.")
                else:
                    probability = cfg["attack"]["base_success"] * (1 - .45 * target_node["security"])
                    if draw(cfg["seed"], "success", source, target, protocol, cfg["attack_id"]) < probability:
                        compromised.add(target)
                        totals["successful_moves"] += 1
                        outcome, title = "success", "Nuevo equipo comprometido"
                        detail = (f"El ataque avanzó de {nodes[source]['name']} "
                                  f"a {target_node['name']} por {protocol.upper()}.")
                    else:
                        totals["resisted"] += 1
                        outcome, title = "resisted", "El ataque no tuvo éxito"
                        detail = (f"{target_node['name']} resistió el intento desde "
                                  f"{nodes[source]['name']} por {protocol.upper()}.")
                observed = bool(defense["ids_enabled"] and visible(nodes[source], target_node, defense["visibility"]))
                if observed:
                    totals["observed_attempts"] += 1
                else:
                    totals["unobserved_attempts"] += 1
                traversals.append({"source": source, "target": target, "protocol": protocol,
                                   "outcome": outcome, "observed": observed})
                batch.append(emit(tick, outcome, title, detail, source, target, protocol, observed=observed))
                if observed:
                    observation = {"tick": tick, "source": source, "target": target,
                                   "protocol": protocol, "outcome": outcome,
                                   "allowed": edge["allowed"],
                                   "source_segment": nodes[source]["segment"],
                                   "target_segment": target_node["segment"],
                                   "criticality": target_node["criticality"]}
                    for match in detector.observe(tick, observation):
                        totals["alerts"] += 1
                        if first_detection is None:
                            first_detection = tick
                        count = match["observed"]
                        span = f"{match['window']} {'turno' if match['window'] == 1 else 'turnos'}"
                        descriptions = {
                            "volume": (f"{nodes[source]['name']} hizo {count} "
                                       f"{'intento' if count == 1 else 'intentos'} de conexión en {span}. "
                                       "Puede estar intentando avanzar rápidamente."),
                            "scan": (f"{nodes[source]['name']} intentó contactar a {count} "
                                     f"{'equipo distinto' if count == 1 else 'equipos distintos'} en {span}. "
                                     "Puede estar buscando nuevos destinos."),
                            "denied": (f"{'Se bloqueó' if count == 1 else 'Se bloquearon'} {count} "
                                       f"{'conexión' if count == 1 else 'conexiones'} "
                                       f"de {nodes[source]['name']} en {span}. "
                                       "La red impidió esos accesos."),
                            "failures": (f"{nodes[source]['name']} acumuló {count} "
                                         f"{'intento fallido' if count == 1 else 'intentos fallidos'} "
                                         f"en {span}. Puede estar probando diferentes accesos."),
                            "cross_segment": (f"{nodes[source]['name']} hizo {count} "
                                              f"{'conexión' if count == 1 else 'conexiones'} "
                                              f"entre segmentos en {span}. "
                                              "Las rutas estaban permitidas; conviene revisarlas."),
                            "critical_asset": (f"{nodes[source]['name']} realizó {count} "
                                               f"{'conexión' if count == 1 else 'conexiones'} "
                                               "a equipos importantes. "
                                               "El acceso estaba permitido; conviene comprobar si era esperado."),
                        }
                        batch.append(emit(tick, "alert", match["rule_name"],
                                          descriptions[match["rule_id"]],
                                          source, target, protocol,
                                          rule_id=match["rule_id"], severity=match["severity"],
                                          evidence={"observed": match["observed"],
                                                    "threshold": match["threshold"], "window": match["window"],
                                                    "detection_probability": match["probability"]}))
                        if defense["auto_isolate"]:
                            pending_isolation.add(source)
        frame(tick, batch, traversals)
        if not attempted_this_tick and not pending_isolation:
            break
    summary = {**frames[-1]["metrics"], "ticks_executed": frames[-1]["tick"],
               "total_events": len(all_events), "seed": cfg["seed"]}
    return {"scenario": cfg, "attack_name": attack_def["name"],
            "frames": frames, "summary": summary}
