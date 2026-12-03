from __future__ import annotations

from collections import defaultdict, deque
from copy import deepcopy

RULES = {
    "volume": {
        "name": "Muchos intentos de conexión", "description": "Avisa cuando un equipo realiza varias conexiones en pocos turnos.",
        "threshold": 3, "window": 2, "severity": "media", "confidence": 1.0,
    },
    "scan": {
        "name": "Conexiones a varios equipos", "description": "Avisa cuando un equipo intenta conectarse a varios destinos distintos.",
        "threshold": 3, "window": 3, "severity": "alta", "confidence": 1.12,
    },
    "denied": {
        "name": "Conexiones bloqueadas", "description": "Avisa cuando un equipo intenta usar varias rutas que están bloqueadas.",
        "threshold": 2, "window": 3, "severity": "media", "confidence": 1.1,
    },
    "failures": {
        "name": "Varios intentos fallidos", "description": "Avisa cuando un equipo acumula conexiones que no tuvieron éxito.",
        "threshold": 2, "window": 3, "severity": "media", "confidence": 1.05,
    },
    "cross_segment": {
        "name": "Conexiones entre segmentos", "description": "Avisa cuando un equipo se comunica con otras áreas de la red por rutas permitidas.",
        "threshold": 2, "window": 3, "severity": "alta", "confidence": 1.13,
    },
    "critical_asset": {
        "name": "Acceso a equipos importantes", "description": "Avisa por conexiones permitidas a equipos con importancia 4 o 5. No confirma un ataque.",
        "threshold": 1, "window": 3, "severity": "alta", "confidence": 0.95,
    },
}

VISIBILITY = {
    "all": "Toda la red (incluye conexiones bloqueadas)",
    "inter_segment": "Solo conexiones entre segmentos",
    "dmz": "Solo conexiones desde o hacia la DMZ",
}


def rule_defaults(legacy_threshold: int = 3):
    result = {key: {"enabled": True, "threshold": meta["threshold"], "window": meta["window"]}
              for key, meta in RULES.items()}
    result["volume"]["threshold"] = legacy_threshold
    return result


def visible(source_node: dict, target_node: dict, mode: str) -> bool:
    if mode == "all":
        return True
    if mode == "inter_segment":
        return source_node["segment"] != target_node["segment"]
    return source_node["segment"].casefold() == "dmz" or target_node["segment"].casefold() == "dmz"


class Detector:
    def __init__(self, rules: dict, attack: dict, defense: dict, seed: int, draw_fn):
        self.rules = deepcopy(rules)
        self.attack = attack
        self.defense = defense
        self.seed = seed
        self.draw = draw_fn
        self.history = defaultdict(deque)  # origen -> observaciones visibles
        self.last_alert = {}  # (origen, regla) -> turno, evita avisos duplicados en una ventana
        self.trigger_count = {key: 0 for key in RULES}
        self.alert_count = {key: 0 for key in RULES}

    def observe(self, tick: int, obs: dict) -> list[dict]:
        source = obs["source"]
        log = self.history[source]
        log.append(obs)
        max_window = max((r["window"] for r in self.rules.values()), default=1)
        while log and log[0]["tick"] < tick - max_window + 1:
            log.popleft()
        detections = []
        for rule_id, conf in self.rules.items():
            if not conf["enabled"]:
                continue
            recent = [o for o in log if o["tick"] >= tick - conf["window"] + 1]
            if rule_id == "volume":
                count = len(recent)
                evidence = f"{count} conexiones observadas"
            elif rule_id == "scan":
                count = len({o["target"] for o in recent})
                evidence = f"{count} destinos distintos: {', '.join(sorted({o['target'] for o in recent})[:5])}"
            elif rule_id == "denied":
                count = sum(o["outcome"] == "blocked" for o in recent)
                evidence = f"{count} conexiones bloqueadas por política"
            elif rule_id == "failures":
                count = sum(o["outcome"] == "resisted" for o in recent)
                evidence = f"{count} conexiones que no tuvieron éxito"
            elif rule_id == "cross_segment":
                count = sum(o["allowed"] and o["source_segment"] != o["target_segment"] for o in recent)
                evidence = f"{count} conexiones entre segmentos permitidas"
            elif rule_id == "critical_asset":
                count = sum(o["allowed"] and o["criticality"] >= 4 for o in recent)
                evidence = f"{count} conexiones permitidas hacia activos críticos (4-5/5)"
            else:
                continue
            if count < conf["threshold"]:
                continue
            key = (source, rule_id)
            # Una activación por regla y origen durante la ventana, aunque lleguen más intentos.
            if tick - self.last_alert.get(key, -1000) < conf["window"]:
                continue
            self.last_alert[key] = tick
            self.trigger_count[rule_id] += 1
            meta = RULES[rule_id]
            p = min(1.0, self.attack["detectability"] * self.defense["sensitivity"] * meta["confidence"])
            if self.draw(self.seed, "detect-rule", tick, source, rule_id) >= p:
                continue  # coincidió la regla, pero la señal no se detectó
            self.alert_count[rule_id] += 1
            detections.append({"rule_id": rule_id, "rule_name": meta["name"],
                               "severity": meta["severity"], "source": source,
                               "target": obs["target"], "protocol": obs["protocol"],
                               "observed": count, "threshold": conf["threshold"],
                               "window": conf["window"], "evidence": evidence,
                               "probability": round(p, 3)})
        return detections
