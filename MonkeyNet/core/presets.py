WEAKNESSES = {
    "weak_credentials": "Credenciales débiles",
    "unpatched_service": "Servicio sin actualizar",
    "exposed_service": "Servicio expuesto",
    "excessive_trust": "Confianza excesiva",
}

PROTOCOLS = ["smb", "rdp", "ssh", "http", "api", "db", "tcp", "mqtt"]
ROLES = ["estacion", "servidor", "web", "base_datos", "iot", "administracion"]

ATTACKS = {
    "credentials": {"name": "Credenciales reutilizadas", "weakness": "weak_credentials", "protocols": ["smb", "rdp", "ssh"], "base_success": 0.82, "detectability": 0.48, "attempts_per_tick": 2, "description": "Intenta acceder a equipos que usan credenciales débiles por conexiones remotas permitidas."},
    "worm": {"name": "Gusano", "weakness": "unpatched_service", "protocols": ["smb", "tcp", "ssh"], "base_success": 0.95, "detectability": 0.85, "attempts_per_tick": 3, "description": "Busca servicios sin actualizar; rápido y fácil de observar."},
    "service": {"name": "Exposición de servicios", "weakness": "exposed_service", "protocols": ["http", "api", "tcp"], "base_success": 0.86, "detectability": 0.57, "attempts_per_tick": 2, "description": "Se desplaza cuando existe una ruta hacia un servicio expuesto."},
    "iot": {"name": "Gusano de servicios IoT", "weakness": "unpatched_service", "protocols": ["mqtt", "http", "tcp"], "base_success": 0.88, "detectability": 0.76, "attempts_per_tick": 3, "description": "Intenta avanzar por servicios IoT que no están actualizados."},
    "trust": {"name": "Abuso de confianza interna", "weakness": "excessive_trust", "protocols": ["smb", "api", "db", "rdp"], "base_success": 0.80, "detectability": 0.26, "attempts_per_tick": 1, "description": "Explora relaciones de confianza y permisos excesivos a un ritmo lento."},
}


def node(id, name, role, segment, x, y, weaknesses=(), security=.25, criticality=2):
    return {"id": id, "name": name, "role": role, "segment": segment,
            "x": x, "y": y, "weaknesses": list(weaknesses),
            "security": security, "criticality": criticality}


def edge(a, b, protocol="smb", allowed=True):
    return {"source": a, "target": b, "protocol": protocol, "allowed": allowed}


FLAT = {
    "name": "Oficina abierta", "description": "Red con conexiones permisivas entre estaciones y servidores.",
    "nodes": [
        node("pc-01", "PC-VENTAS", "estacion", "Usuarios", 110, 140, ["weak_credentials", "unpatched_service"], .12),
        node("pc-02", "PC-CONTAB", "estacion", "Usuarios", 370, 95, ["weak_credentials", "unpatched_service"], .20),
        node("pc-03", "PC-RH", "estacion", "Usuarios", 370, 285, ["unpatched_service", "excessive_trust"], .20),
        node("file-01", "ARCHIVOS", "servidor", "Servidores", 635, 105, ["weak_credentials", "unpatched_service", "excessive_trust"], .17, 4),
        node("app-01", "APP-01", "servidor", "Servidores", 625, 305, ["unpatched_service", "exposed_service", "excessive_trust"], .22, 3),
        node("db-01", "DATOS", "base_datos", "Datos", 860, 205, ["unpatched_service", "excessive_trust"], .23, 5),
    ],
    "edges": [
        edge("pc-01", "pc-02"), edge("pc-01", "pc-03", "tcp"), edge("pc-01", "file-01"),
        edge("pc-02", "pc-03", "tcp"), edge("pc-02", "file-01"), edge("pc-02", "app-01", "ssh"),
        edge("pc-03", "app-01", "tcp"), edge("file-01", "app-01", "api"),
        edge("file-01", "db-01", "smb"), edge("app-01", "db-01", "tcp"),
        edge("file-01", "pc-02", "smb"), edge("app-01", "pc-03", "tcp"),
    ],
    "entry_id": "pc-01", "attack_id": "worm",
    "defense": {"ids_enabled": False, "auto_isolate": False, "sensitivity": .65, "alert_threshold": 2},
    "max_ticks": 12, "seed": 42,
}

SEGMENTED = {
    "name": "Empresa segmentada", "description": "Red segmentada con bloqueos estrictos y dos excepciones autorizadas de servicio por las que un gusano podría pivotar hacia la DMZ y el servidor de archivos.",
    "nodes": [
        node("laptop", "LAPTOP-01", "estacion", "Usuarios", 105, 195, ["weak_credentials", "unpatched_service"], .25),
        node("pc-fin", "PC-FIN", "estacion", "Finanzas", 345, 100, ["weak_credentials", "unpatched_service"], .30, 3),
        node("pc-rh", "PC-RH", "estacion", "Recursos humanos", 345, 320, ["unpatched_service"], .20),
        node("web", "PORTAL", "web", "DMZ", 610, 100, ["exposed_service", "unpatched_service"], .30, 3),
        node("file", "ARCHIVOS", "servidor", "Interno", 625, 310, ["weak_credentials", "unpatched_service"], .28, 4),
        node("db", "BD-NÓMINA", "base_datos", "Datos", 855, 205, ["unpatched_service", "excessive_trust"], .50, 5),
    ],
    "edges": [
        edge("laptop", "pc-fin", "smb", False), edge("laptop", "pc-rh", "tcp"),
        edge("laptop", "file", "smb", False), edge("pc-rh", "file", "smb", False),
        edge("pc-fin", "file", "smb"), edge("file", "db", "tcp", False),
        edge("web", "db", "api", False), edge("web", "file", "tcp"),
        edge("pc-rh", "pc-fin", "tcp", False),
        edge("pc-rh", "web", "tcp"),  # Excepción: acceso de RRHH al portal DMZ
    ],
    "entry_id": "laptop", "attack_id": "worm",
    "defense": {"ids_enabled": True, "auto_isolate": True, "sensitivity": .9, "alert_threshold": 1},
    "max_ticks": 12, "seed": 42,
}

DMZ = {
    "name": "Servidor expuesto en DMZ", "description": "Una ruta pública llega a un servicio de aplicación, pero el segmento de datos está restringido.",
    "nodes": [
        node("web-01", "WEB-PÚBLICO", "web", "DMZ", 110, 205, ["exposed_service"], .18, 3),
        node("proxy", "PROXY", "servidor", "DMZ", 345, 110, ["exposed_service"], .28, 2),
        node("app", "APP-INTERNA", "servidor", "Aplicación", 570, 205, ["exposed_service", "excessive_trust"], .30, 4),
        node("admin", "ADMIN-01", "administracion", "Gestión", 340, 345, ["weak_credentials", "excessive_trust"], .46, 4),
        node("database", "BD-CLIENTES", "base_datos", "Datos", 840, 205, ["exposed_service", "excessive_trust"], .38, 5),
        node("backup", "RESPALDO", "servidor", "Datos", 830, 360, ["excessive_trust"], .72, 4),
    ],
    "edges": [
        edge("web-01", "proxy", "http"), edge("web-01", "app", "http", False),
        edge("proxy", "app", "api"), edge("app", "database", "api", False),
        edge("app", "admin", "api", False), edge("admin", "database", "db"),
        edge("database", "backup", "db"), edge("proxy", "database", "api", False),
    ],
    "entry_id": "web-01", "attack_id": "service",
    "defense": {"ids_enabled": True, "auto_isolate": False, "sensitivity": .65, "alert_threshold": 2},
    "max_ticks": 12, "seed": 42,
}

REMOTE = {
    "name": "Credenciales y acceso privilegiado",
    "description": "Un equipo de soporte inicia con acceso remoto; las credenciales débiles permiten llegar a servidores críticos.",
    "nodes": [
        node("support", "SOPORTE", "estacion", "Usuarios", 100, 210, ["weak_credentials"], .20),
        node("sales", "VENTAS", "estacion", "Usuarios", 325, 80, ["weak_credentials"], .20),
        node("admin", "ADMIN", "administracion", "Gestión", 335, 325, ["weak_credentials", "excessive_trust"], .32, 4),
        node("files", "ARCHIVOS", "servidor", "Interno", 560, 80, ["weak_credentials"], .24, 4),
        node("app", "ERP", "servidor", "Aplicación", 570, 315, ["weak_credentials"], .35, 4),
        node("db", "BD-FINANZAS", "base_datos", "Datos", 850, 180, ["weak_credentials"], .50, 5),
    ],
    "edges": [
        edge("support", "sales", "rdp"), edge("support", "admin", "ssh"),
        edge("support", "files", "smb", False), edge("sales", "files", "smb"),
        edge("admin", "app", "rdp"), edge("admin", "db", "ssh", False),
        edge("files", "db", "smb"), edge("app", "db", "ssh"),
    ],
    "entry_id": "support", "attack_id": "credentials",
    "defense": {"ids_enabled": True, "auto_isolate": False, "sensitivity": .88,
                "alert_threshold": 2, "visibility": "all"},
    "max_ticks": 12, "seed": 42,
}

IOT = {
    "name": "Campus IoT y aislamiento",
    "description": "Dispositivos MQTT inseguros conviven con una aplicación, pero los activos críticos están segmentados.",
    "nodes": [
        node("cam", "CAMARA-01", "iot", "IoT", 110, 150, ["unpatched_service"], .12),
        node("thermo", "TERMOSTATO", "iot", "IoT", 320, 80, ["unpatched_service"], .16),
        node("sensor", "SENSOR", "iot", "IoT", 315, 310, ["unpatched_service"], .23),
        node("broker", "BROKER-MQTT", "servidor", "Servicios", 560, 150, ["unpatched_service"], .32, 4),
        node("portal", "PANEL", "web", "Servicios", 550, 365, ["unpatched_service"], .36, 3),
        node("control", "CONTROL", "administracion", "Gestión", 805, 80, ["unpatched_service"], .58, 5),
        node("db", "HISTORICO", "base_datos", "Datos", 835, 315, ["unpatched_service"], .62, 5),
    ],
    "edges": [
        edge("cam", "thermo", "mqtt"), edge("cam", "sensor", "mqtt"),
        edge("cam", "broker", "mqtt"), edge("cam", "portal", "http", False),
        edge("thermo", "broker", "mqtt"), edge("sensor", "broker", "mqtt"),
        edge("broker", "portal", "http"), edge("broker", "control", "tcp", False),
        edge("portal", "db", "tcp", False), edge("broker", "db", "tcp", False),
    ],
    "entry_id": "cam", "attack_id": "iot",
    "defense": {"ids_enabled": True, "auto_isolate": True, "sensitivity": .92,
                "alert_threshold": 2, "visibility": "all"},
    "max_ticks": 12, "seed": 42,
}

PRESETS = {"flat": FLAT, "segmented": SEGMENTED, "dmz": DMZ,
           "remote": REMOTE, "iot": IOT}
