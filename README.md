# ARP Spoofing MITM Demo — Lab IV Network Security (UPF)

> **Aviso:** Este proyecto es estrictamente académico y educativo.
> Todo el tráfico se simula dentro de Mininet. No hay víctimas reales.

---

## Requisitos

| Herramienta | Versión mínima | Notas |
|---|---|---|
| Python | 3.8+ | — |
| Scapy | 2.4+ | `pip3 install scapy` |
| Mininet | 2.3+ | Paquete del sistema |
| Open vSwitch | 2.13+ | Necesario para Mininet |
| curl | cualquiera | Solo para la demo automática |

Sistema operativo recomendado: **Ubuntu 20.04 / 22.04** (bare-metal o VM).

---

## Instalación

```bash
# 1. Dependencias del sistema
sudo apt update
sudo apt install -y mininet openvswitch-switch python3-pip curl

# 2. Scapy
pip3 install scapy

# 3. (Opcional) Verificar Open vSwitch
sudo service openvswitch-switch start
sudo ovs-vsctl show
```

---

## Estructura del proyecto

```
arp-demo/
├── topology/
│   └── topology.py       # Topología Mininet: h1, h2(atacante), h3, s1, r1
├── attack/
│   ├── arp_poison.py     # ARP Spoofing loop con Scapy
│   ├── ip_forward.py     # Activa/desactiva IP forwarding del kernel
│   └── restore.py        # Restaura las tablas ARP al estado legítimo
├── server/
│   ├── fake_server.py    # Servidor HTTP "Portal WiFi" que captura credenciales
│   └── login.html        # Página de login falsa (tema hotel)
├── capture/
│   └── sniffer.py        # Sniffer Scapy – extrae credenciales de tráfico HTTP
├── demo/
│   └── run_demo.sh       # Script bash que orquesta toda la demo
└── README.md
```

---

## Diagrama de la topología

```
        10.0.0.1              10.0.0.254
         h1 (víctima)          r1 (gateway)
             │                     │
             └──────────┬──────────┘
                        │  s1 (OVSSwitch)
             ┌──────────┴──────────┐
         h2 (atacante)        h3 (servidor)
        10.0.0.2              10.0.0.3

  Flujo legítimo:  h1 ──► r1 ──► Internet
  Flujo MITM:      h1 ──► h2 ──► r1   (h2 intercepta todo)
                             └──► h3  (credenciales capturadas)
```

---

## Cómo ejecutar

### Opción A — Demo completa automática

Arranca Mininet en una terminal y la demo en otra:

```bash
# Terminal 1 – topología
sudo python3 topology/topology.py

# Terminal 2 – demo (desde el CLI de Mininet: h2 bash demo/run_demo.sh)
mininet> h2 bash demo/run_demo.sh
```

### Opción B — Paso a paso manual

```bash
# 1. Arrancar la topología
sudo python3 topology/topology.py

# 2. En el CLI de Mininet, abrir terminales para cada host:
mininet> xterm h1 h2 h3

# 3. En h3 – arrancar servidor HTTP falso
python3 server/fake_server.py --port 8080

# 4. En h2 – activar IP forwarding
sudo python3 attack/ip_forward.py enable

# 5. En h2 – iniciar el sniffer
sudo python3 capture/sniffer.py --interface h2-eth0 --output /tmp/creds.txt

# 6. En h2 – lanzar el envenenamiento ARP
sudo python3 attack/arp_poison.py \
    --target 10.0.0.1 \
    --gateway 10.0.0.254 \
    --interface h2-eth0

# 7. En h1 – hacer una petición HTTP al servidor (la víctima no nota nada)
curl -X POST http://10.0.0.3:8080/login \
     --data "username=victima&password=1234"

# 8. Las credenciales aparecen en la terminal de h2 y en /tmp/creds.txt
```

### Restaurar manualmente

```bash
# En h2
sudo python3 attack/restore.py \
    --target 10.0.0.1 \
    --gateway 10.0.0.254 \
    --interface h2-eth0

sudo python3 attack/ip_forward.py disable
```

---

## Flujo de la demo

1. **Topología limpia** — Las tablas ARP de h1 y r1 son legítimas.
2. **Servidor falso** — h3 levanta un portal HTTP de login en puerto 8080.
3. **IP Forwarding** — h2 activa el reenvío de paquetes para ser transparente.
4. **ARP Poisoning** — h2 envía ARP Replies falsos cada 2 s:
   - A h1: "el gateway (10.0.0.254) está en la MAC de h2"
   - A r1: "h1 (10.0.0.1) está en la MAC de h2"
5. **Tráfico interceptado** — Los paquetes de h1 pasan por h2 antes de llegar a r1.
6. **Captura** — El sniffer en h2 extrae usuarios/contraseñas de los POST HTTP.
7. **Restauración** — Al pulsar Ctrl+C, se envían ARP Replies correctos y se desactiva el forwarding.

---

## Archivos generados en tiempo de ejecución

| Archivo | Contenido |
|---|---|
| `server/captured_credentials.txt` | Credenciales capturadas por el servidor falso |
| `/tmp/sniffed_credentials.txt` | Credenciales capturadas por el sniffer de red |

---

## Ejecución individual de cada script

```bash
# Topología
sudo python3 topology/topology.py

# ARP Poisoning
sudo python3 attack/arp_poison.py --help

# IP Forwarding
sudo python3 attack/ip_forward.py [enable|disable|status]

# Restaurar ARP
sudo python3 attack/restore.py --help

# Servidor falso
python3 server/fake_server.py --port 8080

# Sniffer
sudo python3 capture/sniffer.py --interface h2-eth0 --verbose
```
