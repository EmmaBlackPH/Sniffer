# NetScope — Analizador de Tráfico de Red (Network Sniffer)

Aplicación de escritorio desarrollada en **Python** con **Tkinter** y **Scapy** para capturar, filtrar y analizar paquetes de red en tiempo real, con exportación a archivos **PCAP** compatibles con **Wireshark**.

Proyecto desarrollado para la asignatura de Redes de Computadoras — **Escuela Superior de Cómputo (ESCOM - IPN)**.

---

## Características principales

- **Captura concurrente sin bloqueo:** Ejecuta `AsyncSniffer` en segundo plano y comunica los paquetes mediante `queue.Queue` y `root.after()`, manteniendo la interfaz responsiva en todo momento.
- **Control de memoria:** Utiliza `store=False` en Scapy y un búfer circular (`collections.deque`) con límite de **2,000 paquetes** para evitar el consumo excesivo de RAM en capturas prolongadas.
- **Filtros BPF (Berkeley Packet Filter):** Campo manual para expresiones personalizadas y botones de filtro rápido (`Todos`, `TCP`, `UDP`, `ICMP`, `DNS`, `HTTP`, `HTTPS`, `IP`, `Red`) con validación previa de sintaxis y permisos.
- **Análisis por capas:**
  - **Capa 2 (Ethernet):** MAC origen, MAC destino y EtherType.
  - **Capa 3 (IPv4):** IP origen, IP destino, TTL, longitud total, protocolo ID y banderas.
  - **Capa 4 (Transporte / Control):** Puertos, Seq/Ack, banderas y ventana (TCP); puertos y longitud (UDP); tipo, código e ID/Secuencia (ICMP).
  - **Capa de Aplicación:** Consultas y respuestas **DNS** (dominios e IPs), cabeceras **HTTP** sin cifrar y detección de tráfico **HTTPS/TLS** (puerto 443) sin descifrado.
- **Visor de carga útil (Payload):** Volcado en formato hexadecimal y ASCII estilo Wireshark.
- **Interfaz gráfica en modo oscuro:** Tabla coloreada por protocolo, opción de *auto-scroll*, indicador de estado y contadores en vivo por protocolo.
- **Exportación a PCAP:** Guardado directo de capturas en formato `.pcap` para análisis y validación en Wireshark.

---

## Estructura del proyecto

~~~text
Sniffer/
├── index.py            # Interfaz gráfica (Tkinter), tabla de paquetes y control de eventos
├── capturador.py       # Detección de interfaces, validación BPF, AsyncSniffer y guardado PCAP
├── analizador.py       # Decodificación de capas (Ethernet, IPv4, L4, L7) y volcado Hex/ASCII
├── requerimientos.txt  # Dependencias del proyecto (Scapy)
├── .gitignore          # Archivos excluidos del control de versiones
└── README.md           # Documentación del repositorio
~~~

---

## Requisitos previos

- **Python 3.10 o superior**
- **Windows:**
  - Instalar [Npcap](https://npcap.com/) (recomendado activar *Install Npcap in WinPcap API-compatible Mode*).
  - Ejecutar la terminal (PowerShell o CMD) como **Administrador**.
- **Linux:**
  - Instalar Tkinter si no está disponible: `sudo apt install python3-tk`
  - Ejecutar el programa con privilegios de superusuario (`sudo`).
- **Opcional (recomendado):** [Wireshark](https://www.wireshark.org/) para abrir y validar los archivos `.pcap`.

---

## Instalación

1. Clona el repositorio:

~~~bash
git clone https://github.com/EmmaBlackPH/Sniffer.git
cd Sniffer
~~~

2. Instala las dependencias:

~~~bash
pip install -r requerimientos.txt
~~~

3. *(Opcional)* Verifica que Scapy detecta tus interfaces de red:

~~~bash
python -c "from scapy.all import show_interfaces; show_interfaces()"
~~~

---

## Ejecución y uso

### Windows (PowerShell como Administrador)

~~~powershell
python index.py
~~~

### Linux

~~~bash
sudo python3 index.py
~~~

### Flujo básico

1. Selecciona tu interfaz de red activa en el panel izquierdo.
2. *(Opcional)* Selecciona un filtro rápido o escribe una expresión **BPF** (ej. `icmp`, `udp port 53`, `tcp port 80`, `host 8.8.8.8`).
3. Presiona **▶ Iniciar captura** para comenzar a capturar tráfico en tiempo real.
4. Haz clic en cualquier paquete de la tabla para inspeccionar sus capas y su carga útil (Hex/ASCII) en los paneles inferiores.
5. Presiona **■ Detener captura** y luego **Guardar PCAP** para exportar el archivo `.pcap`.

---

## Filtros BPF y pruebas controladas

| Prueba | Filtro BPF | Comando sugerido para generar tráfico |
| :--- | :--- | :--- |
| **TCP** | `tcp` | `curl https://example.com` |
| **UDP** | `udp` | `nslookup ipn.mx` |
| **ICMP** | `icmp` | `ping -n 4 8.8.8.8` (Win) / `ping -c 4 8.8.8.8` (Linux) |
| **DNS** | `udp port 53` | `nslookup escom.ipn.mx` |
| **HTTP (sin cifrar)** | `tcp port 80` | `curl http://neverssl.com` o `python -m http.server 80` |
| **HTTPS** | `tcp port 443` | `curl https://example.com` |
| **IP específica** | `host 8.8.8.8` | `ping 8.8.8.8` |
| **Red específica** | `net 192.168.1.0/24` | Tráfico normal en tu red local |

---

## Solución de problemas frecuentes

- **Error de permisos:** Asegúrate de abrir PowerShell/CMD como Administrador en Windows o usar `sudo` en Linux.
- **No aparecen interfaces o falla la captura en Windows:** Verifica que **Npcap** esté instalado correctamente y reinicia la terminal.
- **Filtro BPF inválido:** Revisa la sintaxis antes de iniciar (por ejemplo, `tcp port 80`, no `http`).

---