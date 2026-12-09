import queue
from scapy.all import AsyncSniffer, conf, wrpcap
from scapy.error import Scapy_Exception


def obtener_interfaces() -> list[tuple[str, str]]:
    """
    Esta función busca todas las tarjetas de red que tiene disponibles el equipo para
    poder mostrarlas en la interfaz gráfica. Para cada una arma un nombre entendible
    (incluyendo su dirección IP si tiene una asignada) junto con su identificador real,
    de modo que Scapy sepa exactamente sobre cuál escuchar tanto en Windows como en Linux.
    """
    interfaces = []
    for iface in conf.ifaces.values():
        descripcion = getattr(iface, "description", None) or getattr(iface, "name", str(iface))
        id_real = getattr(iface, "network_name", None) or getattr(iface, "name", str(iface))
        ip = getattr(iface, "ip", None)
        etiqueta = f"{descripcion} ({ip})" if ip and ip != "0.0.0.0" else descripcion
        interfaces.append((etiqueta, id_real))
    return interfaces


class CapturadorRed:
    """
    Esta clase se encarga de controlar la captura de paquetes en segundo plano.
    Maneja el inicio y cierre del sniffer sin congelar la ventana principal, valida
    los filtros BPF antes de escuchar la red y permite exportar los paquetes a PCAP.
    """

    def __init__(self, cola_paquetes: queue.Queue):
        """
        Inicializa el capturador guardando la referencia a la cola por donde se pasarán
        los paquetes hacia la interfaz gráfica, y deja el estado marcado como detenido
        hasta que el usuario decida iniciar una captura.
        """
        self.cola = cola_paquetes
        self.sniffer = None
        self.capturando = False

    def _al_recibir_paquete(self, paquete):
        """
        Es la función que Scapy manda llamar automáticamente cada vez que llega un paquete.
        Su único trabajo es meterlo en la cola compartida para que la interfaz lo analice
        después; si la cola llega a llenarse por demasiado tráfico, simplemente descarta
        ese paquete para evitar que el hilo de captura se bloquee.
        """
        try:
            self.cola.put_nowait(paquete)
        except queue.Full:
            pass

    def iniciar(self, interfaz: str, filtro_bpf: str = ""):
        """
        Arranca la captura sobre la interfaz elegida aplicando el filtro BPF que escribió
        el usuario. Antes de lanzar el hilo en segundo plano hace una prueba rápida para
        detectar si faltan permisos de administrador o si el filtro tiene algún error de
        sintaxis y poder avisar con un mensaje claro. Usa AsyncSniffer con store=False
        para que Scapy no acumule paquetes en memoria RAM por su cuenta.
        """
        if self.capturando:
            return

        filtro = filtro_bpf.strip() or None

        try:
            sock_prueba = conf.L2listen(iface=interfaz, filter=filtro)
            sock_prueba.close()
        except PermissionError as e:
            raise PermissionError(
                "Permisos insuficientes. Ejecuta el programa como Administrador (Windows) o con sudo (Linux)."
            ) from e
        except (Scapy_Exception, OSError, ValueError) as e:
            raise ValueError(f"Filtro BPF inválido o error al abrir la interfaz:\n{e}") from e

        self.sniffer = AsyncSniffer(
            iface=interfaz,
            filter=filtro,
            prn=self._al_recibir_paquete,
            store=False,
        )
        self.sniffer.start()
        self.capturando = True

    def detener(self):
        """
        Detiene de manera segura el sniffer que está corriendo en segundo plano cuando el
        usuario presiona Detener o cierra la ventana, y limpia el estado interno para dejar
        todo listo para una próxima captura.
        """
        if self.sniffer and self.capturando:
            try:
                self.sniffer.stop()
            except Exception:
                pass
        self.capturando = False
        self.sniffer = None

    @staticmethod
    def guardar_pcap(ruta_archivo: str, paquetes: list):
        """
        Guarda la lista de paquetes capturados en un archivo .pcap estándar que luego se
        puede abrir y validar directamente en Wireshark. Si no hay paquetes disponibles,
        lanza un error para evitar generar un archivo vacío.
        """
        if not paquetes:
            raise ValueError("No hay paquetes capturados para guardar.")
        wrpcap(ruta_archivo, paquetes)