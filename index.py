import queue
from collections import deque
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

from analizador import analizar_paquete
from capturador import CapturadorRed, obtener_interfaces

# Límite máximo de paquetes que se mantienen al mismo tiempo en la tabla y en memoria.
MAX_PAQUETES_MEMORIA = 2000

# Paleta de colores usada en toda la ventana para mantener el tema oscuro uniforme.
COLORS = {
    "bg_root": "#0b1120",
    "bg_panel": "#111827",
    "bg_card": "#1e293b",
    "bg_input": "#0f172a",
    "border": "#334155",
    "text": "#f1f5f9",
    "text_muted": "#94a3b8",
    "accent": "#38bdf8",
    "green": "#10b981",
    "green_hover": "#059669",
    "red": "#ef4444",
    "red_hover": "#dc2626",
    "btn": "#334155",
    "btn_hover": "#475569",
}

# Colores de fondo y texto asignados a cada protocolo para distinguirlos rápido en la tabla.
PROTOCOL_TAGS = {
    "TCP": ("#10233a", "#7dd3fc"),
    "UDP": ("#1f1938", "#c4b5fd"),
    "ICMP": ("#332411", "#fcd34d"),
    "DNS": ("#102e2a", "#5eead4"),
    "HTTP": ("#132e1e", "#86efac"),
    "HTTPS": ("#1e293b", "#cbd5e1"),
    "Otro": ("#18181b", "#a1a1aa"),
}

# Accesos directos de filtros BPF que aparecen como botones en la barra lateral.
FILTROS_RAPIDOS = [
    ("Todos", ""),
    ("TCP", "tcp"),
    ("UDP", "udp"),
    ("ICMP", "icmp"),
    ("DNS", "udp port 53"),
    ("HTTP", "tcp port 80"),
    ("HTTPS", "tcp port 443"),
    ("IP", "host 192.168.1.10"),
    ("Red", "net 192.168.1.0/24"),
]


class SnifferApp:
    """
    Esta clase construye y controla toda la interfaz gráfica del analizador de red.
    Conecta los controles visuales (selección de interfaz, filtros BPF, botones y paneles)
    con el capturador en segundo plano y actualiza la tabla periódicamente sin congelar
    la ventana.
    """

    def __init__(self, root: tk.Tk):
        """
        Prepara la ventana principal y deja listas todas las estructuras internas que usa
        la aplicación: la cola para recibir paquetes del hilo de captura, el búfer circular
        para no llenar la memoria RAM, los contadores por protocolo y la lista de interfaces
        de red disponibles. Al terminar, deja programada la revisión periódica de la cola.
        """
        self.root = root
        self.root.title("NetScope • Analizador de Tráfico de Red")
        self.root.geometry("1360x820")
        self.root.minsize(1100, 680)
        self.root.configure(bg=COLORS["bg_root"])

        self.cola_paquetes = queue.Queue(maxsize=5000)
        self.capturador = CapturadorRed(self.cola_paquetes)

        self.buffer_paquetes = deque(maxlen=MAX_PAQUETES_MEMORIA)
        self.indice_por_item = {}
        self.contador_total = 0
        self.contadores_proto = {k: 0 for k in ("TCP", "UDP", "ICMP", "DNS", "HTTP", "HTTPS", "Otro")}
        self.auto_scroll = tk.BooleanVar(value=True)

        self.interfaces = obtener_interfaces()
        self.mapa_interfaces = {etiqueta: id_real for etiqueta, id_real in self.interfaces}

        self._configurar_estilos()
        self._construir_interfaz()

        self.root.protocol("WM_DELETE_WINDOW", self._al_cerrar)
        self.root.after(100, self._procesar_cola)

    def _configurar_estilos(self):
        """
        Personaliza la apariencia de los componentes de ttk (la tabla de paquetes, el menú
        desplegable de interfaces y las barras de desplazamiento) para que encajen con el
        diseño oscuro del resto de la ventana.
        """
        style = ttk.Style(self.root)
        style.theme_use("clam")

        style.configure(
            "Dark.TCombobox",
            fieldbackground=COLORS["bg_input"],
            background=COLORS["bg_card"],
            foreground=COLORS["text"],
            arrowcolor=COLORS["accent"],
            bordercolor=COLORS["border"],
            lightcolor=COLORS["border"],
            darkcolor=COLORS["border"],
        )
        style.map(
            "Dark.TCombobox",
            fieldbackground=[("readonly", COLORS["bg_input"]), ("disabled", "#1e293b")],
            foreground=[("readonly", COLORS["text"]), ("disabled", COLORS["text_muted"])],
        )

        style.configure(
            "Dark.Treeview",
            background=COLORS["bg_input"],
            fieldbackground=COLORS["bg_input"],
            foreground=COLORS["text"],
            bordercolor=COLORS["border"],
            rowheight=25,
            font=("Consolas", 9),
        )
        style.configure(
            "Dark.Treeview.Heading",
            background=COLORS["bg_card"],
            foreground=COLORS["accent"],
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padding=(6, 6),
        )
        style.map(
            "Dark.Treeview.Heading",
            background=[("active", COLORS["btn"])],
        )
        style.map(
            "Dark.Treeview",
            background=[("selected", "#2563eb")],
            foreground=[("selected", "#ffffff")],
        )

        style.configure(
            "Dark.Vertical.TScrollbar",
            background=COLORS["bg_card"],
            troughcolor=COLORS["bg_root"],
            bordercolor=COLORS["bg_root"],
            arrowcolor=COLORS["text_muted"],
        )
        style.configure(
            "Dark.Horizontal.TScrollbar",
            background=COLORS["bg_card"],
            troughcolor=COLORS["bg_root"],
            bordercolor=COLORS["bg_root"],
            arrowcolor=COLORS["text_muted"],
        )

    def _construir_interfaz(self):
        """
        Arma la distribución general de la ventana: la barra superior con el estado y el
        contador, la barra lateral izquierda de controles y el área principal a la derecha
        con la tabla de paquetes arriba y los paneles de capas y carga útil abajo.
        """
        header = tk.Frame(self.root, bg=COLORS["bg_panel"], height=52)
        header.pack(fill=tk.X, side=tk.TOP)
        header.pack_propagate(False)

        tk.Label(
            header,
            text="NETSCOPE",
            bg=COLORS["bg_panel"],
            fg=COLORS["accent"],
            font=("Segoe UI", 13, "bold"),
        ).pack(side=tk.LEFT, padx=(16, 6))

        tk.Label(
            header,
            text="|  Analizador de Tráfico de Red",
            bg=COLORS["bg_panel"],
            fg=COLORS["text_muted"],
            font=("Segoe UI", 10),
        ).pack(side=tk.LEFT)

        self.lbl_contador = tk.Label(
            header,
            text=f"Capturados: 0   •   En vista: 0 / {MAX_PAQUETES_MEMORIA}",
            bg=COLORS["bg_panel"],
            fg=COLORS["text"],
            font=("Segoe UI", 9),
        )
        self.lbl_contador.pack(side=tk.RIGHT, padx=16)

        self.lbl_estado = tk.Label(
            header,
            text=" ● DETENIDO ",
            bg="#3f1d24",
            fg="#fca5a5",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=4,
        )
        self.lbl_estado.pack(side=tk.RIGHT, padx=(0, 12))

        tk.Frame(self.root, bg=COLORS["border"], height=1).pack(fill=tk.X)

        cuerpo = tk.Frame(self.root, bg=COLORS["bg_root"])
        cuerpo.pack(fill=tk.BOTH, expand=True)

        sidebar = tk.Frame(cuerpo, bg=COLORS["bg_panel"], width=300)
        sidebar.pack(side=tk.LEFT, fill=tk.Y)
        sidebar.pack_propagate(False)

        tk.Frame(cuerpo, bg=COLORS["border"], width=1).pack(side=tk.LEFT, fill=tk.Y)

        self._construir_sidebar(sidebar)

        workspace = tk.Frame(cuerpo, bg=COLORS["bg_root"], padx=10, pady=10)
        workspace.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        paned_v = tk.PanedWindow(
            workspace,
            orient=tk.VERTICAL,
            bg=COLORS["bg_root"],
            sashwidth=6,
            sashrelief=tk.FLAT,
            bd=0,
        )
        paned_v.pack(fill=tk.BOTH, expand=True)

        card_tabla = self._crear_tarjeta(paned_v, "TRÁFICO CAPTURADO EN TIEMPO REAL")
        paned_v.add(card_tabla, minsize=250, height=410)

        cont_tabla = tk.Frame(card_tabla, bg=COLORS["bg_input"])
        cont_tabla.pack(fill=tk.BOTH, expand=True, padx=8, pady=(0, 8))

        columnas = (
            "numero", "tiempo", "mac_src", "mac_dst",
            "ip_src", "ip_dst", "protocolo", "sport", "dport", "longitud"
        )
        encabezados = {
            "numero": ("#", 55),
            "tiempo": ("Tiempo", 95),
            "mac_src": ("MAC Origen", 130),
            "mac_dst": ("MAC Destino", 130),
            "ip_src": ("IP Origen", 120),
            "ip_dst": ("IP Destino", 120),
            "protocolo": ("Proto", 70),
            "sport": ("P. Orig", 68),
            "dport": ("P. Dest", 68),
            "longitud": ("Bytes", 68),
        }

        self.tabla = ttk.Treeview(
            cont_tabla,
            columns=columnas,
            show="headings",
            selectmode="browse",
            style="Dark.Treeview",
        )
        for col, (titulo, ancho) in encabezados.items():
            self.tabla.heading(col, text=titulo)
            self.tabla.column(col, width=ancho, anchor=tk.CENTER)

        for proto, (bg_tag, fg_tag) in PROTOCOL_TAGS.items():
            self.tabla.tag_configure(proto, background=bg_tag, foreground=fg_tag)

        scroll_y = ttk.Scrollbar(cont_tabla, orient=tk.VERTICAL, command=self.tabla.yview, style="Dark.Vertical.TScrollbar")
        scroll_x = ttk.Scrollbar(cont_tabla, orient=tk.HORIZONTAL, command=self.tabla.xview, style="Dark.Horizontal.TScrollbar")
        self.tabla.configure(yscrollcommand=scroll_y.set, xscrollcommand=scroll_x.set)

        self.tabla.grid(row=0, column=0, sticky="nsew")
        scroll_y.grid(row=0, column=1, sticky="ns")
        scroll_x.grid(row=1, column=0, sticky="ew")
        cont_tabla.rowconfigure(0, weight=1)
        cont_tabla.columnconfigure(0, weight=1)

        self.tabla.bind("<<TreeviewSelect>>", self._mostrar_paquete_seleccionado)

        paned_h = tk.PanedWindow(
            paned_v,
            orient=tk.HORIZONTAL,
            bg=COLORS["bg_root"],
            sashwidth=6,
            sashrelief=tk.FLAT,
            bd=0,
        )
        paned_v.add(paned_h, minsize=200)

        card_detalles = self._crear_tarjeta(paned_h, "INSPECTOR DE CAPAS (ETHERNET / IP / TRANSPORTE / APP)")
        paned_h.add(card_detalles, minsize=350, width=510)

        self.txt_detalles = self._crear_visor_texto(card_detalles)
        self.txt_detalles.tag_configure("seccion", foreground=COLORS["accent"], font=("Consolas", 10, "bold"))

        card_payload = self._crear_tarjeta(paned_h, "CARGA ÚTIL (HEXADECIMAL / ASCII)")
        paned_h.add(card_payload, minsize=350)

        self.txt_payload = self._crear_visor_texto(card_payload)

    def _construir_sidebar(self, parent: tk.Frame):
        """
        Llena la barra lateral izquierda con todos los controles que usa el operador:
        el selector de tarjeta de red, el campo de filtro BPF junto con sus botones rápidos,
        los botones para iniciar, detener, limpiar y guardar PCAP, la casilla de auto-scroll
        y el cuadro de estadísticas en vivo por protocolo.
        """
        pad = {"padx": 14}

        self._titulo_seccion(parent, "INTERFAZ DE RED")
        self.combo_interfaz = ttk.Combobox(
            parent,
            values=list(self.mapa_interfaces.keys()),
            state="readonly",
            style="Dark.TCombobox",
            font=("Segoe UI", 9),
        )
        if self.interfaces:
            self.combo_interfaz.current(0)
        self.combo_interfaz.pack(fill=tk.X, pady=(4, 14), **pad)

        self._titulo_seccion(parent, "FILTRO BPF (CAPTURA)")
        self.entry_bpf = tk.Entry(
            parent,
            bg=COLORS["bg_input"],
            fg=COLORS["text"],
            insertbackground=COLORS["accent"],
            relief=tk.FLAT,
            highlightthickness=1,
            highlightbackground=COLORS["border"],
            highlightcolor=COLORS["accent"],
            font=("Consolas", 10),
        )
        self.entry_bpf.pack(fill=tk.X, ipady=6, pady=(4, 8), **pad)

        grid_filtros = tk.Frame(parent, bg=COLORS["bg_panel"])
        grid_filtros.pack(fill=tk.X, pady=(0, 14), **pad)
        for i, (etiqueta, expresion) in enumerate(FILTROS_RAPIDOS):
            btn = tk.Button(
                grid_filtros,
                text=etiqueta,
                command=lambda exp=expresion: self._aplicar_filtro_rapido(exp),
                bg=COLORS["bg_card"],
                fg=COLORS["text"],
                activebackground=COLORS["accent"],
                activeforeground="#0b1120",
                relief=tk.FLAT,
                font=("Segoe UI", 8, "bold"),
                cursor="hand2",
                pady=4,
            )
            btn.grid(row=i // 3, column=i % 3, sticky="ew", padx=2, pady=2)
        for col in range(3):
            grid_filtros.columnconfigure(col, weight=1)

        self._titulo_seccion(parent, "CONTROL DE CAPTURA")

        self.btn_iniciar = tk.Button(
            parent,
            text="▶  Iniciar captura",
            command=self.iniciar_captura,
            bg=COLORS["green"],
            fg="#ffffff",
            activebackground=COLORS["green_hover"],
            activeforeground="#ffffff",
            relief=tk.FLAT,
            font=("Segoe UI", 10, "bold"),
            cursor="hand2",
            pady=8,
        )
        self.btn_iniciar.pack(fill=tk.X, pady=(6, 6), **pad)

        self.btn_detener = tk.Button(
            parent,
            text="■  Detener captura",
            command=self.detener_captura,
            bg=COLORS["bg_card"],
            fg=COLORS["text_muted"],
            activebackground=COLORS["red_hover"],
            activeforeground="#ffffff",
            relief=tk.FLAT,
            font=("Segoe UI", 10, "bold"),
            state=tk.DISABLED,
            pady=8,
        )
        self.btn_detener.pack(fill=tk.X, pady=(0, 8), **pad)

        fila_acciones = tk.Frame(parent, bg=COLORS["bg_panel"])
        fila_acciones.pack(fill=tk.X, pady=(0, 10), **pad)

        self.btn_limpiar = tk.Button(
            fila_acciones,
            text="Limpiar",
            command=self.limpiar_tabla,
            bg=COLORS["btn"],
            fg=COLORS["text"],
            activebackground=COLORS["btn_hover"],
            activeforeground=COLORS["text"],
            relief=tk.FLAT,
            font=("Segoe UI", 9, "bold"),
            cursor="hand2",
            pady=6,
        )
        self.btn_limpiar.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 4))

        self.btn_guardar = tk.Button(
            fila_acciones,
            text="Guardar PCAP",
            command=self.guardar_pcap,
            bg="#0284c7",
            fg="#ffffff",
            activebackground="#0369a1",
            activeforeground="#ffffff",
            relief=tk.FLAT,
            font=("Segoe UI", 9, "bold"),
            cursor="hand2",
            pady=6,
        )
        self.btn_guardar.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(4, 0))

        chk_scroll = tk.Checkbutton(
            parent,
            text="Auto-scroll en la tabla",
            variable=self.auto_scroll,
            bg=COLORS["bg_panel"],
            fg=COLORS["text_muted"],
            selectcolor=COLORS["bg_input"],
            activebackground=COLORS["bg_panel"],
            activeforeground=COLORS["text"],
            font=("Segoe UI", 9),
        )
        chk_scroll.pack(anchor=tk.W, pady=(0, 14), **pad)

        tk.Frame(parent, bg=COLORS["border"], height=1).pack(fill=tk.X, padx=14, pady=(0, 12))
        self._titulo_seccion(parent, "RESUMEN POR PROTOCOLO")

        card_stats = tk.Frame(parent, bg=COLORS["bg_input"], padx=10, pady=8)
        card_stats.pack(fill=tk.X, pady=(6, 10), **pad)

        self.labels_stats = {}
        for proto in ("TCP", "UDP", "ICMP", "DNS", "HTTP", "HTTPS", "Otro"):
            fila = tk.Frame(card_stats, bg=COLORS["bg_input"])
            fila.pack(fill=tk.X, pady=2)

            _, fg_color = PROTOCOL_TAGS[proto]
            tk.Label(
                fila,
                text=f"● {proto}",
                bg=COLORS["bg_input"],
                fg=fg_color,
                font=("Consolas", 9, "bold"),
            ).pack(side=tk.LEFT)

            lbl_val = tk.Label(
                fila,
                text="0",
                bg=COLORS["bg_input"],
                fg=COLORS["text"],
                font=("Consolas", 9),
            )
            lbl_val.pack(side=tk.RIGHT)
            self.labels_stats[proto] = lbl_val

    def _titulo_seccion(self, parent: tk.Frame, texto: str):
        """
        Es un apoyo pequeño para colocar etiquetas de subtítulo con el mismo estilo
        en cada bloque de la barra lateral sin repetir código.
        """
        tk.Label(
            parent,
            text=texto,
            bg=COLORS["bg_panel"],
            fg=COLORS["text_muted"],
            font=("Segoe UI", 8, "bold"),
        ).pack(anchor=tk.W, padx=14, pady=(8, 0))

    def _crear_tarjeta(self, parent, titulo: str) -> tk.Frame:
        """
        Crea un contenedor visual con borde y título superior para encerrar cada sección
        principal del área de trabajo (la tabla, el inspector de capas y el panel de carga útil).
        """
        card = tk.Frame(
            parent,
            bg=COLORS["bg_panel"],
            highlightthickness=1,
            highlightbackground=COLORS["border"],
        )
        tk.Label(
            card,
            text=titulo,
            bg=COLORS["bg_panel"],
            fg=COLORS["text_muted"],
            font=("Segoe UI", 8, "bold"),
            anchor=tk.W,
        ).pack(fill=tk.X, padx=10, pady=(7, 5))
        return card

    def _crear_visor_texto(self, card: tk.Frame) -> tk.Text:
        """
        Construye un área de texto de solo lectura con barras de desplazamiento vertical y
        horizontal, usada tanto para mostrar las capas del paquete como su volcado en
        hexadecimal y ASCII.
        """
        cont = tk.Frame(card, bg=COLORS["bg_input"])
        cont.pack(fill=tk.BOTH, expand=True, padx=8, pady=(0, 8))

        txt = tk.Text(
            cont,
            wrap=tk.NONE,
            bg=COLORS["bg_input"],
            fg=COLORS["text"],
            insertbackground=COLORS["accent"],
            selectbackground="#2563eb",
            relief=tk.FLAT,
            font=("Consolas", 10),
            state=tk.DISABLED,
            padx=8,
            pady=6,
        )
        sy = ttk.Scrollbar(cont, orient=tk.VERTICAL, command=txt.yview, style="Dark.Vertical.TScrollbar")
        sx = ttk.Scrollbar(cont, orient=tk.HORIZONTAL, command=txt.xview, style="Dark.Horizontal.TScrollbar")
        txt.configure(yscrollcommand=sy.set, xscrollcommand=sx.set)

        txt.grid(row=0, column=0, sticky="nsew")
        sy.grid(row=0, column=1, sticky="ns")
        sx.grid(row=1, column=0, sticky="ew")
        cont.rowconfigure(0, weight=1)
        cont.columnconfigure(0, weight=1)
        return txt

    def _aplicar_filtro_rapido(self, expresion: str):
        """
        Coloca automáticamente en la caja de texto la expresión BPF del botón rápido que
        presionó el usuario, siempre y cuando no haya una captura corriendo en ese momento.
        """
        if self.capturador.capturando:
            return
        self.entry_bpf.delete(0, tk.END)
        self.entry_bpf.insert(0, expresion)

    def iniciar_captura(self):
        """
        Toma la interfaz seleccionada y el filtro BPF escrito por el usuario para arrancar
        el capturador. Si hay algún problema de permisos o sintaxis en el filtro muestra una
        ventana de error; si todo sale bien, bloquea los controles de configuración y cambia
        el indicador de estado a capturando.
        """
        etiqueta_iface = self.combo_interfaz.get()
        if not etiqueta_iface:
            messagebox.showwarning("Sin interfaz", "Selecciona una interfaz de red antes de iniciar.")
            return

        id_interfaz = self.mapa_interfaces[etiqueta_iface]
        filtro_bpf = self.entry_bpf.get().strip()

        try:
            self.capturador.iniciar(id_interfaz, filtro_bpf)
        except PermissionError as e:
            messagebox.showerror("Error de permisos", str(e))
            return
        except ValueError as e:
            messagebox.showerror("Error en filtro BPF o interfaz", str(e))
            return

        self.btn_iniciar.config(state=tk.DISABLED, bg=COLORS["bg_card"], fg=COLORS["text_muted"], cursor="arrow")
        self.btn_detener.config(state=tk.NORMAL, bg=COLORS["red"], fg="#ffffff", cursor="hand2")
        self.combo_interfaz.config(state=tk.DISABLED)
        self.entry_bpf.config(state=tk.DISABLED)

        etiqueta_filtro = f" ({filtro_bpf})" if filtro_bpf else ""
        self.lbl_estado.config(text=f" ● CAPTURANDO{etiqueta_filtro} ", bg="#064e3b", fg="#6ee7b7")

    def detener_captura(self):
        """
        Detiene el capturador en segundo plano, vuelve a habilitar el selector de interfaz
        y el campo de filtro BPF, y regresa el indicador visual al estado detenido.
        """
        self.capturador.detener()
        self.btn_iniciar.config(state=tk.NORMAL, bg=COLORS["green"], fg="#ffffff", cursor="hand2")
        self.btn_detener.config(state=tk.DISABLED, bg=COLORS["bg_card"], fg=COLORS["text_muted"], cursor="arrow")
        self.combo_interfaz.config(state="readonly")
        self.entry_bpf.config(state=tk.NORMAL)
        self.lbl_estado.config(text=" ● DETENIDO ", bg="#3f1d24", fg="#fca5a5")

    def limpiar_tabla(self):
        """
        Borra todas las filas visibles de la tabla, vacía el búfer de paquetes guardados,
        reinicia a cero los contadores globales y por protocolo, y limpia los paneles
        inferiores de inspección.
        """
        for item in self.tabla.get_children():
            self.tabla.delete(item)
        self.buffer_paquetes.clear()
        self.indice_por_item.clear()
        self.contador_total = 0
        for proto in self.contadores_proto:
            self.contadores_proto[proto] = 0
            self.labels_stats[proto].config(text="0")

        self.lbl_contador.config(text=f"Capturados: 0   •   En vista: 0 / {MAX_PAQUETES_MEMORIA}")
        self._escribir_detalles("")
        self._escribir_payload("")

    def guardar_pcap(self):
        """
        Abre el explorador de archivos para que el usuario elija dónde guardar la captura
        actual y exporta todos los paquetes almacenados en el búfer a un archivo .pcap
        compatible con Wireshark.
        """
        if not self.buffer_paquetes:
            messagebox.showinfo("Sin datos", "No hay paquetes capturados para guardar.")
            return

        ruta = filedialog.asksaveasfilename(
            title="Guardar captura en formato PCAP",
            defaultextension=".pcap",
            filetypes=[("Archivos PCAP", "*.pcap"), ("Todos los archivos", "*.*")],
        )
        if not ruta:
            return

        try:
            paquetes_scapy = [info["raw_packet"] for info in self.buffer_paquetes]
            self.capturador.guardar_pcap(ruta, paquetes_scapy)
            messagebox.showinfo("Guardado exitoso", f"Se guardaron {len(paquetes_scapy)} paquetes en:\n{ruta}")
        except Exception as e:
            messagebox.showerror("Error al guardar", f"No se pudo guardar el archivo PCAP:\n{e}")

    def _procesar_cola(self):
        """
        Se ejecuta cada 100 milisegundos desde el hilo principal de Tkinter para sacar paquetes
        de la cola en pequeños lotes (máximo 50 por vuelta) sin congelar la interfaz. Analiza
        cada paquete, lo agrega a la tabla con su color correspondiente, elimina la fila más
        vieja si se alcanza el límite de memoria y actualiza los contadores y el auto-scroll.
        """
        procesados = 0
        ultimo_item = None

        while procesados < 50:
            try:
                paquete = self.cola_paquetes.get_nowait()
            except queue.Empty:
                break

            self.contador_total += 1
            info = analizar_paquete(paquete, self.contador_total)
            proto_clave = info["protocolo"] if info["protocolo"] in PROTOCOL_TAGS else "Otro"
            self.contadores_proto[proto_clave] += 1

            if len(self.buffer_paquetes) == MAX_PAQUETES_MEMORIA:
                hijos = self.tabla.get_children()
                if hijos:
                    item_viejo = hijos[0]
                    self.tabla.delete(item_viejo)
                    self.indice_por_item.pop(item_viejo, None)

            self.buffer_paquetes.append(info)
            ultimo_item = self.tabla.insert(
                "",
                tk.END,
                values=(
                    info["numero"],
                    info["tiempo"],
                    info["mac_src"],
                    info["mac_dst"],
                    info["ip_src"],
                    info["ip_dst"],
                    info["protocolo"],
                    info["sport"],
                    info["dport"],
                    info["longitud"],
                ),
                tags=(proto_clave,),
            )
            self.indice_por_item[ultimo_item] = info
            procesados += 1

        if procesados > 0:
            self.lbl_contador.config(
                text=f"Capturados: {self.contador_total}   •   En vista: {len(self.buffer_paquetes)} / {MAX_PAQUETES_MEMORIA}"
            )
            for proto, cantidad in self.contadores_proto.items():
                self.labels_stats[proto].config(text=str(cantidad))
            if self.auto_scroll.get() and ultimo_item:
                self.tabla.see(ultimo_item)

        self.root.after(100, self._procesar_cola)

    def _mostrar_paquete_seleccionado(self, _event=None):
        """
        Responde cuando el usuario hace clic en una fila de la tabla: busca la información
        completa de ese paquete y la envía a los paneles inferiores de capas y carga útil.
        """
        seleccion = self.tabla.selection()
        if not seleccion:
            return
        info = self.indice_por_item.get(seleccion[0])
        if not info:
            return
        self._escribir_detalles(info["detalles"])
        self._escribir_payload(info["payload"])

    def _escribir_detalles(self, contenido: str):
        """
        Actualiza el panel del inspector de capas reemplazando el texto anterior y resaltando
        en color azul los encabezados de cada capa para que sean más fáciles de ubicar.
        """
        self.txt_detalles.config(state=tk.NORMAL)
        self.txt_detalles.delete("1.0", tk.END)
        for linea in contenido.splitlines():
            if linea.startswith("==="):
                self.txt_detalles.insert(tk.END, linea + "\n", "seccion")
            else:
                self.txt_detalles.insert(tk.END, linea + "\n")
        self.txt_detalles.config(state=tk.DISABLED)

    def _escribir_payload(self, contenido: str):
        """
        Reemplaza el contenido del panel de carga útil con el volcado hexadecimal y ASCII
        del paquete seleccionado, manteniéndolo en modo solo lectura.
        """
        self.txt_payload.config(state=tk.NORMAL)
        self.txt_payload.delete("1.0", tk.END)
        self.txt_payload.insert(tk.END, contenido)
        self.txt_payload.config(state=tk.DISABLED)

    def _al_cerrar(self):
        """
        Garantiza que, al cerrar la ventana con la X, primero se detenga limpiamente la
        captura en segundo plano antes de destruir la aplicación.
        """
        self.detener_captura()
        self.root.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    app = SnifferApp(root)
    root.mainloop()