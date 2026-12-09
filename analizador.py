from datetime import datetime
from scapy.all import Ether, IP, TCP, UDP, ICMP, DNS, DNSQR, DNSRR, Raw

# Lista de palabras con las que suelen empezar las peticiones o respuestas HTTP.
# Sirve para reconocer tráfico web que viaja sin cifrar.
METODOS_HTTP = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ", b"HTTP/")


def formatear_hex_ascii(datos: bytes, bytes_por_linea: int = 16) -> str:
    """
    Esta función se encarga de traducir los datos binarios de un paquete a un formato
    visual fácil de leer, muy parecido al de Wireshark. Organiza los bytes en renglones
    mostrando su posición, su valor en hexadecimal a la izquierda y su equivalente en
    texto normal (ASCII) a la derecha, reemplazando con puntos los caracteres que no
    se pueden imprimir. Si el paquete no trae datos, simplemente devuelve un aviso.
    """
    if not datos:
        return "Sin datos binarios disponibles."

    lineas = []
    for offset in range(0, len(datos), bytes_por_linea):
        bloque = datos[offset:offset + bytes_por_linea]
        hex_part = " ".join(f"{b:02x}" for b in bloque)
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in bloque)
        lineas.append(f"{offset:04x}   {hex_part:<{bytes_por_linea * 3}}  |{ascii_part}|")

    return "\n".join(lineas)


def analizar_paquete(paquete, numero: int) -> dict:
    """
    Esta función es la que inspecciona cada paquete capturado para sacar toda la
    información útil que necesita la interfaz. Revisa qué capas trae el paquete:
    direcciones MAC en Ethernet, direcciones IP y TTL en IPv4, puertos o códigos en
    TCP, UDP e ICMP, y si es posible identifica servicios de aplicación como DNS
    (dominios consultados), HTTP sin cifrar (cabeceras) o HTTPS (marcándolo como
    cifrado sin intentar leerlo). También prepara la carga útil en hexadecimal y ASCII
    usando formatear_hex_ascii, y regresa todo acomodado en un diccionario junto con
    el paquete original para poder guardarlo después en un archivo PCAP.
    """
    tiempo = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    longitud = len(paquete)

    mac_src = mac_dst = "N/A"
    ip_src = ip_dst = "N/A"
    sport = dport = "-"
    protocolo = "Otro"
    detalles = []

    if paquete.haslayer(Ether):
        eth = paquete[Ether]
        mac_src = eth.src
        mac_dst = eth.dst
        detalles.append("=== [CAPA 2 - TRAMA ETHERNET] ===")
        detalles.append(f"  MAC Origen     : {eth.src}")
        detalles.append(f"  MAC Destino    : {eth.dst}")
        detalles.append(f"  EtherType      : {hex(eth.type)}")

    if paquete.haslayer(IP):
        ip = paquete[IP]
        ip_src = ip.src
        ip_dst = ip.dst
        detalles.append("\n=== [CAPA 3 - ENCABEZADO IPv4] ===")
        detalles.append(f"  IP Origen      : {ip.src}")
        detalles.append(f"  IP Destino     : {ip.dst}")
        detalles.append(f"  TTL            : {ip.ttl}")
        detalles.append(f"  Longitud Total : {ip.len} bytes")
        detalles.append(f"  Protocolo ID   : {ip.proto}")
        detalles.append(f"  ID / Banderas  : {ip.id} / {ip.flags}")

        detalles.append("\n=== [CAPA 4 - TRANSPORTE / CONTROL] ===")
        if paquete.haslayer(TCP):
            tcp = paquete[TCP]
            protocolo = "TCP"
            sport = str(tcp.sport)
            dport = str(tcp.dport)
            detalles.append("  Protocolo      : TCP")
            detalles.append(f"  Puerto Origen  : {tcp.sport}")
            detalles.append(f"  Puerto Destino : {tcp.dport}")
            detalles.append(f"  Secuencia (Seq): {tcp.seq}")
            detalles.append(f"  Acuse (Ack)    : {tcp.ack}")
            detalles.append(f"  Banderas       : {tcp.flags}")
            detalles.append(f"  Ventana        : {tcp.window}")

        elif paquete.haslayer(UDP):
            udp = paquete[UDP]
            protocolo = "UDP"
            sport = str(udp.sport)
            dport = str(udp.dport)
            detalles.append("  Protocolo      : UDP")
            detalles.append(f"  Puerto Origen  : {udp.sport}")
            detalles.append(f"  Puerto Destino : {udp.dport}")
            detalles.append(f"  Longitud UDP   : {udp.len} bytes")

        elif paquete.haslayer(ICMP):
            icmp = paquete[ICMP]
            protocolo = "ICMP"
            detalles.append("  Protocolo      : ICMP")
            detalles.append(f"  Tipo           : {icmp.type}")
            detalles.append(f"  Código         : {icmp.code}")
            if hasattr(icmp, "id"):
                detalles.append(f"  ID / Seq       : {icmp.id} / {getattr(icmp, 'seq', '-')}")
        else:
            protocolo = f"IP({ip.proto})"
            detalles.append(f"  Protocolo      : Otro (ID: {ip.proto})")

    if paquete.haslayer(DNS):
        dns = paquete[DNS]
        protocolo = "DNS"
        tipo_dns = "Respuesta" if dns.qr == 1 else "Consulta"
        detalles.append("\n=== [CAPA DE APLICACIÓN - DNS] ===")
        detalles.append(f"  Tipo           : {tipo_dns} (ID: {dns.id})")
        if paquete.haslayer(DNSQR) and dns.qd is not None:
            dominio = dns.qd.qname.decode(errors="ignore").rstrip(".")
            detalles.append(f"  Dominio        : {dominio}")
        if dns.qr == 1 and dns.ancount > 0:
            detalles.append("  Respuestas     :")
            for i in range(dns.ancount):
                try:
                    rr = dns.an[i]
                    if isinstance(rr, DNSRR):
                        nombre = rr.rrname.decode(errors="ignore").rstrip(".")
                        detalles.append(f"    - {nombre} -> {rr.rdata}")
                except Exception:
                    break

    elif paquete.haslayer(TCP):
        tcp = paquete[TCP]
        es_puerto_https = tcp.sport == 443 or tcp.dport == 443
        es_puerto_http = tcp.sport == 80 or tcp.dport == 80

        if es_puerto_https:
            protocolo = "HTTPS"
            detalles.append("\n=== [CAPA DE APLICACIÓN - HTTPS / TLS] ===")
            detalles.append("  Estado         : Tráfico cifrado (TLS/SSL sobre puerto 443).")
            detalles.append("  Nota           : No se intenta descifrar el contenido.")

        elif paquete.haslayer(Raw):
            carga = bytes(paquete[Raw].load)
            if es_puerto_http or carga.startswith(METODOS_HTTP):
                protocolo = "HTTP"
                texto_http = carga.decode("utf-8", errors="replace")
                cabeceras = texto_http.split("\r\n\r\n", 1)[0].splitlines()
                detalles.append("\n=== [CAPA DE APLICACIÓN - HTTP (Sin cifrar)] ===")
                for linea in cabeceras[:10]:
                    detalles.append(f"  {linea}")

    if paquete.haslayer(Raw):
        payload_bytes = bytes(paquete[Raw].load)
        encabezado_payload = f"Carga útil de aplicación ({len(payload_bytes)} bytes):\n\n"
    else:
        payload_bytes = bytes(paquete)
        encabezado_payload = f"Sin capa Raw (mostrando paquete completo: {len(payload_bytes)} bytes):\n\n"

    payload_texto = encabezado_payload + formatear_hex_ascii(payload_bytes)

    return {
        "numero": numero,
        "tiempo": tiempo,
        "mac_src": mac_src,
        "mac_dst": mac_dst,
        "ip_src": ip_src,
        "ip_dst": ip_dst,
        "protocolo": protocolo,
        "sport": sport,
        "dport": dport,
        "longitud": longitud,
        "detalles": "\n".join(detalles) if detalles else "Paquete sin capa Ethernet/IPv4.",
        "payload": payload_texto,
        "raw_packet": paquete,
    }