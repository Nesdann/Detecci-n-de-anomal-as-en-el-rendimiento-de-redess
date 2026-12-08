IDS: Network Anomaly Detection with Isolation Forest
Este proyecto es un Sistema de Detección de Intrusiones (IDS). El sistema captura tráfico en tiempo real mediante un sniffer en C, procesa los datos a través de un modelo de Machine Learning (Isolation Forest) en Python para detectar anomalías y visualiza los resultados en un Dashboard interactivo.

Stack:

Captura: C 

Procesamiento: Python  (Scikit-learn, Pandas, Joblib).

Comunicación: Named Pipes (FIFO) para el paso de datos entre C y Python.

Modelo: Isolation Forest (Detección de anomalías estadística/explicable).

Base de Datos: SQLite para persistencia de alertas.

Dashboard: FastAPI (Backend) + HTML/JS (Frontend).



El flujo de datos se divide en cuatro etapas críticas:

1- El sniffer en C captura paquetes y extrae características como (PPS, BPS, BPP, Flags, etc.).

2- Los datos se inyectan en un Pipe (ids_pipe) en formato CSV.

3- El motor en Python lee el pipe y aplica un escalado de datos (StandardScaler) antes de la inferencia con el modelo.

4- Al detectar una anomalía, el sistema calcula la desviación de cada característica para informar la razón técnica del baneo (ej: Flood de paquetes o Escaneo de puertos).

## Requisitos en Linux

- Linux (las instrucciones actuales usan la interfaz `enp5s0`)
- Permisos de administrador para instalar paquetes y capturar tráfico
- `gcc`, `libpcap-dev`, Python 3 y Node.js/npm

Instalación de dependencias de captura:

```bash
sudo apt update
sudo apt install -y build-essential libpcap-dev python3 python3-pip python3-venv nodejs npm
```

Identificá la interfaz activa:

```bash
ip -br address
```

La interfaz usada por `capture/sniff.c` es `enp5s0`. Si tu máquina usa otro nombre (por ejemplo `eth0`, `wlan0` o `wlp...`), cambiá `pcap_open_live("enp5s0", ...)` en ese archivo.

## Compilar y probar la parte de captura

Desde la raíz del proyecto:

```bash
cd capture
gcc -Wall -Wextra -O2 sniff.c features.c flow_table.c time_utils.c -lpcap -lm -o sniffer
```

El ejecutable generado queda como `capture/sniffer`.

Antes de ejecutar el sniffer, comprobá que el modelo y el motor Python estén disponibles. El motor debe crear o abrir `ids_pipe` antes de que C intente escribir en él.

Ejecutá el motor Python desde su carpeta:

```bash
cd ../iforestmodel
./venv/bin/python main.py
```

En otra terminal, iniciá la captura con permisos:

```bash
cd /ruta/al/proyecto/capture
sudo ./sniffer
```

Deberías ver mensajes como `Sentinel Sniffer activo en enp5s0...` y `Conexión inicial exitosa`. Para detenerla, presioná `Ctrl+C`.

### Pruebas unitarias de C

Las pruebas no requieren tráfico real ni permisos de administrador. Validan tiempos, actualización de flujos, normalización bidireccional, stress de tabla, expiraciones y extracción CSV:

```bash
cd capture
make test
```

El resultado esperado termina con:

```text
capture: 8 tests passed
```

Las pruebas cubren diferencias de tiempo, cálculo de IAT, acumulación de bytes/paquetes, normalización de flujos, 5000 flujos simultáneos, timeout activo, timeout por inactividad y valores conocidos en el CSV de características. Una ampliación futura es integrar capturas `.pcap` conocidas y ejecutar `on_packet()` sobre paquetes controlados.

> Nota: el sniffer escribe `train_normal.csv` en el directorio desde el que se ejecuta y usa el archivo FIFO `../ids_pipe` relativo a `capture/`.

## Levantar todo el sistema

Abrí tres terminales desde la raíz del proyecto.

### 1. Motor IDS y API

Si todavía no existe el entorno virtual:

```bash
cd iforestmodel
python3 -m venv venv
./venv/bin/pip install fastapi uvicorn pandas numpy scikit-learn joblib
./venv/bin/python main.py
```

Si el entorno ya existe, ejecutá directamente:

```bash
cd iforestmodel
./venv/bin/python main.py
```

La API queda disponible en `http://localhost:8000`; la interfaz HTML básica también se sirve desde esa dirección.

### 2. Captura de red

```bash
cd capture
sudo ./sniffer
```

Si modificás el código C después de compilarlo, repetí el comando `gcc` de la sección anterior.

### 3. Dashboard React

```bash
cd dashboard/soc-dashboard
npm install
npm run dev
```

Vite mostrará una URL local, normalmente `http://localhost:5173`.

## Prueba rápida sin tráfico real

Con el motor Python ya ejecutándose, desde otra terminal podés enviar registros de ejemplo:

```bash
cd iforestmodel
./venv/bin/python test_ids.py
```

El script abre `ids_pipe` y envía flujos normales y anómalos de prueba.

## Rutas útiles

- API de estado: `http://localhost:8000/status`
- Alertas: `http://localhost:8000/alerts`
- Historial SQLite: `http://localhost:8000/historial`
- Lista de bloqueados: `http://localhost:8000/ban_list`
- Dashboard React: `http://localhost:5173`

## Solución de problemas

- **`pcap.h: No such file or directory`**: instalá `libpcap-dev`.
- **`Operation not permitted`**: ejecutá el sniffer con `sudo` o concedé al usuario permisos equivalentes de captura.
- **`No such device`**: revisá el nombre real de la interfaz con `ip -br address` y actualizalo en `capture/sniff.c`.
- **El sniffer se bloquea al abrir el pipe**: iniciá primero `iforestmodel/main.py`, que abre `ids_pipe` como lector.
- **Errores cargando `scaler.pkl` o el modelo**: ejecutá `main.py` desde `iforestmodel/`; varios archivos usan rutas relativas.
- **El motor no encuentra el modelo**: comprobá que existan `iforest_model.joblib` y `scaler.pkl` dentro de `iforestmodel/`.
- **El dashboard no obtiene alertas**: la API debe estar en `localhost:8000` y el motor debe estar en ejecución.
- **`ModuleNotFoundError: No module named uvicorn`**: inicializá pip dentro del entorno virtual con `./venv/bin/python -m ensurepip --upgrade` y luego instalá las dependencias.
- **`Permission denied: ../ids_pipe`**: el FIFO fue creado por otro usuario o con permisos restringidos. Mientras el motor esté detenido, recrealo con permisos abiertos:

  ```bash
  cd /ruta/al/proyecto
  rm -f ids_pipe
  mkfifo -m 666 ids_pipe
  ```

  Si aparece `Permission denied` al recrearlo, usá `sudo rm -f ids_pipe` y después `mkfifo -m 666 ids_pipe`.

- **El dashboard React no muestra datos**: el backend expone las alertas en `/alerts` y también en `/api/alerts`. En el dashboard actual ambos nombres ya son compatibles.

## Nota de seguridad

La captura de paquetes y el modo `block` requieren permisos elevados. Usá el proyecto únicamente en redes autorizadas y antes de activar acciones de bloqueo en una instalación real.
