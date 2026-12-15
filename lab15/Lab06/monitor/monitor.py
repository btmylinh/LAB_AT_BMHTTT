import logging
from pathlib import Path
import time
import psutil

LOG = Path(__file__).resolve().parent / "system_monitor.log"
logging.basicConfig(
    filename=str(LOG),
    filemode="w",
    level=logging.INFO,
    format="%(asctime)s | %(message)s",
)


def log_sample(index):
    cpu = psutil.cpu_percent(interval=1)
    mem = psutil.virtual_memory().percent
    disk = psutil.disk_usage(str(Path.home().anchor)).percent
    net = psutil.net_io_counters()
    header = (
        f"Sample {index} | CPU: {cpu:.1f}% | Memory: {mem:.1f}% | "
        f"Disk: {disk:.1f}% | Net sent={net.bytes_sent} recv={net.bytes_recv}"
    )
    logging.info(header)
    print(header, flush=True)

    procs = []
    for p in psutil.process_iter(["pid", "name", "memory_percent"]):
        try:
            procs.append((p.info["memory_percent"] or 0.0, p.info["pid"], p.info["name"]))
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    procs.sort(reverse=True)
    for mem_p, pid, name in procs[:5]:
        logging.info(f"  PID={pid} | Name={name} | Mem={mem_p:.2f}%")


if __name__ == "__main__":
    for i in range(1, 4):
        log_sample(i)
        if i < 3:
            time.sleep(10)
    print("Saved:", LOG.name)
