from pathlib import Path
import time
import psutil

for i in range(1, 4):
    cpu = psutil.cpu_percent(interval=1)
    ram = psutil.virtual_memory().percent
    disk = psutil.disk_usage(str(Path.home().anchor)).percent
    text = f"Lab 6 | Sample {i} | CPU: {cpu:.1f}% | RAM: {ram:.1f}% | Disk: {disk:.1f}%"
    print("Local |", text, flush=True)
    if i < 3:
        time.sleep(10)
