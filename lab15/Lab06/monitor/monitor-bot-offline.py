import time
import psutil

for i in range(1, 4):
    cpu = psutil.cpu_percent(interval=1)
    ram = psutil.virtual_memory().percent
    text = f"Lab 6 | Sample {i} | CPU: {cpu:.1f}% | RAM: {ram:.1f}%"
    print("Local |", text, flush=True)
    if i < 3:
        time.sleep(60)
