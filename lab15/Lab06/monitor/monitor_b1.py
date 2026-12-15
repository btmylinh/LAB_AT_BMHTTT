import psutil

print(f"CPU: {psutil.cpu_percent(interval=1):.1f}%")
print(f"RAM: {psutil.virtual_memory().percent:.1f}%")
