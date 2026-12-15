import asyncio
from getpass import getpass
import psutil
from telegram import Bot
from telegram.error import TelegramError


async def main():
    token = getpass("Bot token (hidden): ").strip()
    raw_id = input("Chat ID: ").strip()
    try:
        chat_id = int(raw_id)
    except ValueError:
        print("Chat ID phai la so.")
        return

    bot = Bot(token=token)
    for i in range(1, 4):
        cpu = psutil.cpu_percent(interval=1)
        ram = psutil.virtual_memory().percent
        text = f"Lab 6 | Sample {i}\nCPU: {cpu:.1f}%\nRAM: {ram:.1f}%"
        try:
            await bot.send_message(chat_id=chat_id, text=text)
            print(f"Sent | Sample {i} | CPU: {cpu:.1f}% | RAM: {ram:.1f}%", flush=True)
        except TelegramError as err:
            print("[LOI]", type(err).__name__)
            break
        if i < 3:
            await asyncio.sleep(60)


if __name__ == "__main__":
    asyncio.run(main())
