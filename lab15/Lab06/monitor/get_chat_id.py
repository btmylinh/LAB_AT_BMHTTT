import asyncio
from getpass import getpass
from telegram import Bot
from telegram.error import TelegramError


async def main():
    token = getpass("Bot token (hidden): ").strip()
    if not token:
        print("[LOI] Chua nhap token.")
        return

    bot = Bot(token=token)
    try:
        me = await bot.get_me()
        print("Bot username:", me.username)
        updates = await bot.get_updates(timeout=10)
    except TelegramError as err:
        print("[LOI]", type(err).__name__)
        return

    found = False
    for upd in updates:
        msg = upd.effective_message
        if msg and msg.text and (msg.text.startswith("/start") or msg.text.startswith("/id")):
            chat = upd.effective_chat
            print(f"Type: {chat.type} | Chat ID: {chat.id}")
            found = True
    if not found:
        print("Chua thay /start. Hay gui /start cho bot roi chay lai.")


if __name__ == "__main__":
    asyncio.run(main())
