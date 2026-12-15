import asyncio
from getpass import getpass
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
    try:
        await bot.send_message(chat_id=chat_id, text="Lab 6 | Tin nhan thu nghiem")
        print("Sent test message successfully.")
    except TelegramError as err:
        print("[LOI]", type(err).__name__)


if __name__ == "__main__":
    asyncio.run(main())
