"""Phase 1: Telegram bot. Receives a message, replies with what it found.
Later phases plug their scores in here."""
import logging
import os

from dotenv import load_dotenv
from telegram import Update
from telegram.ext import Application, CommandHandler, ContextTypes, MessageHandler, filters

from scamcheck.extractor import extract

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("scamcheck")


def format_reply(text: str) -> str:
    e = extract(text)
    lines = [f"Language: {e.language}"]
    lines.append("Links: " + (", ".join(e.urls) if e.urls else "none"))
    lines.append("Phones: " + (", ".join(e.phones) if e.phones else "none"))
    lines.append("Brands: " + (", ".join(e.brands) if e.brands else "none"))
    lines.append("\n(Scoring comes in the next phases.)")
    return "\n".join(lines)


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text("Send or forward me a suspicious message. I will check it.")


async def on_message(update: Update, context: ContextTypes.DEFAULT_TYPE):
    text = update.message.text or update.message.caption or ""
    if not text.strip():
        await update.message.reply_text("Send text please.")
        return
    await update.message.reply_text(format_reply(text), disable_web_page_preview=True)


def main():
    load_dotenv()
    token = os.getenv("TELEGRAM_BOT_TOKEN")
    if not token:
        raise SystemExit("Set TELEGRAM_BOT_TOKEN in .env first.")
    app = Application.builder().token(token).build()
    app.add_handler(CommandHandler("start", start))
    app.add_handler(MessageHandler((filters.TEXT | filters.CAPTION) & ~filters.COMMAND, on_message))
    log.info("Bot running. Ctrl+C to stop.")
    app.run_polling()


if __name__ == "__main__":
    main()
