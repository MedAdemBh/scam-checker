"""Telegram bot. Receives a message, replies with the verdict, score and reasons."""
import asyncio
import logging
import os

from dotenv import load_dotenv
from telegram import Update
from telegram.ext import Application, CommandHandler, ContextTypes, MessageHandler, filters

from scamcheck.checker import check

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("scamcheck")


HEADERS = {"scam": "🚨 SCAM", "suspicious": "⚠️ Suspicious", "ok": "✅ Looks OK"}


def format_reply(text: str) -> str:
    r = check(text)
    lines = [f"{HEADERS[r.verdict]} ({r.score}/100)"]
    lines += [f"- {reason}" for reason in r.reasons]
    if r.verdict != "ok":
        lines.append("\nDo not click the link or send any code.")
    return "\n".join(lines)


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text("Send or forward me a suspicious message. I will check it.")


async def on_message(update: Update, context: ContextTypes.DEFAULT_TYPE):
    text = update.message.text or update.message.caption or ""
    if not text.strip():
        await update.message.reply_text("Send text please.")
        return
    reply = await asyncio.to_thread(format_reply, text)  # WHOIS is slow, don't block the bot
    await update.message.reply_text(reply, disable_web_page_preview=True)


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
