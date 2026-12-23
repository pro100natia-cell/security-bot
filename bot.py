import asyncio
import base64
import logging
import os
import re
from urllib.parse import urlparse

import aiohttp
from aiogram import Bot, Dispatcher, types
from aiogram.filters import Command, CommandStart
from dotenv import load_dotenv

load_dotenv()

BOT_TOKEN = os.getenv("BOT_TOKEN")
VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
ALLOWED_IDS = {
    int(uid.strip())
    for uid in os.getenv("ALLOWED_USER_IDS", "").split(",")
    if uid.strip().isdigit()
}

logging.basicConfig(level=logging.INFO)
bot = Bot(token=BOT_TOKEN)
dp = Dispatcher()

USER_LANG_PREF: dict[int, bool] = {}

URL_REGEX = re.compile(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+")
PHISHING_KEYWORDS = [
    "tiktok-verify",
    "support-tiktok",
    "login-tiktok",
    "tiktok-security",
    "tiktok-badge",
    "tiktok-appeal",
    "tiktok-copyright",
]

def is_russian(user: types.User | None) -> bool:
    if not user:
        return False
    if user.id in USER_LANG_PREF:
        return USER_LANG_PREF[user.id]
    return bool(user.language_code and user.language_code.startswith("ru"))

def check_local_phishing(url: str, ru: bool) -> str | None:
    parsed = urlparse(url if url.startswith("http") else f"http://{url}")
    domain = parsed.netloc.lower()
    full_lower = url.lower()

    if "tiktok" in domain and not (
        domain == "tiktok.com" or domain.endswith(".tiktok.com")
    ):
        return (
            f"⚠️ Домен `{domain}` маскируется под TikTok, но не является официальным!"
            if ru
            else f"⚠️ Domain `{domain}` impersonates TikTok and is NOT official!"
        )

    for word in PHISHING_KEYWORDS:
        if word in full_lower:
            return (
                f"⚠️ В ссылке найдено подозрительное слово `{word}`, характерное для фишинга!"
                if ru
                else f"⚠️ Suspicious phishing keyword `{word}` detected in the link!"
            )

    return None

async def check_virustotal(url: str, ru: bool) -> dict:
    if not url.startswith("http"):
        url = "https://" + url

    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    headers = {"x-apikey": VT_API_KEY}
    base_api = "https://www." + "virustotal.com" + "/api/v3"

    async with aiohttp.ClientSession() as session:
        async with session.get(
            f"{base_api}/urls/{url_id}", headers=headers
        ) as resp:
            if resp.status == 200:
                data = await resp.json()
                return data["data"]["attributes"]["last_analysis_stats"]

        async with session.post(
            f"{base_api}/urls",
            headers=headers,
            data={"url": url},
        ) as resp:
            if resp.status != 200:
                msg = (
                    f"Не удалось проверить ссылку (код {resp.status}). Возможно, сайт не существует."
                    if ru
                    else f"Failed to scan link (status {resp.status}). The URL might be invalid or unreachable."
                )
                return {"error": msg}
            scan_data = await resp.json()
            analysis_id = scan_data["data"]["id"]

        for _ in range(5):
            await asyncio.sleep(3)
            async with session.get(
                f"{base_api}/analyses/{analysis_id}",
                headers=headers,
            ) as resp:
                if resp.status == 200:
                    res = await resp.json()
                    if res["data"]["attributes"]["status"] == "completed":
                        return res["data"]["attributes"]["stats"]

    timeout_msg = (
        "Проверка заняла слишком много времени. Попробуйте ещё раз через минуту."
        if ru
        else "Scan timed out. Please try again in a minute."
    )
    return {"error": timeout_msg}

@dp.message(Command("en"))
async def cmd_en(message: types.Message):
    if ALLOWED_IDS and message.from_user.id not in ALLOWED_IDS:
        return
    USER_LANG_PREF[message.from_user.id] = False
    await message.answer("🇬🇧 Language switched to English! Send me any link to scan.")

@dp.message(Command("ru"))
async def cmd_ru(message: types.Message):
    if ALLOWED_IDS and message.from_user.id not in ALLOWED_IDS:
        return
    USER_LANG_PREF[message.from_user.id] = True
    await message.answer("🇷🇺 Язык переключён на русский! Пришлите ссылку для проверки.")

@dp.message(CommandStart())
async def cmd_start(message: types.Message):
    if ALLOWED_IDS and message.from_user.id not in ALLOWED_IDS:
        return
    ru = is_russian(message.from_user)
    text = (
        "🛡 Бот проверки ссылок готов!\nПерешлите мне любое сообщение или ссылку — я проверю её на фишинг и вирусы.\n\n(Сменить язык: /en или /ru)"
        if ru
        else "🛡 Link Security Bot is ready!\nForward me any message or link — I will scan it for phishing and malware.\n\n(Switch language: /en or /ru)"
    )
    await message.answer(text)

@dp.message()
async def handle_message(message: types.Message):
    ru = is_russian(message.from_user)

    if ALLOWED_IDS and message.from_user.id not in ALLOWED_IDS:
        await message.answer("⛔ У вас нет доступа к этому боту." if ru else "⛔ Access denied.")
        return

    text = message.text or message.caption or ""
    urls = URL_REGEX.findall(text)

    if not urls:
        await message.answer(
            "Не нашёл ссылок в сообщении. Пришлите текст со ссылкой."
            if ru
            else "No links found in your message. Please send a text containing a URL."
        )
        return

    for url in urls:
        status_msg = await message.answer(
            f"🔍 Проверяю ссылку:\n{url}" if ru else f"🔍 Scanning link:\n{url}"
        )
        local_warning = check_local_phishing(url, ru)
        stats = await check_virustotal(url, ru)

        if "error" in stats:
            reply = f"❌ {stats['error']}"
            if local_warning:
                reply = f"{local_warning}\n\n{reply}"
            await status_msg.edit_text(reply)
            continue

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total = sum(stats.values())

        if malicious > 0 or suspicious > 0 or local_warning:
            if ru:
                reply = (
                    f"🚨 **ОПАСНО! Не переходите по ссылке!**\n"
                    f"Обнаружено угроз: {malicious}\n"
                    f"Подозрительных срабатываний: {suspicious} (из {total} антивирусов)"
                )
            else:
                reply = (
                    f"🚨 **DANGER! Do NOT click this link!**\n"
                    f"Malicious detections: {malicious}\n"
                    f"Suspicious detections: {suspicious} (out of {total} security vendors)"
                )
            if local_warning:
                reply += f"\n\n{local_warning}"
        else:
            reply = (
                f"✅ **Ссылка выглядит безопасной** (0 угроз из {total} антивирусов)."
                if ru
                else f"✅ **Link looks safe** (0 threats found out of {total} security vendors)."
            )

        await status_msg.edit_text(reply, parse_mode="Markdown")

async def main():
    print("Бот запущен и ждёт сообщения...")
    await dp.start_polling(bot)

if __name__ == "__main__":
    asyncio.run(main())
