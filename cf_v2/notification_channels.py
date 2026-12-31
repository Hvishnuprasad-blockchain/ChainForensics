"""Telegram, TLS SMTP and desktop adapters with redacted outcomes."""

import asyncio
import json
import logging
import os
import re
import smtplib
import ssl
from datetime import datetime, timezone
from email.message import EmailMessage
from time import time

import httpx

from cf_v2.alerts import DeliveryFailure
from cf_v2.security_event import EventEntity, RedactedDetails, SecurityEvent


def redact_telegram_http_log(record):
    return "api.telegram.org/bot" not in record.getMessage()


class TelegramSender:
    def __init__(self, token, chats, *, timeout=25):
        if not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]+", token):
            raise ValueError("Invalid Telegram token configuration")
        if not chats or any(not re.fullmatch(r"-?[1-9][0-9]{0,15}", chat) for chat in chats):
            raise ValueError("Invalid Telegram chat allowlist")
        self.bot = token.partition(":")[0]
        self.url = f"https://api.telegram.org/bot{token}/"
        self.chats = tuple(dict.fromkeys(chats))
        logging.getLogger("httpx").addFilter(redact_telegram_http_log)
        self.client = httpx.AsyncClient(timeout=timeout, trust_env=False, follow_redirects=False)

    async def api(self, method, payload):
        try:
            response = await self.client.post(self.url + method, json=payload)
            if response.status_code in {400, 401, 403, 404}:
                raise DeliveryFailure("telegram_rejected", permanent=True)
            response.raise_for_status()
            data = response.json()
            if data.get("ok") is not True:
                raise DeliveryFailure("telegram_rejected")
            return data["result"]
        except (httpx.HTTPError, ValueError, KeyError, AttributeError):
            raise DeliveryFailure("telegram_unavailable") from None

    async def send(self, message):
        for chat in self.chats:
            await self.api("sendMessage", {"chat_id": chat, "text": message})


class Telegram(TelegramSender):
    def __init__(self, token, chats, store, report, reserve, *, timeout=25):
        super().__init__(token, chats, timeout=timeout)
        self.store, self.report, self.reserve = store, report, reserve
        self.polls = 0
        self.poll_failed = False

    def cursor(self):
        with self.store.transaction(write=False) as db:
            row = db.execute("SELECT last_update FROM v5_bot_state WHERE bot=?", (self.bot,)).fetchone()
            return row[0] + 1 if row else None

    def authorize(self, update_id, chat, command, now):
        with self.store.transaction() as db:
            previous = db.execute("SELECT last_update FROM v5_bot_state WHERE bot=?", (self.bot,)).fetchone()
            if previous and update_id <= previous[0]:
                return "telegram_replay"
            decision = None
            if chat not in self.chats:
                decision = "telegram_chat_denied"
            elif command not in {"/help", "/status"}:
                decision = "telegram_command_denied"
            else:
                previous = db.execute("SELECT last FROM v5_bot_command WHERE bot=? AND chat=?",
                                      (self.bot, chat)).fetchone()
                if previous and now - previous[0] < 10:
                    decision = "telegram_command_limited"
                else:
                    db.execute("INSERT OR REPLACE INTO v5_bot_command VALUES (?, ?, ?)", (self.bot, chat, now))
            db.execute("INSERT OR REPLACE INTO v5_bot_state VALUES (?, ?)", (self.bot, update_id))
            return decision

    async def process(self, update):
        update_id = update.get("update_id")
        if type(update_id) is not int or update_id < 0:
            return
        msg = update.get("message") or update.get("channel_post") or {}
        chat = str(msg.get("chat", {}).get("id", ""))
        command = msg.get("text", "")
        command = command if isinstance(command, str) else ""
        decision = await asyncio.to_thread(self.authorize, update_id, chat, command, time())
        if not decision and not self.reserve():
            decision = "telegram_command_limited"
        if decision:
            self.report(SecurityEvent(
                id=f"telegram-{self.bot}-{update_id}-{decision}", ts=datetime.now(timezone.utc), layer="gateway",
                entity=EventEntity(kind="client_id", value="telegram-redacted"), type=decision, severity="low",
                confidence=1.0, stage="access", details=RedactedDetails(), incident_ref=None,
            ))
        else:
            response = "Supported commands: /help, /status" if command == "/help" else "Monitoring bot is online."
            await self.api("sendMessage", {"chat_id": chat, "text": response})

    async def poll(self):
        delay = 1
        while True:
            try:
                offset = await asyncio.to_thread(self.cursor)
                payload = {"timeout": 15, "limit": 25, "allowed_updates": ["message", "channel_post"]}
                if offset is not None:
                    payload["offset"] = offset
                updates = await self.api("getUpdates", payload)
                self.polls += 1
                self.poll_failed = False
                for update in updates:
                    await self.process(update)
                delay = 1
            except DeliveryFailure as exc:
                self.poll_failed = True
                if exc.permanent:
                    return
                await asyncio.sleep(delay)
                delay = min(delay * 2, 30)


class SMTP:
    def __init__(self, host, port, username, password, sender, recipients, *, timeout=8,
                 mode="tls", factory=None):
        if mode not in {"tls", "starttls"} or not 1 <= port <= 65535 or not all(
            (host, username, password, sender, recipients)
        ):
            raise ValueError("Invalid TLS SMTP configuration")
        for address in (sender, *recipients):
            if not re.fullmatch(r"[^@\s,<>]+@[^@\s,<>]+", address):
                raise ValueError("Invalid SMTP address")
        self.host, self.port, self.timeout = host, port, timeout
        self.username, self.password = username, password
        self.sender, self.recipients, self.mode = sender, recipients, mode
        self.factory = factory or (smtplib.SMTP_SSL if mode == "tls" else smtplib.SMTP)
        self.context = ssl.create_default_context()

    def deliver(self, content):
        message = EmailMessage()
        message["From"], message["To"] = self.sender, ", ".join(self.recipients)
        message["Subject"] = "ChainForensics alert"
        message.set_content(content)
        options = {"timeout": self.timeout}
        if self.mode == "tls":
            options["context"] = self.context
        try:
            with self.factory(self.host, self.port, **options) as client:
                if self.mode == "starttls":
                    client.starttls(context=self.context)
                client.login(self.username, self.password)
                if client.send_message(message):
                    raise DeliveryFailure("smtp_partial_recipient_rejection", permanent=True)
        except (smtplib.SMTPNotSupportedError, ssl.SSLCertVerificationError):
            raise DeliveryFailure("smtp_tls_rejected", permanent=True) from None
        except smtplib.SMTPRecipientsRefused:
            raise DeliveryFailure("smtp_recipients_rejected", permanent=True) from None
        except smtplib.SMTPResponseException as exc:
            raise DeliveryFailure("smtp_rejected", permanent=500 <= exc.smtp_code < 600) from None
        except (OSError, smtplib.SMTPException):
            raise DeliveryFailure("smtp_unavailable") from None

    async def send(self, message):
        await asyncio.to_thread(self.deliver, message)


async def desktop(message):
    records = json.loads(message)
    title = "ChainForensics alert"
    body = f"{len(records)} alert group(s). Open the dashboard for details."
    if os.name == "nt":
        script = ("Add-Type -AssemblyName System.Windows.Forms; Add-Type -AssemblyName System.Drawing; "
                  "$n = New-Object Windows.Forms.NotifyIcon; "
                  "$n.Icon = [Drawing.SystemIcons]::Information; $n.Visible = $true; "
                  f"$n.ShowBalloonTip(2500, '{title}', '{body}', 'Info'); "
                  "Start-Sleep -Milliseconds 2800; $n.Dispose()")
        args = ("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
    else:
        args = ("notify-send", title, body)
    try:
        process = await asyncio.create_subprocess_exec(*args, stdout=asyncio.subprocess.DEVNULL,
                                                       stderr=asyncio.subprocess.DEVNULL)
    except FileNotFoundError:
        raise DeliveryFailure("desktop_unavailable", permanent=True) from None
    try:
        if await process.wait() != 0:
            raise DeliveryFailure("desktop_rejected", permanent=True)
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()
