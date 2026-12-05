"""Интерактивная PTY-сессия SSH для Telegram."""

from __future__ import annotations

import asyncio
import html
import ipaddress
import logging
import os
import re
import socket
from pathlib import Path

import paramiko
from dotenv import load_dotenv
from telegram.constants import ParseMode
from telegram.error import TelegramError

load_dotenv(".env.local")
load_dotenv(".env")
load_dotenv(".env.example")
log = logging.getLogger("sshbot.session")

HOST = (os.environ.get("SSH_HOST") or "").strip()
USER = (os.environ.get("SSH_USER") or "").strip()
PORT = int(os.environ.get("SSH_PORT", "22") or 22)
KEY = (os.environ.get("SSH_KEY") or "").strip() or None
PASSWORD = (os.environ.get("SSH_PASSWORD") or "").strip() or None
NETS = [
    ipaddress.ip_network(c.strip())
    for c in (os.environ.get("LAN_CIDR") or "").split(",")
    if c.strip()
]

COLS, ROWS = 100, 40
FLUSH_DELAY = 0.7
MAX_CHARS = 6000
CHUNK = 3500
POLL = 0.4

ANSI = re.compile(
    r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07|\x1b[()][A-Z0-9]|\x1b[=>]"
)

KEYS = {
    "ctrl-c": "\x03",
    "ctrl-d": "\x04",
    "ctrl-z": "\x1a",
    "ctrl-l": "\x0c",
    "ctrl-a": "\x01",
    "ctrl-e": "\x05",
    "tab": "\t",
    "esc": "\x1b",
    "enter": "\r",
    "bs": "\x7f",
    "up": "\x1b[A",
    "down": "\x1b[B",
    "right": "\x1b[C",
    "left": "\x1b[D",
    "home": "\x1b[H",
    "end": "\x1b[F",
}


def _resolve() -> str:
    if not HOST or not USER:
        raise RuntimeError("SSH_HOST/SSH_USER не заданы в .env")
    try:
        ip = ipaddress.ip_address(HOST)
    except ValueError:
        try:
            ip = ipaddress.ip_address(socket.gethostbyname(HOST))
        except OSError as e:
            raise RuntimeError(f"не удалось разрешить {HOST}: {e}") from e
    if NETS and not any(ip in n for n in NETS):
        raise RuntimeError(f"{HOST} ({ip}) вне локальной сети")
    return str(ip)


def _connect() -> paramiko.SSHClient:
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    kw: dict = dict(
        hostname=_resolve(),
        port=PORT,
        username=USER,
        timeout=10,
        banner_timeout=10,
        auth_timeout=10,
        allow_agent=not KEY,
        look_for_keys=not KEY,
    )
    if KEY:
        kw["key_filename"] = str(Path(KEY).expanduser())
    if PASSWORD:
        kw["password"] = PASSWORD
    c.connect(**kw)
    tr = c.get_transport()
    if tr is not None:
        tr.set_keepalive(30)
    return c


def _open(client: paramiko.SSHClient) -> paramiko.Channel:
    tr = client.get_transport()
    if tr is None:
        raise RuntimeError("нет транспорта")
    ch = tr.open_session()
    ch.get_pty(term="xterm-256color", width=COLS, height=ROWS)
    ch.invoke_shell()
    ch.settimeout(POLL)
    return ch


class Session:
    """Одна живая PTY-сессия на бота."""

    def __init__(self, bot) -> None:
        self.bot = bot
        self.chat_id: int | None = None
        self._client: paramiko.SSHClient | None = None
        self._chan: paramiko.Channel | None = None
        self._task: asyncio.Task | None = None
        self._flush: asyncio.Task | None = None
        self._buf = ""

    @property
    def active(self) -> bool:
        ch = self._chan
        return ch is not None and not ch.closed

    async def start(self, chat_id: int) -> None:
        await self.stop()
        client = await asyncio.to_thread(_connect)
        try:
            chan = await asyncio.to_thread(_open, client)
        except Exception:
            await asyncio.to_thread(client.close)
            raise
        self.chat_id = chat_id
        self._client, self._chan = client, chan
        self._buf = ""
        await self.write("stty -echo; export TERM=xterm-256color; clear", echo=False)
        self._task = asyncio.create_task(self._reader())

    async def _say(self, text: str) -> None:
        if self.chat_id is None:
            return
        try:
            await self.bot.send_message(
                self.chat_id, text, parse_mode=ParseMode.HTML
            )
        except TelegramError as e:
            log.warning("не отправилось: %s", e)

    def _recv(self) -> bytes:
        ch = self._chan
        if ch is None:
            return b""
        try:
            return ch.recv(8192)
        except socket.timeout:
            return b""
        except Exception:
            return b""

    async def _reader(self) -> None:
        while True:
            data = await asyncio.to_thread(self._recv)
            if data:
                self._buf += data.decode("utf-8", "replace")
                self._schedule()
                continue
            ch = self._chan
            if ch is None or ch.closed or ch.exit_status_ready():
                await self._flush_now()
                await self._say("сессия завершена — /sh чтобы открыть снова")
                return

    def _schedule(self) -> None:
        if self._flush and not self._flush.done():
            self._flush.cancel()
        self._flush = asyncio.create_task(self._delayed())

    async def _delayed(self) -> None:
        try:
            await asyncio.sleep(FLUSH_DELAY)
        except asyncio.CancelledError:
            return
        await self._flush_now()

    async def _flush_now(self) -> None:
        raw, self._buf = self._buf, ""
        if not raw.strip():
            return
        text = ANSI.sub("", raw).replace("\r\n", "\n").replace("\r", "\n")
        text = "\n".join(line.rstrip() for line in text.split("\n")).strip("\n")
        if not text.strip():
            return
        if len(text) > MAX_CHARS:
            text = "…[обрезано]\n" + text[-MAX_CHARS:]
        if self.chat_id is None:
            return
        for i in range(0, len(text), CHUNK):
            try:
                await self.bot.send_message(
                    self.chat_id,
                    f"<pre>{html.escape(text[i : i + CHUNK])}</pre>",
                    parse_mode=ParseMode.HTML,
                )
            except TelegramError as e:
                log.warning("не отправилось: %s", e)
                return
            if i + CHUNK < len(text):
                await asyncio.sleep(0.3)

    async def write(self, text: str, echo: bool = True) -> None:
        ch = self._chan
        if ch is None or ch.closed:
            raise RuntimeError("сессия не открыта")
        if echo:
            self._buf += f"\n$ {text}\n"
            self._schedule()
        await asyncio.to_thread(ch.send, text + "\n")

    async def send_key(self, name: str) -> None:
        seq = KEYS.get(name)
        if seq is None:
            raise RuntimeError(f"неизвестная клавиша: {name}")
        ch = self._chan
        if ch is None or ch.closed:
            raise RuntimeError("сессия не открыта")
        await asyncio.to_thread(ch.send, seq)

    async def stop(self) -> None:
        if self._buf:
            await self._flush_now()
        for t in (self._flush, self._task):
            if t is not None and not t.done():
                t.cancel()
        self._flush = self._task = None
        chan, client = self._chan, self._client
        self._chan = self._client = None
        self._buf = ""
        if chan is not None:
            await asyncio.to_thread(chan.close)
        if client is not None:
            await asyncio.to_thread(client.close)
