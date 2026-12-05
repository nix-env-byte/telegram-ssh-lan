#!/usr/bin/env python3
"""minimal-ssh-lan — минималистичный SSH-мост через Telegram."""

from __future__ import annotations

import asyncio
import functools
import html
import ipaddress
import logging
import os
import shlex
import socket
import time
from io import BytesIO
from pathlib import Path

import paramiko
from dotenv import load_dotenv
from telegram import InlineKeyboardButton, InlineKeyboardMarkup, InputFile, Update
from telegram.constants import ParseMode
from telegram.error import TelegramError
from shellsession import KEYS, Session
from telegram.ext import (
    Application,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

load_dotenv(".env.local")
load_dotenv(".env")
load_dotenv(".env.example")
logging.basicConfig(
    format="%(asctime)s %(levelname)s %(name)s: %(message)s", level=logging.INFO
)
log = logging.getLogger("sshbot")


def _env(name: str, default: str | None = None) -> str:
    raw = os.environ.get(name)
    val = raw.strip() if raw is not None else ""
    if val:
        return val
    if default is not None:
        return default
    raise SystemExit(f"Не задана обязательная переменная {name} в .env")


BOT_TOKEN = _env("BOT_TOKEN")
SSH_HOST = _env("SSH_HOST")
SSH_USER = _env("SSH_USER")

try:
    SSH_PORT = int(_env("SSH_PORT", "22"))
except ValueError:
    raise SystemExit("SSH_PORT должен быть числом")

ALLOWED_IDS: set[int] = set()
for _part in os.environ.get("ALLOWED_IDS", "").replace(" ", "").split(","):
    if not _part:
        continue
    try:
        ALLOWED_IDS.add(int(_part))
    except ValueError:
        raise SystemExit(f"ALLOWED_IDS: {_part!r} не число")

LAN_NETS = [
    ipaddress.ip_network(c.strip())
    for c in os.environ.get(
        "LAN_CIDR", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
    ).split(",")
    if c.strip()
]

SSH_KEY = os.environ.get("SSH_KEY", "").strip() or None
SSH_PASSWORD = os.environ.get("SSH_PASSWORD", "").strip() or None
if SSH_KEY and not Path(SSH_KEY).expanduser().is_file():
    raise SystemExit(f"SSH_KEY не найден: {SSH_KEY}")
if not SSH_KEY and not SSH_PASSWORD:
    raise SystemExit("Нужен SSH_KEY или SSH_PASSWORD")

CMD_TIMEOUT = int(os.environ.get("CMD_TIMEOUT", "120"))
CHUNK = 3500
MAX_MSGS = 6
OUT_LIMIT = 120_000
DL_LIMIT = 45 * 1024 * 1024


def resolve_lan(host: str) -> str:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        try:
            ip = ipaddress.ip_address(socket.gethostbyname(host))
        except (socket.gaierror, OSError) as e:
            raise RuntimeError(f"не удалось разрешить {host}: {e}") from e
    if not any(ip in net for net in LAN_NETS):
        raise RuntimeError(f"{host} ({ip}) вне локальной сети")
    return str(ip)


def _close_quiet(client: paramiko.SSHClient) -> None:
    try:
        client.close()
    except Exception:
        pass


def guard(fn):
    @functools.wraps(fn)
    async def wrapper(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
        user = update.effective_user
        uid = user.id if user else 0
        if ALLOWED_IDS and uid not in ALLOWED_IDS:
            if update.callback_query:
                await update.callback_query.answer("Нет доступа", show_alert=True)
            elif update.effective_message:
                await update.effective_message.reply_text(
                    f"Нет доступа.\nВаш ID: {uid}"
                )
            return None
        return await fn(update, ctx)

    return wrapper


class Shell:
    def __init__(self) -> None:
        self._client: paramiko.SSHClient | None = None
        self._lock: asyncio.Lock | None = None
        self.cwd = "~"
        self.pty = False

    @property
    def lock(self) -> asyncio.Lock:
        # создаём внутри работающего loop — иначе на py3.9 ловим чужой loop
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    def _open(self) -> paramiko.SSHClient:
        ip = resolve_lan(SSH_HOST)
        c = paramiko.SSHClient()
        c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        kw: dict = dict(
            hostname=ip,
            port=SSH_PORT,
            username=SSH_USER,
            timeout=10,
            banner_timeout=10,
            auth_timeout=10,
            allow_agent=True,
            look_for_keys=True,
        )
        if SSH_KEY:
            kw["key_filename"] = str(Path(SSH_KEY).expanduser())
        if SSH_PASSWORD:
            kw["password"] = SSH_PASSWORD
        c.connect(**kw)
        tr = c.get_transport()
        if tr is not None:
            tr.set_keepalive(30)  # не даём провайдеру/NAT тихо убить сессию
        return c

    def _home(self, client: paramiko.SSHClient) -> str:
        _, out, _ = client.exec_command("pwd", timeout=10)
        out.channel.settimeout(10.0)
        return out.read().decode("utf-8", "replace").strip() or "/"

    def _run(self, cmd: str) -> tuple[str, int]:
        client = self._client
        if client is None:
            raise paramiko.SSHException("соединение не установлено")
        tr = client.get_transport()
        if tr is None or not tr.is_active():
            raise paramiko.SSHException("транспорт неактивен")

        ch = tr.open_session()
        if self.pty:
            try:
                ch.get_pty()
            except paramiko.SSHException:
                pass
        ch.settimeout(10.0)
        ch.exec_command(f"cd {shlex.quote(self.cwd)} 2>/dev/null; {cmd}")
        ch.settimeout(1.0)

        buf = bytearray()
        truncated = timed_out = False
        deadline = time.monotonic() + CMD_TIMEOUT
        try:
            while True:
                drained = False
                while ch.recv_ready():
                    chunk = ch.recv(32768)
                    if not chunk:
                        break
                    buf.extend(chunk)
                    drained = True
                    if len(buf) >= OUT_LIMIT:
                        truncated = True
                        break
                while ch.recv_stderr_ready() and not truncated:
                    chunk = ch.recv_stderr(32768)
                    if not chunk:
                        break
                    buf.extend(chunk)
                    drained = True
                    if len(buf) >= OUT_LIMIT:
                        truncated = True
                        break
                if truncated:
                    break
                if (
                    ch.exit_status_ready()
                    and not ch.recv_ready()
                    and not ch.recv_stderr_ready()
                ):
                    break
                if time.monotonic() >= deadline:
                    timed_out = True
                    break
                if not drained:
                    time.sleep(0.05)
            rc = ch.recv_exit_status() if ch.exit_status_ready() else -1
        finally:
            try:
                ch.close()
            except Exception:
                pass

        text = buf.decode("utf-8", "replace")
        if truncated:
            text += "\n[вывод обрезан]"
        if timed_out:
            text += f"\n[таймаут {CMD_TIMEOUT} с, процесс мог остаться жить]"
        return text, rc

    def _read(self, path: str, limit: int) -> bytes:
        client = self._client
        if client is None:
            raise paramiko.SSHException("соединение не установлено")
        sftp = client.open_sftp()
        try:
            sftp.get_channel().settimeout(CMD_TIMEOUT)
            with sftp.open(path, "rb") as f:
                return f.read(limit)
        finally:
            sftp.close()

    async def _reset(self) -> None:
        client, self._client = self._client, None
        if client is not None:
            await asyncio.to_thread(_close_quiet, client)

    async def ensure(self) -> None:
        client = self._client
        if client is not None:
            tr = client.get_transport()
            if tr is not None and tr.is_active():
                return
        await self._reset()
        client = await asyncio.to_thread(self._open)
        try:
            home = await asyncio.to_thread(self._home, client)
        except Exception:
            await asyncio.to_thread(_close_quiet, client)
            raise
        self._client = client
        self.cwd = home

    async def run(self, cmd: str) -> tuple[str, int]:
        async with self.lock:
            await self.ensure()
            try:
                return await asyncio.to_thread(self._run, cmd)
            except (paramiko.SSHException, OSError) as e:
                log.warning("обрыв соединения (%s), переподключение", e)
                await self._reset()
                await self.ensure()
                return await asyncio.to_thread(self._run, cmd)

    async def download(self, path: str, limit: int) -> bytes:
        async with self.lock:
            await self.ensure()
            try:
                return await asyncio.to_thread(self._read, path, limit)
            except (paramiko.SSHException, OSError) as e:
                log.warning("обрыв на скачивании (%s), переподключение", e)
                await self._reset()
                await self.ensure()
                return await asyncio.to_thread(self._read, path, limit)

    async def close(self) -> None:
        async with self.lock:
            await self._reset()
            self.cwd = "~"


async def send(update: Update, text: str) -> None:
    raw = (text or "").strip() or "(пусто)"
    chunks = [raw[i : i + CHUNK] for i in range(0, len(raw), CHUNK)]
    if len(chunks) > MAX_MSGS:
        rest = len(raw) - MAX_MSGS * CHUNK
        chunks = chunks[:MAX_MSGS]
        chunks[-1] += f"\n…[ещё ~{rest} символов, сузь вывод]"
    for i, part in enumerate(chunks):
        if i:
            await asyncio.sleep(0.35)
        try:
            await update.effective_message.reply_text(
                f"<pre>{html.escape(part)}</pre>", parse_mode=ParseMode.HTML
            )
        except TelegramError as e:
            log.warning("не отправилось: %s", e)
            break


async def _exec(update: Update, ctx: ContextTypes.DEFAULT_TYPE, cmd: str) -> None:
    out, rc = await ctx.application.bot_data["shell"].run(cmd)
    tail = "[exit ?]" if rc == -1 else f"[exit {rc}]"
    await send(update, f"$ {cmd}\n{out}\n{tail}")


KEYBOARD = InlineKeyboardMarkup(
    [
        [
            InlineKeyboardButton("pwd", callback_data="pwd"),
            InlineKeyboardButton("ls -la", callback_data="ls -la"),
        ],
        [
            InlineKeyboardButton("uptime", callback_data="uptime"),
            InlineKeyboardButton("df -h", callback_data="df -h"),
        ],
        [InlineKeyboardButton("Отключиться", callback_data="disconnect")],
    ]
)


@guard
async def cmd_start(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    sh: Shell = ctx.application.bot_data["shell"]
    await update.effective_message.reply_text("Подключаюсь…")
    try:
        await sh.ensure()
    except Exception as e:
        await update.effective_message.reply_text(f"Ошибка: {e}")
        return
    await update.effective_message.reply_text(
        f"Готово: {SSH_USER}@{SSH_HOST}:{SSH_PORT}\ncwd: {sh.cwd}\n"
        "Пиши команду текстом или жми кнопку.",
        reply_markup=KEYBOARD,
    )


@guard
async def cmd_id(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    await update.effective_message.reply_text(str(update.effective_user.id))


@guard
async def cmd_pwd(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    await send(update, ctx.application.bot_data["shell"].cwd)


@guard
async def cmd_ls(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    sh: Shell = ctx.application.bot_data["shell"]
    args = " ".join(shlex.quote(a) for a in ctx.args)
    out, _ = await sh.run(f"ls -la {args}".strip())
    await send(update, out)


@guard
async def cmd_cd(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    sh: Shell = ctx.application.bot_data["shell"]
    target = " ".join(ctx.args) or "~"
    out, rc = await sh.run(f"cd {shlex.quote(target)} && pwd")
    line = out.strip().splitlines()[-1] if out.strip() else ""
    if rc == 0 and line.startswith("/"):
        sh.cwd = line
        await update.effective_message.reply_text(f"cwd: {sh.cwd}")
    else:
        await send(update, out or "не удалось перейти")


@guard
async def cmd_pty(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    sh: Shell = ctx.application.bot_data["shell"]
    arg = (ctx.args[0].lower() if ctx.args else "toggle")
    if arg in ("on", "1", "вкл"):
        sh.pty = True
    elif arg in ("off", "0", "выкл"):
        sh.pty = False
    else:
        sh.pty = not sh.pty
    await update.effective_message.reply_text(
        f"PTY: {'вкл (нужно для sudo/top, но вывод эхом повторяет команду)' if sh.pty else 'выкл'}"
    )


@guard
async def cmd_get(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    sh: Shell = ctx.application.bot_data["shell"]
    if not ctx.args:
        await update.effective_message.reply_text("Использование: /get <путь>")
        return
    path = " ".join(ctx.args)
    out, rc = await sh.run(f"stat -c %s -- {shlex.quote(path)}")
    if rc != 0:
        await send(update, out or f"нет файла: {path}")
        return
    try:
        size = int(out.strip().splitlines()[0])
    except (ValueError, IndexError):
        size = 0
    if size > DL_LIMIT:
        await update.effective_message.reply_text(
            f"Файл {size / 1048576:.1f} МБ — больше лимита Telegram. "
            "Сузь через `head`/`tail` или качай по частям."
        )
        return
    try:
        data = await sh.download(path, DL_LIMIT)
    except Exception as e:
        await update.effective_message.reply_text(f"Ошибка: {e}")
        return
    await update.effective_message.reply_document(
        InputFile(BytesIO(data), filename=Path(path).name or "file")
    )


@guard
async def cmd_stop(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    await ctx.application.bot_data["shell"].close()
    await ctx.application.bot_data["session"].stop()
    await update.effective_message.reply_text("Сессия закрыта.")


@guard
async def cmd_help(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    await update.effective_message.reply_text(
        "/start — подключиться\n/pwd /ls /cd — навигация\n/get <путь> — скачать файл\n"
        "/sh — интерактивный shell\n/stop — закрыть сессию\n\n"
        "Любой текст = shell-команда. Неизвестный /команда тоже уходит в shell.",
        reply_markup=KEYBOARD,
    )


@guard
async def on_text(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    sess = ctx.application.bot_data["session"]
    text = update.effective_message.text or ""
    if sess.active and not text.startswith("!"):
        await sess.write(text)
        return
    await _exec(update, ctx, text.lstrip("!"))


@guard
async def on_slash(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    text = update.effective_message.text or ""
    head, _, rest = text[1:].partition(" ")
    cmd = head.split("@")[0] + (f" {rest}" if rest else "")
    sess = ctx.application.bot_data["session"]
    if sess.active:
        await sess.write(cmd)
        return
    await _exec(update, ctx, cmd)


@guard
async def on_button(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    q = update.callback_query
    await q.answer()
    if q.data == "disconnect":
        await ctx.application.bot_data["shell"].close()
        await q.edit_message_text("Отключено. /start — подключиться снова.")
        return
    await _exec(update, ctx, q.data)


async def _post_init(app: Application) -> None:
    app.bot_data["shell"] = Shell()
    app.bot_data["session"] = Session(app.bot)
    if not ALLOWED_IDS:
        log.warning("ALLOWED_IDS пуст — бот открыт любому, кто его найдёт")
    log.info("up: %s@%s:%s", SSH_USER, SSH_HOST, SSH_PORT)


async def _shutdown(app: Application) -> None:
    # Bootstrap can fail (for example, with an invalid Telegram token) before
    # _post_init creates these objects. Keep shutdown safe in that case.
    shell = app.bot_data.get("shell")
    session = app.bot_data.get("session")
    if shell is not None:
        await shell.close()
    if session is not None:
        await session.stop()


async def on_error(update: object, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    log.error("необработанная ошибка", exc_info=ctx.error)
    if isinstance(update, Update) and update.effective_message:
        try:
            await update.effective_message.reply_text(f"Ошибка: {ctx.error}")
        except TelegramError:
            pass


def main() -> None:
    app = (
        Application.builder()
        .token(BOT_TOKEN)
        .post_init(_post_init)
        .post_shutdown(_shutdown)
        .build()
    )
    app.add_handler(CommandHandler("start", cmd_start))
    app.add_handler(CommandHandler("help", cmd_help))
    app.add_handler(CommandHandler("id", cmd_id))
    app.add_handler(CommandHandler("pwd", cmd_pwd))
    app.add_handler(CommandHandler("ls", cmd_ls))
    app.add_handler(CommandHandler("cd", cmd_cd))
    app.add_handler(CommandHandler("pty", cmd_pty))
    app.add_handler(CommandHandler("get", cmd_get))
    app.add_handler(CommandHandler("stop", cmd_stop))
    app.add_handler(CommandHandler("sh", cmd_sh))
    app.add_handler(CommandHandler("exit", cmd_exit))
    app.add_handler(CommandHandler("key", cmd_key))
    app.add_handler(CallbackQueryHandler(on_key, pattern=r"^k:"))
    app.add_handler(CallbackQueryHandler(on_button))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, on_text))
    app.add_handler(MessageHandler(filters.COMMAND, on_slash))  # последним
    app.add_error_handler(on_error)
    app.run_polling(allowed_updates=Update.ALL_TYPES)


SHELL_KEYS = InlineKeyboardMarkup(
    [
        [
            InlineKeyboardButton("Ctrl-C", callback_data="k:ctrl-c"),
            InlineKeyboardButton("Ctrl-D", callback_data="k:ctrl-d"),
            InlineKeyboardButton("Tab", callback_data="k:tab"),
        ],
        [
            InlineKeyboardButton("↑", callback_data="k:up"),
            InlineKeyboardButton("↓", callback_data="k:down"),
            InlineKeyboardButton("Enter", callback_data="k:enter"),
        ],
        [InlineKeyboardButton("Выйти", callback_data="k:ctrl-d")],
    ]
)


@guard
async def cmd_sh(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    sess: Session = ctx.application.bot_data["session"]
    msg = update.effective_message
    await msg.reply_text("Открываю интерактивную сессию…")
    try:
        await sess.start(update.effective_chat.id)
    except Exception as e:
        await msg.reply_text(f"Ошибка: {e}")
        return
    await msg.reply_text(
        "Интерактивный shell открыт.\n"
        "Текст уходит в сессию, кнопки — управляющие клавиши, /exit — выйти.\n"
        "Префикс ! — разовая команда без сессии.\n"
        "Для top/htop лучше top -b -n1: Telegram не умеет перерисовку.",
        reply_markup=SHELL_KEYS,
    )


@guard
async def cmd_exit(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    sess: Session = ctx.application.bot_data["session"]
    if not sess.active:
        await update.effective_message.reply_text("Сессия не открыта: /sh")
        return
    await sess.stop()
    await update.effective_message.reply_text("Сессия закрыта.")


@guard
async def cmd_key(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    sess: Session = ctx.application.bot_data["session"]
    if not ctx.args:
        await update.effective_message.reply_text(
            "Использование: /key " + "|".join(sorted(KEYS))
        )
        return
    try:
        await sess.send_key(ctx.args[0].lower())
    except Exception as e:
        await update.effective_message.reply_text(f"Ошибка: {e}")


@guard
async def on_key(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    q = update.callback_query
    await q.answer()
    sess: Session = ctx.application.bot_data["session"]
    try:
        await sess.send_key(q.data[2:])
    except Exception as e:
        await q.message.reply_text(f"Ошибка: {e}")


if __name__ == "__main__":
    main()
