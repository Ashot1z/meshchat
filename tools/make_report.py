"""Генерация PDF-отчёта по лабораторной работе.

Собирает «скриншоты» консолей узлов из результатов прогона
capture\*.txt (демо demo\run_demo.ps1), рендерит их в PNG в стиле
терминала (docs\) и строит PDF-отчёт (docs\otchet.pdf).

Запуск:  python tools\make_report.py [--repo-url URL]
"""
from __future__ import annotations

import argparse
import os
import re
import sys

from PIL import Image, ImageDraw, ImageFont
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (Image as PDFImage, Paragraph, SimpleDocTemplate,
                                Spacer)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CAPTURE = os.path.join(ROOT, "capture")
DOCS = os.path.join(ROOT, "docs")
FONT_DIR = r"C:\Windows\Fonts"


# ---------------------------------------------------------------- утилиты

def read_lines(name: str) -> list[str]:
    path = os.path.join(CAPTURE, name)
    with open(path, encoding="utf-8") as fh:
        return [ln.rstrip() for ln in fh]


def find_lines(lines: list[str], pattern: str, before: int = 0,
               after: int = 0) -> list[str]:
    """Первое совпадение с контекстом (before/after строк)."""
    rx = re.compile(pattern)
    for i, ln in enumerate(lines):
        if rx.search(ln):
            return lines[max(0, i - before): i + after + 1]
    return [f"[строка не найдена: {pattern}]"]


def peers_block(lines: list[str], occurrence: int = 0) -> list[str]:
    """Блок таблицы /peers (n-е вхождение)."""
    idxs = [i for i, ln in enumerate(lines) if "Соседей:" in ln]
    if not idxs:
        return ["[таблица соседей не найдена]"]
    i = idxs[min(occurrence, len(idxs) - 1)]
    block = lines[i:i + 6]
    if block:
        block[0] = re.sub(r"^(?:N\d+>\s*)+", "", block[0])
    return [ln for ln in block if ln.strip()]


# ------------------------------------------------------- рендер скриншотов

TERM_BG = (14, 14, 14)
TERM_FG = (216, 216, 216)
CAP_FG = (102, 178, 255)
BAR_BG = (45, 45, 48)
WRAP = 108
FS = 14
LH = FS + 5


def _wrap(text: str) -> list[str]:
    if len(text) <= WRAP:
        return [text]
    out, cur = [], ""
    for word in text.split(" "):
        if len(cur) + len(word) + 1 > WRAP:
            out.append(cur)
            cur = word
        else:
            cur = f"{cur} {word}".strip()
    if cur:
        out.append(cur)
    return out


def render_terminal(title: str, blocks: list[tuple[str, list[str]]],
                    out_name: str) -> str:
    font = ImageFont.truetype(os.path.join(FONT_DIR, "consola.ttf"), FS)
    title_font = ImageFont.truetype(os.path.join(FONT_DIR, "arialbd.ttf"), 14)

    # 1. считаем строки
    flat: list[tuple[str, str]] = []  # (kind, text) kind: cap|txt
    for caption, body in blocks:
        flat.append(("cap", caption))
        for ln in body:
            flat.extend(("txt", w) for w in _wrap(ln))
    width = WRAP * 9 + 48
    height = 34 + len(flat) * LH + 20
    img = Image.new("RGB", (width, height), TERM_BG)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, width, 28], fill=BAR_BG)
    d.text((12, 6), title, font=title_font, fill=(230, 230, 230))
    y = 34
    for kind, text in flat:
        d.text((14, y), text,
               font=font, fill=CAP_FG if kind == "cap" else TERM_FG)
        y += LH
    os.makedirs(DOCS, exist_ok=True)
    path = os.path.join(DOCS, out_name)
    img.save(path)
    return path


# ------------------------------------------------------------- сценарии

def make_screenshots() -> list[tuple[str, str, str]]:
    """Возвращает список (png_path, заголовок рисунка, подпись)."""
    n1o, n1e = read_lines("N1.out.txt"), read_lines("N1.err.txt")
    n2o, n2e = read_lines("N2.out.txt"), read_lines("N2.err.txt")
    n3o, n3e = read_lines("N3.out.txt"), read_lines("N3.err.txt")
    n4o, n4e = read_lines("N4.out.txt"), read_lines("N4.err.txt")
    tap = read_lines("wiretap_capture.txt")

    shots = []

    # 1. Запуск узлов и /peers на каждом
    shots.append((
        render_terminal("MeshChat — запуск 4 узлов, команда /peers", [
            ("Узел N1 (TCP :51001):", peers_block(n1o)),
            ("Узел N2 (TCP :51002, мост двух сегментов discovery):", peers_block(n2o)),
            ("Узел N3 (TCP :51003):", peers_block(n3o)),
            ("Узел N4 (TCP :51004, отдельный сегмент :50001):", peers_block(n4o)),
        ], "shot1_peers.png"),
        "Рисунок 1 — запуск 4 узлов; /peers на каждом: обнаружение по UDP-маячкам",
        "Каждый узел рассылает маячки каждые 3 с и видит соседей своего "
        "сегмента discovery. N4 знает только N2 (другой UDP-порт), N2 видит всех."))

    # 2. Прямая доставка
    shots.append((
        render_terminal("MeshChat — отправка сообщения прямому соседу", [
            ("Узел N1 — журнал отправки:", find_lines(n1e, r"ОТПРАВЛЕНО.*-> N3")),
            ("Узел N3 — приём (консоль):", find_lines(n3o, r"\[СООБЩЕНИЕ от N1\]: Привет", after=0)),
            ("Узел N3 — журнал приёма:", find_lines(n3e, r"ПРИНЯТО.*от N1")),
        ], "shot2_direct.png"),
        "Рисунок 2 — прямая доставка: N1 -> N3 (прямой сосед, TCP-соединение)",
        "Сообщение зашифровано AES-256-GCM; в журналы попадает только "
        "метаданная (id, отправитель, размер), открытый текст — лишь в консоли."))

    # 3. Пересылка через промежуточный узел
    shots.append((
        render_terminal("MeshChat — маршрутизация через промежуточный узел N2", [
            ("Узел N1 — получатель не является соседом, flooding:",
             find_lines(n1e, r"не является прямым соседом")),
            ("Узел N2 — пересылка дальше (журнал):",
             find_lines(n2e, r"ПЕРЕСЫЛКА")),
            ("Узел N4 — приём через ретранслятор (консоль):",
             find_lines(n4o, r"\[СООБЩЕНИЕ от N1\]: Сообщение для N4")),
            ("Узел N4 — журнал приёма:", find_lines(n4e, r"ПРИНЯТО")),
            ("Дедупликация (пример, журнал N1):",
             find_lines(n1e, r"ДУБЛЬ")),
        ], "shot3_relay.png"),
        "Рисунок 3 — сообщение N1->N4 переслано через промежуточный узел N2",
        "N1 не знает N4 (разные сегменты discovery), поэтому кадр зальёт "
        "всем соседям с TTL=5. N2 пересылает его дальше; дубли отклоняются "
        "по message-id (запись «ДУБЛЬ проигнорирован»)."))

    # 4. Удаление соседа по TTL
    shots.append((
        render_terminal("MeshChat — удаление соседа N5 по тайм-ауту (TTL)", [
            ("Узел N2 — событие тайм-аута (журнал):",
             find_lines(n2e, r"ТАЙМ-АУТ")),
            ("Узел N2 — /peers до остановки N5:", peers_block(n2o, 0)),
            ("Узел N2 — /peers после остановки N5:", peers_block(n2o, 1)),
        ], "shot4_ttl.png"),
        "Рисунок 4 — остановка узла N5: запись удалена из таблиц по TTL (12 с)",
        "Носитель не посылает маячки, и через 12 секунд (4 интервала "
        "рассылки) соседи удаляют его из таблиц и пишут событие в журнал."))

    # 5. Перехват трафика
    tap_start = next(i for i, ln in enumerate(tap) if "КАДР" in ln)
    tap_block = tap[tap_start:tap_start + 22]
    shots.append((
        render_terminal("MeshChat — перехват трафика (tools/wiretap.py)", [
            ("Сырые байты TCP-кадра на проводе (hex-дамп) + разбор:", tap_block),
        ], "shot5_wiretap.png"),
        "Рисунок 5 — перехват трафика: полезная нагрузка нечитаемая",
        "В дампе видно поле enc.ct — base64-шифротекст AES-256-GCM без "
        "каких-либо открытых слов сообщения. Расшифровать его может только "
        "узел с тем же ключом (ниже в дампе — расшифровка перехватчиком, "
        "знающим ключ, для контроля)."))

    # 6. Вариант D: SQLite-история и поиск
    hist = [ln for ln in n1o if ln.startswith("[2026")]
    shots.append((
        render_terminal("MeshChat — вариант D: история в SQLite и поиск", [
            ("Узел N1 — /history 20 (последние сообщения из history_N1.db):", hist[:6]),
            ("Узел N1 — /search ретранслятор:", find_lines(n1o, r"ретранслятор", after=0)),
        ], "shot6_history.png"),
        "Рисунок 6 — вариант D: сохранение истории в SQLite, команды /history и /search",
        "Все отправленные и принятые сообщения сохраняются в СУБД SQLite "
        "(файл history_<id>.db) и доступны для просмотра и поиска по тексту."))

    return shots


# ------------------------------------------------------------------ PDF

def build_pdf(repo_url: str, shots: list[tuple[str, str, str]]) -> str:
    for name, reg in (("Arial", "arial.ttf"), ("ArialB", "arialbd.ttf"),
                      ("Consolas", "consola.ttf")):
        pdfmetrics.registerFont(TTFont(name, os.path.join(FONT_DIR, reg)))

    st_title = ParagraphStyle("t", fontName="ArialB", fontSize=15,
                              leading=19, spaceAfter=10)
    st_h = ParagraphStyle("h", fontName="ArialB", fontSize=12,
                          leading=16, spaceBefore=12, spaceAfter=6)
    st_body = ParagraphStyle("b", fontName="Arial", fontSize=10.5,
                             leading=14, spaceAfter=6, alignment=4)  # 4 = justify
    st_cap = ParagraphStyle("c", fontName="Arial", fontSize=9.5,
                            leading=13, spaceBefore=4, spaceAfter=2,
                            textColor=(0.25, 0.25, 0.25), alignment=1)
    st_code = ParagraphStyle("k", fontName="Consolas", fontSize=8.5,
                             leading=11, spaceAfter=6, leftIndent=12)

    def p(text, style=st_body):
        return Paragraph(text, style)

    story = [
        p("Лабораторная работа", st_title),
        p("<b>Тема:</b> Разработка mesh-сети обмена сообщениями с обнаружением "
          "узлов (peer discovery)", st_body),
        p("<b>Язык:</b> Python 3.12. <b>Дополнительный вариант:</b> D — "
          "сохранение истории сообщений в SQLite с поиском.", st_body),

        p("1. Цель работы", st_h),
        p("Изучить принципы построения децентрализованных инфокоммуникационных "
          "систем: сетевые сокеты, протоколы прикладного уровня, механизмы "
          "обнаружения узлов в локальной сети и симметричное шифрование "
          "передаваемых данных.", st_body),

        p("2. Спроектированный протокол", st_h),
        p("<b>UDP-маячок (peer discovery).</b> Каждые 3 с узел рассылает "
          "широковещательно JSON-маячок на порт discovery (50000):", st_body),
        p('{"proto": 1, "id": "N1", "tcp_port": 51001, "ts": 1700000000.123}', st_code),
        p("Узёл ведёт таблицу соседей (ID, IP, TCP-порт, время последнего "
          "маячка); записи старше 12 с удаляются.", st_body),
        p("<b>TCP-кадр (сообщение).</b> Заголовок из 4 байт (длина, "
          "big-endian) + JSON-конверт:", st_body),
        p('{"type":"msg","msg_id":"...","from":"N1","to":"N4","ttl":5,'
          '"ts":...,"enc":{"nonce":"<b64>","ct":"<b64>"}}', st_code),
        p("Поле enc.ct — AES-256-GCM-шифротекст (с тегом) от "
          '{"text":"..."}; nonce уникален для каждого сообщения. AAD — '
          "поля type, msg_id, from, to, ts. Маршрутизация: если получатель "
          "не прямой сосед — flooding всем соседям с уменьшением TTL "
          "(максимум 5 хопов); дубли отбрасываются по msg_id (журнал "
          "увиденных живёт 60 с).", st_body),

        p("3. Тестирование", st_h),
        p("Сценарий demo\\run_demo.ps1 поднимает 5 узлов и перехватчик на "
          "одной машине: N1/N3/N5 — сегмент discovery :50000, N4 — сегмент "
          ":50001, N2 — мост между сегментами. Ниже — скриншоты консолей и "
          "журналов, полученные в ходе прогона.", st_body),
    ]

    for png, caption, note in shots:
        img = Image.open(png)
        w_pt = 470
        h_pt = w_pt * img.height / img.width
        story.append(PDFImage(png, width=w_pt, height=h_pt))
        story.append(p(caption, st_cap))
        story.append(p(f"<i>{note}</i>", st_cap))
        story.append(Spacer(1, 8))

    story += [
        p("4. Ответы на контрольные вопросы", st_h),
        p("<b>4.1. Mesh vs star и отказоустойчивость.</b> В mesh-топологии "
          "каждый узел связан с соседями, и сообщения идут несколькими "
          "путями через ретрансляцию; отказ одного узла не разрываем "
          "сеть — маршруты перестраиваются автоматически. В star-топологии "
          "центральный узел — единая точка отказа: с его выходом связь "
          "пропадает полностью.", st_body),
        p("<b>4.2. Зачем TTL в таблице соседей.</b> Узел может аварийно "
          "завершиться или отключиться без уведомления; TTL позволяет "
          "автоматически удалять «мертвые» записи и не слать сообщения "
          "недоступным адресатам. Значение выбирают в 3–5 раз больше "
          "интервала маячка (здесь: маячок 3 с, TTL 12 с): меньше — "
          "ложные удаления при потере пакетов, больше — медленное "
          "обнаружение отказов.", st_body),
        p("<b>4.3. Защита flooding от петель и дублей.</b> Два механизма: "
          "(1) TTL — каждый ретранслятор уменьшает счётчик, при ttl &lt;= 1 "
          "кадр отбрасывается, поэтому петля затухает за-hop'ов; "
          "(2) дедупликация — узел хранит множество msg_id (с временем "
          "жизни 60 с) и повторно не пересылает и не обрабатывает уже "
          "увиденное сообщение.", st_body),
        p("<b>4.4. Почему TCP для сообщений, UDP для обнаружения.</b> "
          "Сообщения требуют надёжной доставки и порядка — это даёт TCP. "
          "Маячки — короткие периодические пакеты: UDP поддерживает "
          "широковещательную рассылку (TCP — только соединение с конкретным "
          "адресатом), а потеря одного маячка не критична: следующий придёт "
          "через 3 с.", st_body),
        p("<b>4.5. Риски общего симметричного ключа.</b> Компрометация "
          "любого узла раскрывает ключ всей сети; нет прямой секретности "
          "(forward secrecy) и аутентификации узлов — держатель ключа может "
          "войти в сеть и выдавать себя за другого. Устранение: обмен "
          "ключами (Diffie-Hellman, сессионные/групповые ключи, E2EE) или "
          "PKI с сертификатами узлов, ротация ключей.", st_body),
        p("<b>4.6. Как проверить шифрование без исходников.</b> Перехватить "
          "трафик (Wireshark/tcpdump) и убедиться, что в потоке нет "
          "открытого текста: полезная нагрузка выглядит как высокоэнтропийный "
          "случайный набор байт и меняется при одинаковых сообщениях "
          "(уникальный nonce). Сравнение дампов двух одинаковых сообщений "
          "тоже показывает разный шифротекст (рисунок 5).", st_body),

        p("5. Репозиторий проекта", st_h),
        p(f"Исходный код, README (инструкция запуска и описание протокола), "
          f".gitignore и сценарии демо: <u>{repo_url}</u>", st_body),
    ]

    out = os.path.join(DOCS, "otchet.pdf")
    doc = SimpleDocTemplate(out, pagesize=A4,
                            leftMargin=42, rightMargin=42,
                            topMargin=42, bottomMargin=42,
                            title="MeshChat — отчёт по лабораторной работе")
    doc.build(story)
    return out


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo-url",
                        default="https://github.com/Ashot1z/meshchat")
    args = parser.parse_args()

    shots = make_screenshots()
    pdf = build_pdf(args.repo_url, shots)
    print("Скриншоты:", *(s[0] for s in shots), sep="\n  ")
    print("PDF:", pdf)


if __name__ == "__main__":
    main()