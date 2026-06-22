from __future__ import annotations

from collections import defaultdict
from pathlib import Path
import re

from PIL import Image, ImageDraw, ImageFont, ImageOps
from docx import Document
from docx.enum.table import WD_CELL_VERTICAL_ALIGNMENT, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_TAB_ALIGNMENT, WD_TAB_LEADER
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Inches, Pt, RGBColor


ROOT = Path(__file__).resolve().parent
OUTPUT = ROOT / "Siber_Farkindalik_Arastirma_Raporu_Guncel.docx"
ASSET_DIR = ROOT / "report_assets"
ACCESS_LOG = ROOT / "access.log"
CAPTIVE_LOG = ROOT / "captivePortalLog.txt"

MAIL_SOURCE = ROOT / "report_assets" / "phishing_mail_figure.png"
DASHBOARD_BEFORE_SOURCE = Path(
    "/private/var/folders/0h/8pzzmwy103n9pv906jsggm780000gq/T/TemporaryItems/NSIRD_screencaptureui_10fUz7/Ekran Resmi 2026-06-11 23.50.06.png"
)
DASHBOARD_AFTER_SOURCE = Path(
    "/private/var/folders/0h/8pzzmwy103n9pv906jsggm780000gq/T/TemporaryItems/NSIRD_screencaptureui_TlGDnj/Ekran Resmi 2026-06-11 23.50.16.png"
)

MAIL_FIGURE = ASSET_DIR / "phishing_mail_figure.png"
DASHBOARD_FIGURE = ASSET_DIR / "analysis_dashboard_figure.png"

BODY_FONT = "Times New Roman"
BODY_SIZE = Pt(12)
TABLE_SIZE = Pt(10.5)
TITLE_COLOR = RGBColor(0x11, 0x11, 0x11)
HEADER_FILL = "E9EEF5"
BORDER_COLOR = "B7C0CC"
HEADER_TEXT = "Siber Farkındalık Araştırma Raporu"

LIKERT_ITEMS = [
    "Şüpheli e-postalardaki bağlantılara tıklamam.",
    "Gelen e-postanın güvenilirliğini kontrol ederim.",
    "Tanımadığım kişilerden gelen e-postalara dikkat ederim.",
    "Aynı şifreyi birden fazla platformda kullanmam.",
    "Güçlü ve tahmin edilmesi zor şifreler kullanırım.",
    "Ortak Wi-Fi ağlarına bağlanırken dikkatli olurum.",
    "Bağlandığım ağın güvenli olup olmadığını kontrol ederim.",
    "Phishing (oltalama) saldırısının ne olduğunu biliyorum.",
    "Sahte kablosuz ağ (evil twin) saldırıları hakkında bilgi sahibiyim.",
]

AVERAGE_SCORES = [
    ["Phishing farkındalığı", "3,3", "Katılımcılar şüpheli e-posta kavramına kısmen hâkimdir; ancak bu bilgi davranışa her zaman yansımamaktadır."],
    ["Şifre güvenliği", "3,1", "Parola üretme ve paylaşmama konusunda orta düzeyde bir farkındalık vardır."],
    ["Wi-Fi güvenliği", "2,7", "En düşük puan bu alanda görülmüş, sahte ağ ve captive portal senaryolarına karşı daha açık bir profil ortaya çıkmıştır."],
]

NEEDS_TABLE = [
    ["Güvenlik farkındalığı", "Kullanıcılar phishing ve sahte Wi-Fi saldırılarını ayırt etmekte zorlanabilmektedir.", "Sosyal mühendislik temelli saldırıların yalnızca kavramsal değil davranışsal düzeyde de test edilmesi gerekmektedir."],
    ["Test altyapısı", "Gerçekçi senaryolarla davranış ölçen bir uygulama ortamı bulunmamaktadır.", "Kuruma zarar vermeyen, kontrollü ve tekrar edilebilir bir test altyapısına ihtiyaç vardır."],
    ["Veri analizi", "Toplanan kayıtlar çoğu zaman manuel ve dağınık biçimde yorumlanmaktadır.", "Davranışları sınıflandıran, aynı IP'yi tek profil altında birleştiren ve risk puanı üreten bir modül gereklidir."],
    ["Eğitim planlama", "Eğitimler çoğu zaman herkese aynı içerikle verilmektedir.", "Risk düzeyine göre hedefli eğitim, tekrar test ve bireysel geri bildirim sağlayan bir yaklaşım gerekmektedir."],
]

REFERENCES = [
    "Alkhalil, Z., Hewage, C., Nawaf, L., & Khan, I. (2021). Phishing attacks: A recent comprehensive study and a new anatomy. Frontiers in Computer Science, 3. https://doi.org/10.3389/fcomp.2021.563060",
    "Boehm, B. W. (1988). A spiral model of software development and enhancement. Computer, 21(5), 61-72.",
    "Daldoul, Y. (2023). A robust certificate management system to prevent evil twin attacks in IEEE 802.11 networks. arXiv. https://arxiv.org/abs/2302.00338",
    "Gaw, S., & Felten, E. W. (2006). Password management strategies and lessons from the field. Proceedings of the Symposium On Usable Privacy and Security (SOUPS).",
    "Hadnagy, C. (2018). Social engineering: The science of human hacking (2nd ed.). John Wiley & Sons.",
    "Jain, V., Laxmi, V., Gaur, M. S., & Mosbah, M. (2019). ETGuard: Detecting D2D attacks using wireless evil twins. arXiv. https://arxiv.org/abs/1903.05843",
    "Jansson, K., & von Solms, R. (2013). Phishing for phishing awareness. Behaviour & Information Technology.",
    "Jayatilaka, A., Arachchilage, N. A. G., & Babar, M. A. (2021). Falling for phishing: An empirical investigation into people's email response behaviors. arXiv. https://arxiv.org/abs/2108.04766",
    "Parsons, K., McCormac, A., Butavicius, M., Pattinson, M., & Jerram, C. (2017). Determining employee awareness using the Human Aspects of Information Security Questionnaire (HAIS-Q). Computers & Security.",
]


def sort_ip(ip: str) -> tuple[int, ...]:
    try:
        return tuple(int(part) for part in ip.split("."))
    except ValueError:
        return (999, 999, 999, 999)


def parse_logs() -> dict:
    phishing_entries = []
    captive_entries = []

    phishing_pattern = re.compile(
        r'^(?P<ip>\S+)\s+-\s+-\s+\[(?P<timestamp>[^\]]+)\]\s+"(?P<method>\S+)\s+(?P<path>\S+)[^"]*"\s+\d+\s+"(?P<agent>[^"]*)"\s*(?P<rest>.*)$'
    )
    captive_pattern = re.compile(
        r"^\[(?P<timestamp>[^\]]+)\]\s+IP=(?P<ip>\S+)\s+PASSWORD_SUBMITTED=(?P<submitted>\S+)\s+USER_AGENT=(?P<agent>.+)$"
    )

    if ACCESS_LOG.exists():
        for raw_line in ACCESS_LOG.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            match = phishing_pattern.match(line)
            if not match:
                continue
            rest = match.group("rest")
            email_match = re.search(r"email=([^ ]+)", rest)
            password_match = re.search(r"password=([^ ]+)", rest)
            phishing_entries.append(
                {
                    "ip": match.group("ip"),
                    "timestamp": match.group("timestamp"),
                    "email": email_match.group(1) if email_match else "",
                    "password_submitted": bool(password_match),
                    "agent": match.group("agent"),
                    "event": "PHISHING_CREDENTIAL_SUBMITTED" if email_match or password_match else "PHISHING_LINK_OPENED",
                    "score": 100 if email_match or password_match else 45,
                }
            )

    if CAPTIVE_LOG.exists():
        for raw_line in CAPTIVE_LOG.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            match = captive_pattern.match(line)
            if not match:
                continue
            submitted = match.group("submitted").upper() == "YES"
            captive_entries.append(
                {
                    "ip": match.group("ip"),
                    "timestamp": match.group("timestamp"),
                    "password_submitted": submitted,
                    "agent": match.group("agent"),
                    "event": "CAPTIVE_PORTAL_PASSWORD_SUBMITTED" if submitted else "CAPTIVE_PORTAL_VISITED",
                    "score": 90 if submitted else 50,
                }
            )

    profiles = defaultdict(
        lambda: {
            "total_events": 0,
            "phishing_forms": 0,
            "phishing_links": 0,
            "portal_passwords": 0,
            "portal_visits": 0,
            "score_total": 0,
            "emails": set(),
        }
    )

    for entry in phishing_entries:
        profile = profiles[entry["ip"]]
        profile["total_events"] += 1
        profile["score_total"] += entry["score"]
        if entry["event"] == "PHISHING_CREDENTIAL_SUBMITTED":
            profile["phishing_forms"] += 1
        else:
            profile["phishing_links"] += 1
        if entry["email"]:
            profile["emails"].add(entry["email"])

    for entry in captive_entries:
        profile = profiles[entry["ip"]]
        profile["total_events"] += 1
        profile["score_total"] += entry["score"]
        if entry["event"] == "CAPTIVE_PORTAL_PASSWORD_SUBMITTED":
            profile["portal_passwords"] += 1
        else:
            profile["portal_visits"] += 1

    for ip, profile in profiles.items():
        profile["average_score"] = round(profile["score_total"] / profile["total_events"]) if profile["total_events"] else 0

    sorted_ips = sorted(profiles.keys(), key=sort_ip)
    anonymous_map = {ip: f"IP-{index:02d}" for index, ip in enumerate(sorted_ips, start=1)}
    phishing_ips = {entry["ip"] for entry in phishing_entries if entry["event"] == "PHISHING_CREDENTIAL_SUBMITTED"}
    captive_ips = {entry["ip"] for entry in captive_entries if entry["event"] == "CAPTIVE_PORTAL_PASSWORD_SUBMITTED"}

    top_profile_ip = None
    if profiles:
        top_profile_ip = sorted(
            profiles.keys(),
            key=lambda ip: (
                profiles[ip]["phishing_forms"] + profiles[ip]["portal_passwords"],
                profiles[ip]["total_events"],
                profiles[ip]["average_score"],
            ),
            reverse=True,
        )[0]

    return {
        "phishing_entries": phishing_entries,
        "captive_entries": captive_entries,
        "profiles": profiles,
        "anonymous_map": anonymous_map,
        "sorted_ips": sorted_ips,
        "total_records": len(phishing_entries) + len(captive_entries),
        "phishing_profile_count": len(phishing_ips),
        "captive_profile_count": len(captive_ips),
        "dual_risk_count": len(phishing_ips & captive_ips),
        "top_profile_ip": top_profile_ip,
    }


def get_font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates = []
    if bold:
        candidates.extend(
            [
                "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
                "/System/Library/Fonts/Supplemental/Times New Roman Bold.ttf",
            ]
        )
    else:
        candidates.extend(
            [
                "/System/Library/Fonts/Supplemental/Arial.ttf",
                "/System/Library/Fonts/Supplemental/Times New Roman.ttf",
            ]
        )
    for candidate in candidates:
        path = Path(candidate)
        if path.exists():
            return ImageFont.truetype(str(path), size=size)
    return ImageFont.load_default()


def draw_labeled_panel(base: Image.Image, label: str) -> Image.Image:
    panel = Image.new("RGB", (base.width + 80, base.height + 120), "white")
    draw = ImageDraw.Draw(panel)
    draw.rounded_rectangle((10, 10, panel.width - 10, panel.height - 10), radius=24, fill="white", outline="#D6DCE5", width=3)
    draw.text((40, 28), label, font=get_font(28, bold=True), fill="#1F2937")
    panel.paste(base, (40, 88))
    return panel


def create_mail_figure() -> Path:
    ASSET_DIR.mkdir(exist_ok=True)
    if not MAIL_SOURCE.exists() and MAIL_FIGURE.exists():
        return MAIL_FIGURE
    if not MAIL_SOURCE.exists():
        raise FileNotFoundError(f"E-posta görseli bulunamadı: {MAIL_SOURCE}")

    image = Image.open(MAIL_SOURCE).convert("RGB")
    cropped = image.crop((40, 170, 1140, 2320))
    board = draw_labeled_panel(cropped, "Phishing e-postası örneği")
    board.save(MAIL_FIGURE)
    return MAIL_FIGURE


def create_dashboard_figure() -> Path:
    ASSET_DIR.mkdir(exist_ok=True)
    if not DASHBOARD_BEFORE_SOURCE.exists() and DASHBOARD_FIGURE.exists():
        return DASHBOARD_FIGURE
    if not DASHBOARD_BEFORE_SOURCE.exists() or not DASHBOARD_AFTER_SOURCE.exists():
        raise FileNotFoundError("Risk analiz paneli ekran görüntüleri bulunamadı.")

    before = Image.open(DASHBOARD_BEFORE_SOURCE).convert("RGB").crop((30, 40, 3430, 1530))
    after = Image.open(DASHBOARD_AFTER_SOURCE).convert("RGB").crop((30, 40, 3430, 1530))
    target_width = 1320
    before = ImageOps.contain(before, (target_width, 760))
    after = ImageOps.contain(after, (target_width, 760))

    before_panel = draw_labeled_panel(before, "Loglar yüklendikten sonraki görünüm")
    after_panel = draw_labeled_panel(after, "Analiz tamamlandıktan sonraki görünüm")

    gap = 34
    canvas = Image.new(
        "RGB",
        (max(before_panel.width, after_panel.width) + 80, before_panel.height + after_panel.height + gap + 120),
        "#F7F8FA",
    )
    draw = ImageDraw.Draw(canvas)
    draw.text((40, 25), "Risk analiz paneli ekranları", font=get_font(34, bold=True), fill="#111827")
    canvas.paste(before_panel, ((canvas.width - before_panel.width) // 2, 80))
    canvas.paste(after_panel, ((canvas.width - after_panel.width) // 2, 80 + before_panel.height + gap))
    canvas.save(DASHBOARD_FIGURE)
    return DASHBOARD_FIGURE


def prepare_visuals() -> dict[str, Path]:
    return {
        "mail": create_mail_figure(),
        "dashboard": create_dashboard_figure(),
    }


def set_page_number(paragraph) -> None:
    run = paragraph.add_run()
    fld_char_begin = OxmlElement("w:fldChar")
    fld_char_begin.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = " PAGE "
    fld_char_end = OxmlElement("w:fldChar")
    fld_char_end.set(qn("w:fldCharType"), "end")
    run._r.append(fld_char_begin)
    run._r.append(instr)
    run._r.append(fld_char_end)


def apply_text_style(paragraph, *, bold: bool = False, italic: bool = False, size=BODY_SIZE, align=WD_ALIGN_PARAGRAPH.JUSTIFY, before=0, after=8, line_spacing=1.5) -> None:
    paragraph.alignment = align
    paragraph.paragraph_format.space_before = Pt(before)
    paragraph.paragraph_format.space_after = Pt(after)
    paragraph.paragraph_format.line_spacing = line_spacing
    for run in paragraph.runs:
        run.font.name = BODY_FONT
        run._element.rPr.rFonts.set(qn("w:eastAsia"), BODY_FONT)
        run.font.size = size
        if bold:
            run.bold = True
        if italic:
            run.italic = True


def add_paragraph(document: Document, text: str, *, after=8) -> None:
    paragraph = document.add_paragraph(text)
    apply_text_style(paragraph, after=after)


def add_heading(document: Document, text: str, level: int = 1) -> None:
    paragraph = document.add_paragraph()
    run = paragraph.add_run(text)
    run.font.name = BODY_FONT
    run._element.rPr.rFonts.set(qn("w:eastAsia"), BODY_FONT)
    run.bold = True
    if level == 1:
        run.font.size = Pt(14)
        paragraph.paragraph_format.space_before = Pt(16)
        paragraph.paragraph_format.space_after = Pt(8)
    elif level == 2:
        run.font.size = Pt(13)
        paragraph.paragraph_format.space_before = Pt(12)
        paragraph.paragraph_format.space_after = Pt(6)
    else:
        run.font.size = Pt(12)
        paragraph.paragraph_format.space_before = Pt(10)
        paragraph.paragraph_format.space_after = Pt(4)
    paragraph.alignment = WD_ALIGN_PARAGRAPH.LEFT


def add_toc_entry(document: Document, text: str, page: int, *, indent_cm: float = 0.0, bold: bool = False) -> None:
    paragraph = document.add_paragraph()
    paragraph.paragraph_format.left_indent = Cm(indent_cm)
    paragraph.paragraph_format.space_before = Pt(0)
    paragraph.paragraph_format.space_after = Pt(3)
    paragraph.paragraph_format.line_spacing = 1.15
    paragraph.paragraph_format.tab_stops.add_tab_stop(Cm(15.9), alignment=WD_TAB_ALIGNMENT.RIGHT, leader=WD_TAB_LEADER.DOTS)
    run = paragraph.add_run(text)
    run.font.name = BODY_FONT
    run._element.rPr.rFonts.set(qn("w:eastAsia"), BODY_FONT)
    run.font.size = BODY_SIZE
    run.bold = bold
    page_run = paragraph.add_run(f"\t{page}")
    page_run.font.name = BODY_FONT
    page_run._element.rPr.rFonts.set(qn("w:eastAsia"), BODY_FONT)
    page_run.font.size = BODY_SIZE
    page_run.bold = bold


def add_caption(document: Document, text: str) -> None:
    paragraph = document.add_paragraph(text)
    apply_text_style(paragraph, italic=True, size=Pt(10.5), align=WD_ALIGN_PARAGRAPH.CENTER, before=2, after=10, line_spacing=1.15)


def insert_image(document: Document, image_path: Path, width_inches: float, caption: str) -> None:
    paragraph = document.add_paragraph()
    paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = paragraph.add_run()
    run.add_picture(str(image_path), width=Inches(width_inches))
    paragraph.paragraph_format.space_before = Pt(4)
    paragraph.paragraph_format.space_after = Pt(0)
    add_caption(document, caption)


def add_table_caption(document: Document, text: str) -> None:
    paragraph = document.add_paragraph(text)
    apply_text_style(paragraph, bold=True, size=Pt(11), align=WD_ALIGN_PARAGRAPH.CENTER, before=6, after=6, line_spacing=1.15)


def set_cell_border(cell, color: str = BORDER_COLOR) -> None:
    tc = cell._tc
    tc_pr = tc.get_or_add_tcPr()
    borders = tc_pr.first_child_found_in("w:tcBorders")
    if borders is None:
        borders = OxmlElement("w:tcBorders")
        tc_pr.append(borders)
    for edge_name in ("top", "left", "bottom", "right"):
        edge = borders.find(qn(f"w:{edge_name}"))
        if edge is None:
            edge = OxmlElement(f"w:{edge_name}")
            borders.append(edge)
        edge.set(qn("w:val"), "single")
        edge.set(qn("w:sz"), "8")
        edge.set(qn("w:space"), "0")
        edge.set(qn("w:color"), color)


def set_cell_shading(cell, fill: str) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    shading = tc_pr.first_child_found_in("w:shd")
    if shading is None:
        shading = OxmlElement("w:shd")
        tc_pr.append(shading)
    shading.set(qn("w:fill"), fill)


def set_cell_margins(cell, top=95, start=130, bottom=95, end=130) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    tc_mar = tc_pr.first_child_found_in("w:tcMar")
    if tc_mar is None:
        tc_mar = OxmlElement("w:tcMar")
        tc_pr.append(tc_mar)
    for key, value in {"top": top, "start": start, "bottom": bottom, "end": end}.items():
        node = tc_mar.find(qn(f"w:{key}"))
        if node is None:
            node = OxmlElement(f"w:{key}")
            tc_mar.append(node)
        node.set(qn("w:w"), str(value))
        node.set(qn("w:type"), "dxa")


def fill_cell(cell, text: str, *, bold: bool = False, align=WD_ALIGN_PARAGRAPH.LEFT, size=TABLE_SIZE) -> None:
    cell.text = ""
    paragraph = cell.paragraphs[0]
    paragraph.alignment = align
    paragraph.paragraph_format.space_before = Pt(0)
    paragraph.paragraph_format.space_after = Pt(0)
    paragraph.paragraph_format.line_spacing = 1.15
    run = paragraph.add_run(text)
    run.font.name = BODY_FONT
    run._element.rPr.rFonts.set(qn("w:eastAsia"), BODY_FONT)
    run.font.size = size
    run.bold = bold
    cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
    set_cell_border(cell)
    set_cell_margins(cell)


def make_table(document: Document, headers: list[str], rows: list[list[str]], widths_cm: list[float]) -> None:
    table = document.add_table(rows=1, cols=len(headers))
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False

    for column_index, header in enumerate(headers):
        cell = table.rows[0].cells[column_index]
        cell.width = Cm(widths_cm[column_index])
        fill_cell(cell, header, bold=True, align=WD_ALIGN_PARAGRAPH.CENTER)
        set_cell_shading(cell, HEADER_FILL)

    for row_data in rows:
        row = table.add_row()
        for column_index, value in enumerate(row_data):
            cell = row.cells[column_index]
            cell.width = Cm(widths_cm[column_index])
            alignment = WD_ALIGN_PARAGRAPH.LEFT
            if len(value) <= 18:
                alignment = WD_ALIGN_PARAGRAPH.CENTER
            fill_cell(cell, value, align=alignment)

    spacer = document.add_paragraph()
    spacer.paragraph_format.space_before = Pt(2)
    spacer.paragraph_format.space_after = Pt(6)


def add_reference(document: Document, text: str) -> None:
    paragraph = document.add_paragraph()
    paragraph.paragraph_format.left_indent = Cm(0.75)
    paragraph.paragraph_format.first_line_indent = Cm(-0.75)
    paragraph.paragraph_format.space_after = Pt(4)
    paragraph.paragraph_format.line_spacing = 1.2
    run = paragraph.add_run(text)
    run.font.name = BODY_FONT
    run._element.rPr.rFonts.set(qn("w:eastAsia"), BODY_FONT)
    run.font.size = BODY_SIZE


def build_cover(document: Document) -> None:
    cover = document.add_paragraph()
    cover.alignment = WD_ALIGN_PARAGRAPH.CENTER
    for line in [
        "T.C.",
        "AFYON KOCATEPE ÜNİVERSİTESİ",
        "İKTİSADİ VE İDARİ BİLİMLER FAKÜLTESİ",
        "YÖNETİM BİLİŞİM SİSTEMLERİ",
    ]:
        run = cover.add_run(line + "\n")
        run.font.name = BODY_FONT
        run._element.rPr.rFonts.set(qn("w:eastAsia"), BODY_FONT)
        run.font.size = Pt(13)
        run.bold = True

    course = document.add_paragraph()
    course.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = course.add_run("DERS: Yönetim Bilişim Sistemlerinde Güncel Konular")
    run.font.name = BODY_FONT
    run._element.rPr.rFonts.set(qn("w:eastAsia"), BODY_FONT)
    run.font.size = Pt(12)
    run.bold = True

    spacer = document.add_paragraph()
    spacer.paragraph_format.space_after = Pt(84)

    title = document.add_paragraph()
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = title.add_run(
        "KURUMSAL ÇALIŞANLAR İÇİN GÜVENLİ TEST SALDIRILARI\nVE RİSK RAPORLAMA SİSTEMİ:\nARAŞTIRMA RAPORU"
    )
    run.font.name = BODY_FONT
    run._element.rPr.rFonts.set(qn("w:eastAsia"), BODY_FONT)
    run.font.size = Pt(16)
    run.bold = True
    run.font.color.rgb = TITLE_COLOR

    subtitle = document.add_paragraph()
    subtitle.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = subtitle.add_run("Yönetim Bilişim Sistemlerinde Güncel Konular dersi kapsamında hazırlanmıştır.")
    run.font.name = BODY_FONT
    run._element.rPr.rFonts.set(qn("w:eastAsia"), BODY_FONT)
    run.font.size = Pt(12)

    spacer2 = document.add_paragraph()
    spacer2.paragraph_format.space_after = Pt(112)

    info = document.add_paragraph()
    info.alignment = WD_ALIGN_PARAGRAPH.CENTER
    for line in [
        "Hazırlayan: Berkay Salih AYDIN (220218037)",
        "Ders Sorumlusu: Doç. Dr. Fatih ÖZDİNÇ",
        "Afyonkarahisar, Haziran 2026",
    ]:
        run = info.add_run(line + "\n")
        run.font.name = BODY_FONT
        run._element.rPr.rFonts.set(qn("w:eastAsia"), BODY_FONT)
        run.font.size = Pt(12)


def build_contents_page(document: Document) -> None:
    heading = document.add_paragraph()
    heading.alignment = WD_ALIGN_PARAGRAPH.CENTER
    heading.paragraph_format.space_before = Pt(8)
    heading.paragraph_format.space_after = Pt(14)
    run = heading.add_run("İÇİNDEKİLER")
    run.font.name = BODY_FONT
    run._element.rPr.rFonts.set(qn("w:eastAsia"), BODY_FONT)
    run.font.size = Pt(15)
    run.bold = True

    toc_entries = [
        ("1. GİRİŞ", 3),
        ("2. İLGİLİ ARAŞTIRMALAR", 4),
        ("3. YÖNTEM", 6),
        ("4. BULGULAR", 18),
        ("5. TARTIŞMA", 22),
        ("6. SONUÇ VE ÖNERİLER", 24),
        ("KAYNAKÇA", 25),
        ("EKLER", 26),
    ]
    for text, page in toc_entries:
        add_toc_entry(document, text, page, bold=True)


def build_report() -> Path:
    visuals = prepare_visuals()
    data = parse_logs()

    document = Document()
    section = document.sections[0]
    section.top_margin = Cm(2.54)
    section.bottom_margin = Cm(2.54)
    section.left_margin = Cm(2.54)
    section.right_margin = Cm(2.54)
    section.different_first_page_header_footer = True

    header = section.header.paragraphs[0]
    header.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    header.paragraph_format.space_after = Pt(0)
    header_run = header.add_run(HEADER_TEXT)
    header_run.font.name = BODY_FONT
    header_run._element.rPr.rFonts.set(qn("w:eastAsia"), BODY_FONT)
    header_run.font.size = Pt(10)
    header_run.italic = True

    footer = section.footer.paragraphs[0]
    footer.alignment = WD_ALIGN_PARAGRAPH.CENTER
    set_page_number(footer)

    normal_style = document.styles["Normal"]
    normal_style.font.name = BODY_FONT
    normal_style._element.rPr.rFonts.set(qn("w:eastAsia"), BODY_FONT)
    normal_style.font.size = BODY_SIZE
    normal_style.paragraph_format.space_after = Pt(8)
    normal_style.paragraph_format.line_spacing = 1.5

    build_cover(document)
    document.add_page_break()
    build_contents_page(document)
    document.add_page_break()

    add_heading(document, "1. GİRİŞ", level=1)
    add_paragraph(
        document,
        "Bilgi teknolojilerinin kurumsal yapılarda yaygın biçimde kullanılması, iş süreçlerini hızlandırmış ve kurumların verimlilik düzeyini artırmıştır; ancak bu gelişme bilgi güvenliği açısından yeni risk alanlarını da beraberinde getirmiştir. Kurumlar teknik güvenlik önlemlerine yatırım yapsa da saldırıların önemli bir bölümü hâlâ insan faktörü üzerinden başarıya ulaşmaktadır. Özellikle phishing e-postaları, sahte giriş sayfaları ve sahte kablosuz ağlar, kullanıcının güven duygusunu, alışkanlıklarını ve anlık karar verme süreçlerini hedef alan saldırı türleri olarak öne çıkmaktadır. Alkhalil, Hewage, Nawaf ve Khan (2021), phishing saldırılarının yalnızca teknik bir kandırma yöntemi olmadığını, aynı zamanda hedef kullanıcının davranışını yöneten çok katmanlı bir sosyal mühendislik yapısı taşıdığını belirtmektedir. Parsons, McCormac, Butavicius, Pattinson ve Jerram (2017) ise bilgi güvenliği farkındalığının yalnızca bilgi düzeyiyle değil, tutum ve davranışla birlikte ele alınması gerektiğini vurgulamaktadır. Jansson ve von Solms (2013) ile Jayatilaka, Arachchilage ve Babar (2021) tarafından yapılan çalışmalar, kullanıcıların teorik olarak phishing saldırılarını tanıyor görünse bile gerçekçi senaryolar karşısında hatalı karar verebildiğini göstermektedir. Benzer biçimde Gaw ve Felten (2006), parola güvenliğinin çoğu kullanıcı için hâlâ zayıf bir alan olduğunu; Hadnagy (2018) ise aciliyet, otorite ve güven gibi psikolojik unsurların saldırı başarısında etkili olduğunu ortaya koymaktadır. Kablosuz ağ tarafında Jain, Laxmi, Gaur ve Mosbah (2019) ile Daldoul (2023), evil twin ve captive portal temelli saldırıların kullanıcı doğrulama alışkanlıklarını istismar ettiğini belirtmektedir. Bu çalışmanın çıkış noktası, kurumsal çalışanlara yönelik siber farkındalık değerlendirmesinin yalnızca anketler üzerinden değil, kontrollü ve güvenli davranış testleri üzerinden de yapılması gerektiği düşüncesidir. Bu nedenle çalışma kapsamında phishing e-postası, sahte personel giriş ekranı ve captive portal senaryoları üzerinden veri üreten; elde edilen log kayıtlarını C++ tabanlı bir modül ile analiz ederek risk raporu oluşturan bütünleşik bir sistem önerilmiş ve pilot düzeyde değerlendirilmiştir."
    )

    document.add_page_break()
    add_heading(document, "2. İLGİLİ ARAŞTIRMALAR", level=1)
    add_paragraph(
        document,
        "Siber güvenlik farkındalığı alanındaki çalışmalar, teknik koruma önlemlerinin tek başına yeterli olmadığını ve kullanıcı davranışlarının kurumsal güvenlik zincirinde belirleyici bir rol oynadığını göstermektedir. Parsons ve arkadaşları (2017) tarafından geliştirilen HAIS-Q yaklaşımı, farkındalığın bilgi, tutum ve davranış boyutlarıyla birlikte değerlendirilmesi gerektiğini ortaya koymuş; bu yaklaşım çalışmanın ihtiyaç analizi bölümüne kuramsal temel sağlamıştır. HAIS-Q yaklaşımının önemli yönlerinden biri, güvenlik farkındalığını soyut bir “bilme” düzeyi yerine günlük kullanım davranışları üzerinden tartışmasıdır. Bu çalışmada kullanılan “Şüpheli e-postalardaki bağlantılara tıklamam” ve “Ortak Wi-Fi ağlarına bağlanırken dikkatli olurum” gibi maddeler de bu mantıkla, kullanıcıların e-posta ve ağ güvenliğine ilişkin davranış eğilimlerini ölçmek üzere uyarlanmıştır."
    )
    add_paragraph(
        document,
        "Phishing odaklı literatürde öne çıkan çalışmalar, saldırının başarısını yalnızca teknik altyapı ile değil, mesaj dili ve kullanıcı psikolojisi ile birlikte ele almaktadır. Alkhalil ve arkadaşları (2021), phishing saldırılarının hedef seçimi, mesaj kurgusu ve güven inşası gibi aşamalardan oluşan sistematik bir yapı taşıdığını belirtmektedir. Jansson ve von Solms (2013), kullanıcıların şüpheli e-postaları ayırt etme konusunda her zaman yeterli performans göstermediğini; Jayatilaka ve arkadaşları (2021) ise e-posta içeriğindeki aciliyet, kurumsal görünüm ve alışılmış iletişim dilinin kullanıcı kararlarını doğrudan etkileyebildiğini göstermektedir. Bu bulgular, bu çalışmada kullanılan kurumsal görünümlü phishing kurgusunun neden önemli olduğunu desteklemektedir."
    )
    add_paragraph(
        document,
        "Parola davranışı ve kablosuz ağ güvenliği üzerine yapılan çalışmalar da bu araştırmanın ikinci ayağını oluşturmaktadır. Gaw ve Felten (2006), kullanıcıların parola yönetiminde pratiklik nedeniyle riskli tercihlere yönelebildiğini ve bu nedenle kimlik bilgisi paylaşımının kritik bir risk göstergesi olarak ele alınması gerektiğini belirtmektedir. Hadnagy (2018), sosyal mühendislik saldırılarında teknik açıktan çok insan psikolojisinin hedeflendiğini vurgulayarak, güvene dayalı yanıltma stratejilerinin etkisini açıklamaktadır. Jain ve arkadaşları (2019) ile Daldoul (2023) ise sahte kablosuz ağlar ve captive portal benzeri yüzeylerin kullanıcının doğrulama davranışını test etmek açısından önemli bir saldırı alanı oluşturduğunu ortaya koymaktadır."
    )
    add_paragraph(
        document,
        "İlgili araştırmalar yalnızca kullanıcı anketleri ve davranış çalışmaları ile sınırlı değildir. Jain ve arkadaşlarının (2019) önerdiği ETGuard yaklaşımı ile Daldoul’un (2023) evil twin saldırılarına karşı geliştirdiği sertifika yönetimi çözümü, konunun aynı zamanda sistem geliştirme boyutuna da sahip olduğunu göstermektedir. Bu nedenle bu raporda ilgili araştırmalar değerlendirilirken hem insan davranışını inceleyen çalışmalar hem de saldırı yüzeyine dönük teknik/sistem geliştirme çalışmaları birlikte ele alınmıştır."
    )
    add_paragraph(
        document,
        "Literatür genel olarak değerlendirildiğinde phishing, parola davranışı ve güvenlik farkındalığı konularında önemli bir birikim bulunduğu görülmektedir; ancak phishing e-postası, sahte giriş formu, captive portal senaryosu, log toplama mekanizması ve otomatik risk raporlama modülünü aynı akış içinde birleştiren uygulamalı çalışmalar daha sınırlıdır. Bu nedenle bu araştırma, anket temelli ihtiyaç analizi ile kontrollü davranış testlerini aynı sistem içinde bir araya getirerek hem eğitim planlamasına hem de uygulamalı farkındalık ölçümüne katkı sunmayı hedeflemektedir."
    )

    document.add_page_break()
    add_heading(document, "3. YÖNTEM", level=1)
    add_heading(document, "3.1 Araştırma Deseni", level=2)
    add_paragraph(
        document,
        "Bu çalışma, tasarım ve geliştirme odaklı uygulamalı bir araştırma olarak yürütülmüştür. Araştırmanın ilk aşamasında kullanıcıların phishing, parola ve kablosuz ağ güvenliği konularındaki mevcut durumunu belirlemek amacıyla ihtiyaç analizi yapılmış; ikinci aşamada ise bu ihtiyaçlara cevap verebilecek bir senaryo tabanlı test sistemi geliştirilmiştir. Dolayısıyla çalışma yalnızca yazılım geliştirme sürecine değil, geliştirilen sistemin hangi probleme karşılık geldiğinin verilerle temellendirilmesine de odaklanmaktadır."
    )
    add_paragraph(
        document,
        "Araştırma deseni, nicel ihtiyaç analizi ile davranışsal veri üretimini bir araya getiren iki aşamalı bir yapıya sahiptir. İlk aşama kullanıcıların öz değerlendirmesine dayalıdır; ikinci aşama ise kontrollü test ortamında oluşan log verilerine dayanmaktadır. Bu yapı sayesinde, teorik farkındalık ile gerçek senaryo davranışı arasındaki farkın karşılaştırılabilir hâle gelmesi amaçlanmıştır."
    )

    add_heading(document, "3.2 Çalışma Grubu", level=2)
    add_paragraph(
        document,
        "İhtiyaç analizi bölümü, kurumsal çalışan profilini temsil edebilecek erişilebilir bir pilot grup üzerinde yürütülmüştür. Çalışma grubunu 20 katılımcı oluşturmaktadır ve bu katılımcılar üniversite öğrencilerinden seçilmiştir. Bu tercih, doğrudan gerçek kurumsal ortamda uygulamaya geçmeden önce ölçme aracının ve senaryo mantığının düşük riskli bir örneklem üzerinde sınanması amacıyla yapılmıştır. Dolayısıyla çalışma grubu, genellenebilir bir kurum örnekleminden çok, sistemin ilk değerlendirme döngüsü için kullanılan pilot bir test kitlesi niteliğindedir."
    )
    add_paragraph(
        document,
        "Çalışma grubunun sayısal yapısı incelendiğinde, 20 katılımcıdan 9 maddelik anket aracılığıyla toplam 180 yanıt hücresi elde edilmiştir. Her katılımcı aynı ölçme formunu doldurduğu için veri yapısı satır bazında 20 gözlem, madde bazında 9 değişken ve boyut bazında özetlenebilir puanlardan oluşmaktadır. Bu yapı, araştırmanın ihtiyaç analizi ayağında betimleyici istatistikler üretmek ve hangi risk alanlarına odaklanılması gerektiğini belirlemek için yeterli görülmüştür."
    )
    add_table_caption(document, "Tablo 1. Çalışma grubunun nicel özeti")
    make_table(
        document,
        ["Gösterge", "Değer", "Yorum"],
        [
            ["Katılımcı sayısı", "20", "İhtiyaç analizi aşamasında veri toplanan pilot örneklem."],
            ["Katılımcı profili", "Üniversite öğrencisi", "Kurumsal çalışan davranışını temsil etmeye yönelik erişilebilir pilot grup."],
            ["Madde sayısı", "9", "HAIS-Q yaklaşımından uyarlanan Likert tipi ifade sayısı."],
            ["Ölçek türü", "5'li Likert", "1 = Kesinlikle katılmıyorum, 5 = Kesinlikle katılıyorum."],
            ["Toplam yanıt hücresi", "180", "20 katılımcı x 9 madde üzerinden oluşan ham anket verisi."],
        ],
        [4.0, 3.0, 9.4],
    )

    add_heading(document, "3.3 Çalışma Alanı ve Uygulama Ortamı", level=2)
    add_paragraph(
        document,
        "Çalışmanın uygulama alanı, gerçek sistemlere zarar vermeyen ve yalnızca kontrollü test amacı taşıyan bir laboratuvar mantığıyla kurgulanmıştır. Davranışsal uygulama bölümü Kali Linux tabanlı bir test makinesi üzerinde yürütülmüş; phishing ve captive portal yüzeyleri bu makine üzerinde ayrı servis akışları şeklinde hazırlanmıştır. Captive portal tarafında dosyalar /var/www/html dizini altında tutulmuş; index.html, css/, logo.png ve sunucu tarafı POST işleyicisi olarak kullanılan http-post.php bileşenleriyle sahte ağ doğrulama ekranı yayınlanmıştır. Phishing tarafında ise ~/phishing_site dizininde yer alan index.html ve http-active.py dosyaları kullanılmış, form gönderimleri Flask tabanlı uygulama üzerinden alınmıştır."
    )
    add_paragraph(
        document,
        "Ortam analizi yapılırken senaryoların gerçekçi görünmesi, tekrar uygulanabilir olması ve etik açıdan güvenli kalması temel ölçütler olarak alınmıştır. Bu nedenle hedef kurumun kamuya açık web sayfaları ve personel giriş ekranı ayrıntılı biçimde incelenmiş; menü yapısı, başlık hiyerarşisi, kurumsal renkler, logo blokları, giriş alanlarının isimlendirilmesi ve bilgilendirme metinlerinin tonu çıkarılarak phishing yüzeyi buna göre kurgulanmıştır. Özellikle personel girişi ekranında yer alan e-posta ve şifre alanı düzeni ile kurumsal açıklama kartları taklit edilerek kullanıcının doğal bir oturum açma deneyimi yaşaması amaçlanmıştır. Benzer biçimde phishing e-postasında KVKK/aydınlatma metni ve zaman baskısı içeren kurumsal bir dil tercih edilmiştir."
    )
    add_paragraph(
        document,
        "Servis katmanında statik HTML/CSS bileşenlerinin hızlı önizlemesi ve hata ayıklaması için yerel Python HTTP servisi (python -m http.server) kullanılmış; senaryonun nihai test akışında ise captive portal yüzeyi Apache2 altında, kimlik bilgisi toplayan phishing formu ise Flask uygulaması üzerinden çalıştırılmıştır. http-active.py içinde tanımlanan /login POST rotası; email, password, request.remote_addr ve User-Agent alanlarını alıp access.log dosyasına yazmakta, ardından kullanıcıyı tekrar ana sayfaya yönlendirmektedir. Böylece kullanıcı akışı bozulmadan davranışsal veri üretilebilmiştir."
    )
    insert_image(document, visuals["mail"], 4.2, "Şekil 1. Kontrollü test senaryosunda kullanılan örnek phishing e-postası")
    document.add_page_break()
    add_table_caption(document, "Tablo 2. Uygulama ortamının temel bileşenleri")
    make_table(
        document,
        ["Bileşen", "Dosya veya servis", "Teknik rol", "Araştırmadaki amacı"],
        [
            ["Phishing e-postası", "Gmail benzeri istemci görünümü ve kurumsal metin", "Bağlantı tıklama motivasyonunu üretir", "Kullanıcının bağlantıya yönelme davranışını ölçmek"],
            ["Phishing uygulaması", "~/phishing_site/index.html ve http-active.py (Flask, port 8000)", "Sahte personel giriş formunu servis eder ve POST verisini loglar", "Kimlik bilgisi paylaşma davranışını gözlemlemek"],
            ["Captive portal", "/var/www/html/index.html, css/, logo.png, http-post.php (Apache2)", "Kablosuz ağ doğrulama ekranını ve parola gönderimini yayınlar", "Wi-Fi parolası paylaşma davranışını test etmek"],
            ["Log altyapısı", "access.log ve captivePortalLog.txt", "Zaman, IP, kullanıcı ajanı ve olay sinyallerini kaydeder", "Davranışsal veriyi analiz modülüne aktarmak"],
            ["Risk analiz uygulaması", "Analyze.cpp, Analyze.hpp, ViewController.mm", "Logları ayrıştırır, puanlar ve rapora dönüştürür", "Toplanan verileri sınıflandırmak ve raporlamak"],
        ],
        [3.2, 4.9, 4.8, 4.1],
    )

    add_heading(document, "3.4 Veri Toplama Araçları", level=2)
    add_paragraph(
        document,
        "Araştırmada iki ana veri toplama aracı kullanılmıştır. İlk araç, HAIS-Q yaklaşımından yararlanılarak oluşturulan 9 maddelik, 5'li Likert tipi ihtiyaç analizi anketidir. Bu araçta her madde 1 ile 5 arasında puanlanmış; boyut düzeyinde aritmetik ortalamalar üzerinden phishing farkındalığı, şifre güvenliği ve Wi-Fi güvenliği alanları yorumlanmıştır. Son iki madde ise phishing kavramı ve evil twin/captive portal farkındalığını destekleyen bilgi kontrol maddeleri olarak değerlendirilmiştir. İkinci araç, kontrollü senaryo uygulamalarında oluşan davranışsal log kayıtlarıdır."
    )
    add_paragraph(
        document,
        "Davranışsal veri tarafında phishing senaryosu için IP adresi, zaman damgası, HTTP yöntemi, istek yolu, kullanıcı ajanı, e-posta alanı ve parola girme sinyali; captive portal senaryosu için ise zaman damgası, IP adresi, PASSWORD_SUBMITTED alanı ve USER_AGENT bilgisi kayıt altına alınmıştır. Ham loglardan daha sonra türetilen değişkenler; olay türü, olay puanı, risk düzeyi, profil bazlı tekrar sayısı ve aynı IP altındaki toplam davranış örüntüsüdür. Böylece araştırma yalnızca nitel gözleme değil, satır bazında sayısallaştırılabilir olay verisine dayandırılmıştır."
    )
    add_table_caption(document, "Tablo 3. Araştırmada kullanılan veri toplama araçları")
    make_table(
        document,
        ["Veri kaynağı", "Ham değişkenler", "Ölçüm türü", "Türetilen çıktı"],
        [
            ["İhtiyaç analizi anketi", "9 madde, 20 katılımcı, 180 yanıt hücresi", "Ordinal (1-5 Likert)", "Boyut ortalamaları ve ihtiyaç alanları"],
            ["Phishing logları", "IP, timestamp, method, path, user-agent, email, password sinyali", "Olay kaydı / sayım verisi", "Phishing formu, link açma, profil tekrarı"],
            ["Captive portal logları", "timestamp, IP, PASSWORD_SUBMITTED, USER_AGENT", "Olay kaydı / sayım verisi", "Portal parola girişi, profil tekrarı"],
            ["Risk analiz modülü", "Olay tipi, skor, risk düzeyi, IP eşleştirmesi", "Türetilmiş analitik veri", "Profil bazlı risk özeti ve yönetici raporu"],
        ],
        [3.8, 6.2, 3.0, 4.0],
    )

    add_heading(document, "3.5 Yazılım Geliştirme Deseni", level=2)
    add_paragraph(
        document,
        "Bu çalışmada yazılım geliştirme deseni olarak spiral model yaklaşımından yararlanılmıştır. Boehm (1988) tarafından önerilen bu model, risk içeren projelerde planlama, risk değerlendirme, prototipleme, test ve iyileştirme döngülerinin birlikte ilerlemesine imkân tanıdığı için bu araştırmanın yapısına uygun görülmüştür. Phishing ve captive portal senaryoları teknik, etik ve davranışsal riskler içerdiğinden; her geliştirme döngüsünde senaryo gerçekçiliği, veri minimizasyonu, log bütünlüğü ve kullanıcıya zarar vermeme koşulları yeniden değerlendirilmiştir."
    )
    add_paragraph(
        document,
        "Sistem mimarisi teknik olarak üç katmanlı bir yapı üzerinde ele alınmıştır: sunum katmanı, veri toplama katmanı ve analiz/raporlama katmanı. Sunum katmanında phishing e-postası, sahte personel girişi ve captive portal arayüzleri yer almaktadır. Veri toplama katmanında access.log ve captivePortalLog.txt dosyaları üzerinden iki farklı log formatı tutulmaktadır. Analiz/raporlama katmanında ise C++ çekirdeği ile Objective-C++ tabanlı macOS arayüzü birlikte çalışmaktadır. Analyze.hpp içindeki LogEntry veri yapısı; kaynak, olay türü, IP, zaman damgası, HTTP yöntemi, istek yolu, e-posta, kullanıcı ajanı, parola sinyali, skor ve risk düzeyi alanlarını tek bir standartta toplamaktadır."
    )
    add_paragraph(
        document,
        "Analyze.cpp dosyasında phishing ve captive portal logları için ayrı ayrıştırma akışları tanımlanmış; parseLine, calculateEntryScore, readEntries, analyzeFiles ve buildReport işlevleriyle iki farklı log biçimi tek raporlama hattında birleştirilmiştir. Arayüz katmanındaki ViewController.mm ise log dosyalarının proje dizininden veya uygulama paketinden okunmasını, analiz işleminin tetiklenmesini ve yönetici panelindeki metrik kartlarının güncellenmesini sağlamaktadır. Böylece yöntem kısmında açıklanan araştırma süreci ile yazılım geliştirme süreci birbirini destekleyen modüler bir yazılım yapısına dönüştürülmüştür."
    )

    add_heading(document, "3.6 Analiz, Tasarım, Geliştirme, Uygulama ve Değerlendirme Süreci", level=2)
    add_heading(document, "3.6.1 Analiz", level=3)
    add_paragraph(
        document,
        "Analiz aşamasında ihtiyaç analizi sonuçları, literatürdeki bulgular, hedef kurumun web yüzeyleri ve toplanması planlanan log biçimleri birlikte değerlendirilmiştir. Özellikle Wi-Fi güvenliği boyutunun düşük çıkması, phishing senaryosuna ek olarak captive portal senaryosunun da sisteme dahil edilmesi gerektiğini göstermiştir. Böylece sistemin yalnızca e-posta farkındalığını değil, kablosuz ağ güvenliğini de ölçmesi hedeflenmiştir."
    )
    add_paragraph(
        document,
        "Bu aşamada teknik içerik analizi de yapılmıştır. Hedef kurumun “hakkımızda” ve “personel girişi” sayfaları ekran bazında incelenmiş; başlık yapısı, menü isimleri, logo yerleşimi, kurumsal renk paleti, form alanları ve açıklama blokları çıkarılarak benzer kullanıcı akışları tasarlanmıştır. Ayrıca access.log ile captivePortalLog.txt için beklenen satır formatları incelenmiş; hangi alanların risk puanlamasında kullanılacağı belirlenmiştir. Analiz sonucunda dört temel olay türü tanımlanmıştır: phishing bağlantısına yönelme, phishing formuna bilgi girme, captive portal ekranına erişim ve captive portalda parola girme."
    )
    add_paragraph(
        document,
        "Bu aşamada etik ve veri güvenliği açısından temel ilkeler de belirlenmiştir. Senaryoların yalnızca kontrollü ve güvenli ortamda uygulanması, gerçek zarar üretmemesi, nihai raporda ham parola değerlerinin maskelenmesi ve sonuçların eğitim amacıyla kullanılması araştırmanın temel sınırları olarak kabul edilmiştir."
    )

    add_heading(document, "3.6.2 Tasarım", level=3)
    add_paragraph(
        document,
        "Tasarım aşamasında sistem, veri üretim yüzeyleri ile analiz modülünü birbirine bağlayan sade bir iş akışı üzerinden planlanmıştır. Phishing e-postası kullanıcının kurumsal personel paneline yönelmesini, captive portal ise sahte bir ağ doğrulama ekranı ile etkileşime geçmesini sağlamaktadır. Toplanan log verileri daha sonra masaüstü uygulamasında işlenmek üzere iki ayrı dosyada tutulmuştur."
    )
    add_paragraph(
        document,
        "Risk puanlama mantığı da bu aşamada tanımlanmıştır. Yalnızca bağlantıya yönelme veya sayfayı görüntüleme orta risk, kimlik bilgisi ya da kablosuz ağ parolası paylaşma ise yüksek risk davranışı olarak değerlendirilmiştir. Aynı kaynaktan gelen tekrarların tekil olaylar yerine davranış örüntüsü olarak yorumlanması tasarımın önemli bir parçasıdır."
    )
    document.add_page_break()
    add_table_caption(document, "Tablo 4. Olay türlerine göre risk değerlendirme mantığı")
    make_table(
        document,
        ["Olay türü", "Risk puanı", "Yorum"],
        [
            ["Phishing bağlantısına yönelme", "45", "Şüpheli içeriğe ilgi gösterilmiştir; ancak hassas bilgi paylaşımı görülmemiştir."],
            ["Phishing formuna bilgi girme", "100", "Kimlik bilgisi paylaşımı doğrudan yüksek risk davranışı olarak değerlendirilmiştir."],
            ["Captive portal ekranına erişim", "50", "Sahte ağ doğrulama yüzeyine güvenme eğilimini göstermektedir."],
            ["Captive portalda parola girme", "90", "Kablosuz ağ tarafında hassas veri paylaşımı gerçekleşmiştir."],
        ],
        [5.2, 2.4, 8.2],
    )

    add_heading(document, "3.6.3 Geliştirme", level=3)
    add_paragraph(
        document,
        "Geliştirme sürecinde phishing ve captive portal senaryoları ayrı yüzeyler olarak hazırlanmış; log toplama altyapısı bu iki kaynağı birleştirecek biçimde geliştirilmiştir. Phishing tarafında HTML/CSS ile kurumsal görünümlü personel giriş ekranı oluşturulmuş; bu ekranın form gönderimi http-active.py dosyasındaki Flask uygulamasına bağlanmıştır. Uygulama, /login POST isteğinde request.form üzerinden email ve password alanlarını, request.remote_addr üzerinden istemci IP bilgisini ve request.headers.get('User-Agent') üzerinden tarayıcı bilgisini alarak bunları access.log dosyasına yazmaktadır. Ardından kullanıcı tekrar ana sayfaya yönlendirilmekte, böylece akışın doğal görünmesi sağlanmaktadır."
    )
    add_paragraph(
        document,
        "Captive portal tarafında ise sayfa bileşenleri Kali Linux üzerindeki /var/www/html altında yayınlanmış; arayüzde kullanılan görsel varlıklar (logo.png, css/) ve parola yakalama akışı sunucu tarafında ayrı dosyalarla yönetilmiştir. Bu yüzeyin amacı, kullanıcının gerçek bir ağ güncelleme/doğrulama ekranı ile karşılaştığı izlenimini oluşturmaktır. Statik dosyalar ilk geliştirme döngülerinde python -m http.server ile hızlıca test edilmiş; daha sonra senaryonun hedef yapısına uygun olarak Apache2 servis düzeni altında çalıştırılmıştır."
    )
    add_paragraph(
        document,
        "Masaüstü tarafta geliştirilen C++ modülü, hem access.log hem de captivePortalLog.txt dosyalarını okuyup olay türlerini ayırmakta, puan üretmekte ve aynı IP'den gelen tekrarları tek profil altında toplamaktadır. Phishing loglarında POST /login, email= ve password= alanları; captive portal loglarında ise IP=, PASSWORD_SUBMITTED= ve USER_AGENT= alanları ayrıştırılmaktadır. ViewController.mm içindeki arayüz katmanı ise log okuma, analiz başlatma ve rapor.txt çıktısının gösterimini üstlenmektedir. Böylece uygulama yalnızca log görüntüleyen bir yapı değil, yönetsel karar üretmeye yardımcı olan bir analiz aracı hâline gelmiştir."
    )

    add_heading(document, "3.6.4 Uygulama", level=3)
    add_paragraph(
        document,
        "Uygulama aşamasında kullanıcılara önce kurumsal bir iletişim bağlamı sunulmuş, ardından kullanıcıların phishing e-postası içindeki bağlantı üzerinden sahte giriş yüzeyine yönelmesi sağlanmıştır. Kablosuz ağ tarafında ise captive portal senaryosu üzerinden parola paylaşımı davranışı gözlemlenmiştir. Amaç, katılımcının teknik hata aramasını değil, günlük iş akışına benzeyen bir karar verme süreci yaşamasını sağlamaktır."
    )
    insert_image(document, visuals["dashboard"], 6.4, "Şekil 2. Geliştirilen risk analiz panelinin uygulama sürecindeki görünümleri")

    add_heading(document, "3.6.5 Değerlendirme", level=3)
    add_paragraph(
        document,
        "Değerlendirme aşamasında iki farklı veri kaynağı birlikte ele alınmıştır: ihtiyaç analizi anketinden gelen nicel veriler ve uygulama sonucunda oluşan log kayıtları. Anket tarafında her madde 1-5 arası puanlanmış; boyut düzeyinde aritmetik ortalamalar üzerinden yorum yapılmıştır. Davranışsal veri tarafında ise loglar satır bazında incelenmiş, olay türleri ayrıştırılmış ve her olay ilgili risk kuralına göre puanlanmıştır."
    )
    add_paragraph(
        document,
        "Teknik değerlendirme hattında phishing logları ile captive portal logları ayrı kaynaklar olarak okunmuş; daha sonra ortak olay modelinde birleştirilmiştir. Phishing senaryosunda kimlik bilgisi girilen kayıtlar 100 puan, yalnızca bağlantı/sayfa etkileşimi gösteren kayıtlar 45 puan; captive portal tarafında parola gönderilen kayıtlar 90 puan, yalnızca portal görüntülenen kayıtlar ise 50 puan olarak değerlendirilmiştir. Ardından aynı IP'den gelen kayıtlar tek profil altında toplanarak toplam olay sayısı, senaryo bazlı tekrar, ortalama skor ve baskın risk türü hesaplanmıştır."
    )
    add_paragraph(
        document,
        "Değerlendirme aşamasının bir diğer teknik çıktısı rapor güvenliğidir. Analyze.cpp içindeki maskeleme mantığı sayesinde ham log satırlarındaki parola değerleri son rapora açık biçimde taşınmamakta, ilgili alanlar [MASKED] olarak gösterilmektedir. Böylece araştırma, davranışı ölçmeye devam ederken gereksiz hassas veri ifşasını azaltan bir raporlama ilkesi de benimsemiş olmaktadır. Bu değerlendirme mantığı, çalışmanın bir sonraki bölümü olan bulgular kısmının temelini oluşturmuştur."
    )

    document.add_page_break()
    add_heading(document, "4. BULGULAR", level=1)
    add_heading(document, "4.1 İhtiyaç Analizi Bulguları", level=2)
    add_paragraph(
        document,
        "İhtiyaç analizi sonuçları, katılımcıların siber güvenlik konusunda tamamen bilgisiz olmadığını; ancak bazı alanlarda davranışa dönüşmeyen bir farkındalık sorunu bulunduğunu göstermektedir. Özellikle Wi-Fi güvenliği boyutunun diğer alanlara göre daha düşük çıkması, kullanıcıların sahte ağ ve captive portal türü senaryolara karşı daha kırılgan olabileceğini düşündürmektedir. Şifre güvenliği boyutunda da orta düzeyde bir farkındalık görülmekle birlikte, parola yönetiminin davranışsal testlerle desteklenmesi gerektiği anlaşılmaktadır."
    )
    add_table_caption(document, "Tablo 5. İhtiyaç analizi ortalama puanları")
    make_table(document, ["Boyut", "Ortalama puan", "Değerlendirme"], AVERAGE_SCORES, [4.5, 2.5, 9.0])
    add_paragraph(
        document,
        "Bu bulgular, ihtiyaç analizinin yalnızca genel bir memnuniyet ölçümü değil, sistemin hangi risk alanlarına odaklanması gerektiğini gösteren bir ön aşama olduğunu ortaya koymaktadır. Özellikle Wi-Fi güvenliğindeki düşük seviye, captive portal senaryosunun çalışmaya dahil edilmesini; şifre güvenliği alanındaki orta seviye ise phishing formu üzerinden bilgi paylaşımı davranışının ayrıca izlenmesini gerekli kılmıştır."
    )
    add_table_caption(document, "Tablo 6. İhtiyaç analizi sonucunda belirlenen temel gereksinimler")
    make_table(document, ["Alan", "Mevcut durum", "Belirlenen ihtiyaç"], NEEDS_TABLE, [3.4, 6.0, 6.8])

    add_heading(document, "4.2 Uygulama ve Log Analizi Bulguları", level=2)
    add_paragraph(
        document,
        f"Kontrollü uygulama sürecinden elde edilen log kayıtları toplam {data['total_records']} davranışsal veri üretmiştir. Bu kayıtlar aynı IP adresi altında birleştirildiğinde {len(data['profiles'])} anonim cihaz/kullanıcı profiline karşılık gelmektedir. Profillerin {data['phishing_profile_count']} tanesinde phishing formuna bilgi girildiği, {data['captive_profile_count']} tanesinde captive portal üzerinden parola paylaşıldığı ve {data['dual_risk_count']} profilde her iki riskin bir arada görüldüğü belirlenmiştir."
    )
    add_table_caption(document, "Tablo 7. Uygulama sürecinden elde edilen genel bulgular")
    make_table(
        document,
        ["Gösterge", "Değer", "Yorum"],
        [
            ["Toplam log kaydı", str(data["total_records"]), "Davranışsal analize esas alınan kayıt sayısıdır."],
            ["Anonim profil sayısı", str(len(data["profiles"])), "Aynı IP'den gelen tekrarlar tek profil altında toplanmıştır."],
            ["Phishingte bilgi giren profil", str(data["phishing_profile_count"]), "Sahte giriş formuna veri paylaşan profiller."],
            ["Captive portalda parola giren profil", str(data["captive_profile_count"]), "Kablosuz ağ parolası paylaşan profiller."],
            ["İki senaryoda da risk görülen profil", str(data["dual_risk_count"]), "Davranış örüntüsü daha belirgin olan profil sayısı."],
        ],
        [5.4, 2.3, 8.0],
    )
    add_paragraph(
        document,
        "Bu sonuçlar, öz değerlendirme ile davranışsal uygulama arasındaki farkı görünür kılmaktadır. Katılımcı teorik olarak şüpheli bağlantılara dikkat ettiğini ifade etmiş olsa bile, kurumsal görünümlü bir bağlam içinde sahte forma bilgi girebilmekte veya captive portal ekranına parola yazabilmektedir. Dolayısıyla insan faktörüne dayalı riskler, uygun bir kurguda ölçülebilir davranışsal verilere dönüştürülebilmektedir."
    )

    add_heading(document, "4.3 Profil Bazlı Risk Değerlendirmesi", level=2)
    profile_rows = []
    for ip in sorted(
        data["profiles"].keys(),
        key=lambda item: (
            data["profiles"][item]["phishing_forms"] + data["profiles"][item]["portal_passwords"],
            data["profiles"][item]["total_events"],
            data["profiles"][item]["average_score"],
        ),
        reverse=True,
    ):
        profile = data["profiles"][ip]
        if profile["phishing_forms"] and profile["portal_passwords"]:
            risk_comment = "Çift senaryo riski"
        elif profile["phishing_forms"]:
            risk_comment = "Phishing odaklı risk"
        elif profile["portal_passwords"]:
            risk_comment = "Kablosuz ağ odaklı risk"
        else:
            risk_comment = "Düşük etkili etkileşim"
        profile_rows.append(
            [
                data["anonymous_map"][ip],
                str(profile["phishing_forms"]),
                str(profile["portal_passwords"]),
                str(profile["total_events"]),
                str(profile["average_score"]),
                risk_comment,
            ]
        )
    add_table_caption(document, "Tablo 8. Profil bazlı risk özeti")
    make_table(
        document,
        ["Profil", "Phishing formu", "Portal parolası", "Toplam olay", "Ort. skor", "Genel yorum"],
        profile_rows,
        [2.0, 2.5, 2.6, 2.3, 2.2, 4.4],
    )
    if data["top_profile_ip"]:
        top_profile = data["profiles"][data["top_profile_ip"]]
        add_paragraph(
            document,
            f"En dikkat çekici profil {data['anonymous_map'][data['top_profile_ip']]} olarak belirlenmiştir. Bu profil toplam {top_profile['total_events']} olay üretmiş; bunların {top_profile['phishing_forms']} adedi phishing formu gönderimi, {top_profile['portal_passwords']} adedi ise captive portal parola girişi olarak kaydedilmiştir. Aynı profilin iki farklı senaryoda da riskli davranış göstermesi, tekil bir dalgınlıktan çok daha kalıcı bir ayırt etme ve doğrulama problemi bulunduğunu düşündürmektedir."
        )
    add_paragraph(
        document,
        "Profil bazlı değerlendirme, raporun yalnızca tek tek log satırlarını sıralayan bir yapı olmaktan çıkmasını sağlamaktadır. Bu sayede kurum içinde hangi kullanıcı veya cihaz profilinin hangi eğitim başlığına öncelikli olarak dahil edilmesi gerektiği daha açık biçimde görülebilmektedir. Phishing ağırlıklı risk gösteren profiller için sahte alan adı, bağlantı doğrulama ve giriş sayfası kontrolü eğitimi; captive portal ağırlıklı risk gösteren profiller için ise SSID doğrulama ve güvenli ağ seçimi eğitimi önerilmektedir."
    )

    document.add_page_break()
    add_heading(document, "5. TARTIŞMA", level=1)
    add_heading(document, "5.1 Bulguların Literatürle Karşılaştırılması", level=2)
    add_paragraph(
        document,
        "Araştırmadan elde edilen bulgular, literatürde yer alan birçok çalışma ile uyum göstermektedir. İhtiyaç analizi sonuçlarında farkındalık düzeyinin özellikle davranışa dönüşmeyen alanlarda zayıflaması, Parsons ve arkadaşlarının (2017) bilgi, tutum ve davranışın birlikte ele alınması gerektiğine ilişkin yaklaşımını desteklemektedir. Bu çalışmada da katılımcılar belirli kavramları biliyor görünmelerine rağmen kontrollü senaryoda riskli davranış gösterebilmiştir."
    )
    add_paragraph(
        document,
        "Phishing senaryosunda kullanıcıların sahte giriş formuna bilgi girebilmesi, Jansson ve von Solms’un (2013) phishing farkındalığının kurumsal ortamlarda sanıldığı kadar güçlü olmayabileceğine ilişkin tespitleriyle örtüşmektedir. Aynı şekilde Jayatilaka ve arkadaşlarının (2021) e-posta içeriğindeki kurumsal görünüm, aciliyet ve alışılmış iletişim dilinin kararları etkilediğine dair bulgusu da bu çalışmanın sonuçlarıyla tutarlıdır. Kullanıcılar burada teknik olarak karmaşık bir saldırıyla değil, güven veren bir bağlamla karşılaşmıştır."
    )
    add_paragraph(
        document,
        "Parola ve kablosuz ağ davranışları açısından da benzer bir uyum görülmektedir. Gaw ve Felten (2006), kullanıcıların parola yönetiminde pratik nedenlerle riskli tercihler yapabildiğini belirtmektedir. Bu araştırmada da form üzerinden bilgi girilmesi ve captive portal ekranında parola paylaşılması, parola güvenliğinin davranışsal düzeyde kırılgan kalabildiğini göstermektedir. Kablosuz ağ tarafında elde edilen bulgular ise Jain ve arkadaşları (2019) ile Daldoul’un (2023) sahte ağ yüzeylerinin kullanıcı doğrulama davranışını hedef aldığına ilişkin sonuçlarını desteklemektedir."
    )
    add_heading(document, "5.2 İhtiyaç Analizi ile Uygulama Bulgularının Birlikte Değerlendirilmesi", level=2)
    add_paragraph(
        document,
        "İhtiyaç analizi ile kontrollü uygulama bulguları birlikte değerlendirildiğinde, iki veri kaynağının birbirini tamamladığı görülmektedir. Wi-Fi güvenliği boyutunun düşük çıkması, captive portal senaryosunda parola paylaşan profillerle; phishing ve şifre güvenliği boyutlarındaki orta seviye ise sahte giriş formuna bilgi giren profillerle örtüşmektedir. Bu durum, anketten elde edilen öz değerlendirme verisinin tek başına yeterli olmadığını; ancak davranışsal test bulguları ile birlikte okunduğunda anlamlı bir tablo oluşturduğunu göstermektedir."
    )
    add_paragraph(
        document,
        "Kurumsal uygulama açısından bakıldığında bu sistemin temel katkısı, genel güvenlik farkındalığını ölçmekten çok, ölçülen davranışı somut eğitim kararlarına dönüştürebilmesidir. Aynı IP'nin birden fazla riskli davranış göstermesi, ilgili profil için tekrar test, birebir eğitim veya hedefli geri bildirim gereksinimini görünür kılmaktadır. Bu durum klasik toplu eğitim yaklaşımına göre daha verimli ve ölçülebilir bir model sunmaktadır."
    )
    add_heading(document, "5.3 Çalışmanın Sınırlılıkları", level=2)
    add_paragraph(
        document,
        "Bununla birlikte çalışmanın bazı sınırlılıkları bulunmaktadır. İlk olarak ihtiyaç analizi ve pilot uygulama sınırlı bir örneklem üzerinde yürütülmüştür. İkinci olarak raporda kullanılan değerlendirme mantığı, davranışsal sinyalleri aynı IP altında birleştirmektedir; gerçek kurumsal uygulamalarda bu yapının cihaz, kullanıcı ve oturum bilgileriyle desteklenmesi daha sağlıklı olacaktır. Üçüncü olarak hassas alanların gelecekte veri minimizasyonu yaklaşımıyla daha güçlü biçimde korunması gerekmektedir. Bu sınırlılıklara rağmen çalışma, kurumsal siber farkındalığın anket, senaryo ve log analizi birleşimiyle nasıl ölçülebileceğine dair uygulanabilir ve geliştirilebilir bir model sunmaktadır."
    )

    document.add_page_break()
    add_heading(document, "6. SONUÇ VE ÖNERİLER", level=1)
    add_paragraph(
        document,
        "Bu araştırma, kurumsal çalışanlara yönelik siber farkındalık değerlendirmesinin yalnızca anketlerle değil, kontrollü ve güvenli davranış senaryoları ile desteklendiğinde daha anlamlı sonuçlar üretebildiğini göstermiştir. Geliştirilen sistem; phishing e-postası, sahte giriş ekranı, captive portal senaryosu ve C++ tabanlı risk analiz modülünü aynı akış içinde bir araya getirerek davranış verisini eğitim planlamasına dönüştürebilen bir yapı sunmuştur."
    )
    add_paragraph(
        document,
        "Çalışmadan elde edilen sonuçlar doğrultusunda ilk öneri, benzer sistemlerin daha geniş ve gerçek kurumsal örneklemler üzerinde uygulanmasıdır. İkinci öneri, loglama sürecinde hassas alanların daha erken aşamada maskelenmesi veya hiç saklanmamasıdır. Üçüncü öneri, uygulamanın yalnızca riskli davranışları değil, güvenli davranışları da kaydedecek biçimde genişletilmesidir. Son olarak eğitim öncesi ve eğitim sonrası aynı altyapı ile tekrar uygulama yapılarak kurumsal gelişimin ölçülmesi önerilmektedir."
    )

    document.add_page_break()
    add_heading(document, "KAYNAKÇA", level=1)
    for reference in REFERENCES:
        add_reference(document, reference)

    document.add_page_break()
    add_heading(document, "EKLER", level=1)
    add_heading(document, "Ek-1 İhtiyaç Analizi Anket Formu", level=2)
    add_paragraph(
        document,
        "Aşağıdaki maddeler 5'li Likert ölçeği ile değerlendirilmek üzere hazırlanmıştır. 1 = Kesinlikle Katılmıyorum, 2 = Katılmıyorum, 3 = Kararsızım, 4 = Katılıyorum, 5 = Kesinlikle Katılıyorum."
    )
    first_rows = [[str(index), item, "1", "2", "3", "4", "5"] for index, item in enumerate(LIKERT_ITEMS[:5], start=1)]
    add_table_caption(document, "Tablo 9. Anket maddeleri (1-5)")
    make_table(document, ["No", "İfade", "1", "2", "3", "4", "5"], first_rows, [1.0, 10.5, 1.0, 1.0, 1.0, 1.0, 1.0])

    second_rows = [[str(index), item, "1", "2", "3", "4", "5"] for index, item in enumerate(LIKERT_ITEMS[5:], start=6)]
    document.add_page_break()
    add_table_caption(document, "Tablo 10. Anket maddeleri (6-9)")
    make_table(document, ["No", "İfade", "1", "2", "3", "4", "5"], second_rows, [1.0, 10.5, 1.0, 1.0, 1.0, 1.0, 1.0])

    document.save(str(OUTPUT))
    return OUTPUT


if __name__ == "__main__":
    print(build_report())
