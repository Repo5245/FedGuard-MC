"""Tiny WordprocessingML writer that reuses the MIT-WPU template package."""
import re, html
from PIL import Image

TNR = '<w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman" w:cs="Times New Roman"/>'

def esc(t):
    return html.escape(t, quote=False)

def run(text, b=False, i=False, sz=24, font=None, color=None, sup=False, sub=False):
    rp = (f'<w:rFonts w:ascii="{font}" w:hAnsi="{font}" w:cs="{font}"/>' if font else TNR)
    if b: rp += '<w:b/>'
    if i: rp += '<w:i/>'
    if color: rp += f'<w:color w:val="{color}"/>'
    rp += f'<w:sz w:val="{sz}"/><w:szCs w:val="{sz}"/>'
    if sup: rp += '<w:vertAlign w:val="superscript"/>'
    if sub: rp += '<w:vertAlign w:val="subscript"/>'
    rp += '<w:lang w:val="en-IN"/>'
    return f'<w:r><w:rPr>{rp}</w:rPr><w:t xml:space="preserve">{esc(text)}</w:t></w:r>'

def rich(text, sz=24, b=False, i=False, font=None):
    """**bold**, *italic*, ^sup^, ~sub~ inline markup."""
    out = []
    for tok in re.split(r'(\*\*.+?\*\*|\*.+?\*|\^.+?\^|~.+?~)', text):
        if not tok: continue
        if tok.startswith('**'): out.append(run(tok[2:-2], b=True, i=i, sz=sz, font=font))
        elif tok.startswith('*'): out.append(run(tok[1:-1], b=b, i=True, sz=sz, font=font))
        elif tok.startswith('^'): out.append(run(tok[1:-1], b=b, i=i, sz=sz, font=font, sup=True))
        elif tok.startswith('~'): out.append(run(tok[1:-1], b=b, i=i, sz=sz, font=font, sub=True))
        else: out.append(run(tok, b=b, i=i, sz=sz, font=font))
    return ''.join(out)

def p(content='', align='both', line=360, before=0, after=120, ind_left=0, ind_first=0, hanging=0,
      keep_next=False, page_break=False, outline=None, num=None, tabs=None, sect=None, keep_lines=False):
    pp = ''
    if keep_next: pp += '<w:keepNext/>'
    if keep_lines: pp += '<w:keepLines/>'
    if page_break: pp += '<w:pageBreakBefore/>'
    if num: pp += f'<w:numPr><w:ilvl w:val="{num[1]}"/><w:numId w:val="{num[0]}"/></w:numPr>'
    if tabs: pp += '<w:tabs>' + ''.join(f'<w:tab w:val="{v}" w:leader="{l}" w:pos="{pos}"/>' for v, l, pos in tabs) + '</w:tabs>'
    pp += f'<w:spacing w:before="{before}" w:after="{after}" w:line="{line}" w:lineRule="auto"/>'
    if ind_left or ind_first or hanging:
        pp += f'<w:ind w:left="{ind_left}"' + (f' w:hanging="{hanging}"' if hanging else f' w:firstLine="{ind_first}"') + '/>'
    pp += f'<w:jc w:val="{align}"/>'
    if outline is not None: pp += f'<w:outlineLvl w:val="{outline}"/>'
    if sect: pp += sect
    return f'<w:p><w:pPr>{pp}</w:pPr>{content}</w:p>'

class Doc:
    def __init__(self):
        self.body = []
        self.figs, self.tabs, self.heads = [], [], []   # (number, caption) / (level, number, title)
        self.media = []            # (rid, filename, src)
        self.chap = 0; self.sec = 0; self.sub = 0; self.fign = 0; self.tabn = 0
        self.img_id = 100

    # ---- structure -----------------------------------------------------
    def chapter(self, title, numbered=True):
        if numbered:
            self.chap += 1; self.sec = 0; self.fign = 0; self.tabn = 0
            self.body.append(p(run(f'Chapter {self.chap}', sz=50), align='center', page_break=True, after=0, line=276, keep_next=True))
            self.body.append(p(run(title, sz=50), align='center', after=480, line=276, outline=0))
            self.heads.append((0, str(self.chap), title))
        else:
            self.body.append(p(run(title, sz=50), align='center', page_break=True, after=480, line=276, outline=0))
            self.heads.append((0, '', title))

    def h2(self, title):
        self.sec += 1; self.sub = 0
        n = f'{self.chap}.{self.sec}'
        self.body.append(p(run(f'{n}  {title}', b=True, sz=28), align='left', before=240, after=120, keep_next=True, outline=1))
        self.heads.append((1, n, title))

    def h3(self, title):
        self.sub += 1
        n = f'{self.chap}.{self.sec}.{self.sub}'
        self.body.append(p(run(f'{n}  {title}', b=True, sz=24), align='left', before=180, after=80, keep_next=True, outline=2))
        self.heads.append((2, n, title))

    def para(self, text, **kw):
        kw.setdefault('align', 'both')
        self.body.append(p(rich(text), **kw))

    def bullets(self, items, numbered=False):
        for it in items:
            self.body.append(p(rich(it), num=(91 if numbered else 90, 0), after=60, line=336))
        self.body.append(p('', after=0, line=120))

    def eq(self, text, label=None):
        t = rich(text, i=False, font='Cambria Math')
        if label:
            self.body.append(p(t + '<w:r><w:tab/></w:r>' + run(f'({label})'), align='center', after=120,
                               tabs=[('right', 'none', 9000)]))
        else:
            self.body.append(p(t, align='center', after=120))

    def code(self, lines):
        for i, l in enumerate(lines):
            self.body.append(p(run(l, sz=19, font='Courier New'), align='left', line=240, after=0,
                               ind_left=360, before=60 if i == 0 else 0))
        self.body.append(p('', after=60, line=120))

    # ---- floats --------------------------------------------------------
    def figure(self, path, caption, width_in=6.0):
        self.fign += 1
        n = f'{self.chap}.{self.fign}'
        w, h = Image.open(path).size
        cx = int(width_in * 914400); cy = int(cx * h / w)
        max_cy = int(8.3 * 914400)
        if cy > max_cy: cx = int(cx * max_cy / cy); cy = max_cy
        rid = f'rIdF{len(self.media)+1}'
        fn = f'fig{len(self.media)+1}.png'
        self.media.append((rid, fn, path))
        self.img_id += 1
        d = (f'<w:r><w:drawing><wp:inline distT="0" distB="0" distL="0" distR="0"><wp:extent cx="{cx}" cy="{cy}"/>'
             f'<wp:docPr id="{self.img_id}" name="Figure {n}"/><wp:cNvGraphicFramePr><a:graphicFrameLocks xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" noChangeAspect="1"/></wp:cNvGraphicFramePr>'
             f'<a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">'
             f'<pic:pic xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:nvPicPr><pic:cNvPr id="{self.img_id}" name="{fn}"/><pic:cNvPicPr/></pic:nvPicPr>'
             f'<pic:blipFill><a:blip r:embed="{rid}"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>'
             f'<pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="{cx}" cy="{cy}"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r>')
        self.body.append(p(d, align='center', before=120, after=60, line=240, keep_next=True))
        self.body.append(p(run(f'Figure {n}: {caption}', sz=22), align='center', after=200, line=276))
        self.figs.append((n, caption))

    def table(self, headers, rows, widths, caption, fs=19, bold_rows=()):
        self.tabn += 1
        n = f'{self.chap}.{self.tabn}'
        total = sum(widths)
        bd = '<w:tblBorders>' + ''.join(f'<w:{s} w:val="single" w:sz="4" w:space="0" w:color="000000"/>'
                                         for s in ('top', 'left', 'bottom', 'right', 'insideH', 'insideV')) + '</w:tblBorders>'
        x = [f'<w:tbl><w:tblPr><w:tblW w:w="{total}" w:type="dxa"/><w:jc w:val="center"/>{bd}<w:tblLayout w:type="fixed"/>'
             '<w:tblCellMar><w:top w:w="40" w:type="dxa"/><w:left w:w="80" w:type="dxa"/><w:bottom w:w="40" w:type="dxa"/><w:right w:w="80" w:type="dxa"/></w:tblCellMar></w:tblPr>'
             '<w:tblGrid>' + ''.join(f'<w:gridCol w:w="{w}"/>' for w in widths) + '</w:tblGrid>']
        def row(cells, header=False, bold=False):
            r = '<w:tr>' + ('<w:trPr><w:tblHeader/><w:cantSplit/></w:trPr>' if header else '<w:trPr><w:cantSplit/></w:trPr>')
            for c, w in zip(cells, widths):
                sh = '<w:shd w:val="clear" w:color="auto" w:fill="D9E2F3"/>' if header else ''
                r += (f'<w:tc><w:tcPr><w:tcW w:w="{w}" w:type="dxa"/>{sh}<w:vAlign w:val="center"/></w:tcPr>'
                      + p(rich(str(c), sz=fs, b=header or bold), align='left', line=240, after=0, keep_next=True) + '</w:tc>')
            return r + '</w:tr>'
        x.append(row(headers, header=True))
        for k, r in enumerate(rows):
            x.append(row(r, bold=k in bold_rows))
        x.append('</w:tbl>')
        self.body.append(''.join(x))
        self.body.append(p(run(f'Table {n}: {caption}', sz=22), align='center', before=80, after=240, line=276))
        self.tabs.append((n, caption))
