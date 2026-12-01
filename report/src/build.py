import os, re, shutil, subprocess, sys, zipfile
sys.path.insert(0, os.path.dirname(__file__))
from lib import Doc, p, run, rich, esc
import content as C

S = os.path.dirname(os.path.abspath(__file__))
TPL = os.path.join(S, 'tpl', 'm')            # unpacked template
OUT_DIR = '/home/pranav/FedGuard-MC/report'
NAME = 'FedGuard-MC_Project_Report'
STUDENTS = ['[Student Name 1]', '[Student Name 2]', '[Student Name 3]', '[Student Name 4]']
PRN = '[PRN]'
GUIDE = '[Prof./Dr. Guide Name]'
TEXTW = 9026
FONT_FRONT = 'Georgia'


def front_title(t, page_break=True):
    return p(run(t, sz=50, font=FONT_FRONT), align='center', page_break=page_break, after=480, line=276, outline=0)


def leader_line(left, right, ind=0, bold=False, sz=24):
    return p(rich(left, sz=sz, b=bold) + '<w:r><w:tab/></w:r>' + run(str(right), sz=sz, b=bold),
             align='left', line=300, after=60, ind_left=ind, tabs=[('right', 'dot', TEXTW)])


def build(pages=None):
    pages = pages or {}
    d = Doc()
    C.build(d)

    pg = lambda key: pages.get(key, '00')
    fm = []
    # Acknowledgement
    fm.append(front_title('Acknowledgement', page_break=False))
    for t in C.ACK:
        fm.append(p(rich(t), align='both', line=360, after=160))
    fm.append(p('', after=600))
    for s in STUDENTS:
        fm.append(p(run(s, sz=24), align='right', line=276, after=40))
    # Abstract
    fm.append(front_title('Abstract'))
    for t in C.ABSTRACT:
        fm.append(p(rich(t), align='both', line=360, after=160))
    # Lists
    fm.append(front_title('List of Figures'))
    for n, cap in d.figs:
        fm.append(leader_line(f'{n} {cap}', pg(('fig', n)), sz=22))
    fm.append(front_title('List of Tables'))
    for n, cap in d.tabs:
        fm.append(leader_line(f'{n} {cap}', pg(('tab', n)), sz=22))
    # Contents
    fm.append(front_title('Contents'))
    for t in ['Acknowledgement', 'Abstract', 'List of Figures', 'List of Tables']:
        fm.append(leader_line(t, pg(('front', t))))
    for lvl, n, t in d.heads:
        key = ('head', n, t)
        if lvl == 0:
            fm.append(p('', after=0, line=120))
            fm.append(leader_line(f'{n} {t}' if n else t, pg(key), bold=True))
        else:
            fm.append(leader_line(f'{n} {t}', pg(key), ind=360 * lvl, sz=22))
    # close front-matter section: lower-roman numbering, footer2
    sect = ('<w:sectPr><w:footerReference r:id="rId4" w:type="default"/><w:pgSz w:w="11906" w:h="16838"/>'
            '<w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440" w:header="708" w:footer="708" w:gutter="0"/>'
            '<w:pgNumType w:fmt="lowerRoman" w:start="1"/><w:cols w:space="720"/><w:docGrid w:linePitch="360"/></w:sectPr>')
    fm.append(p('', after=0, sect=sect))

    # ---------- assemble document.xml ----------
    x = open(os.path.join(TPL, 'word', 'document.xml'), encoding='utf8').read()
    ack = x.find('>Acknowledgement<')
    cut = x.rfind('<w:p ', 0, ack)
    body_end = x.rfind('<w:sectPr')         # final body sectPr
    head, tail = x[:cut], x[body_end:]
    # final section: arabic from 1
    tail = re.sub(r'<w:pgNumType[^>]*/>', '<w:pgNumType w:fmt="decimal" w:start="1"/>', tail, count=1)

    # cover + certificate edits
    names_br = '</w:t><w:br/><w:t xml:space="preserve">'.join(f'{s} (PRN: {PRN})' for s in STUDENTS)
    head = re.sub(r'<w:t[^>]*>Student Name with PRN Number</w:t>',
                  lambda m: '<w:t xml:space="preserve">' + names_br + '</w:t>', head, count=1)
    head = head.replace('<w:ind w:left="3454" w:right="3408"/>', '<w:ind w:left="685" w:right="642"/>', 1)
    head = head.replace('<w:ind w:left="3991" w:right="3206" w:hanging="447"/>', '<w:ind w:left="685" w:right="642"/><w:jc w:val="center"/>', 2)
    head = re.sub(r'<w:t[^>]*>Student Name</w:t>', '<w:br/><w:t>Student Name</w:t>', head, count=1)
    ext = head.find('>Under the External Guidance of')
    a = head.rfind('<w:p ', 0, ext); b = head.find('</w:p>', ext) + 6
    b = head.find('</w:p>', b) + 6          # also drop the spacer paragraph after it
    head = head[:a] + head[b:]
    a = head.find('>Project Members<'); b = head.find('<w:sectPr')
    seg = re.sub(r'<w:p [^>]*><w:pPr><w:pStyle w:val="5"/>(?:<w:spacing w:before="2"/><w:rPr><w:sz w:val="29"/></w:rPr>)?</w:pPr></w:p>', '', head[a:b])
    head = head[:a] + seg + head[b:]
    gi = head.find('>Under the Internal Guidance of<'); gp = head.rfind('<w:p ', 0, gi)
    head = head[:gi] and head[:gp] + head[gp:gi].replace('<w:pPr>', '<w:pPr><w:spacing w:before="480"/>', 1) + head[gi:]
    di = head.find('>Department <'); dp = head.rfind('<w:p ', 0, di)
    head = head[:dp] + head[dp:di].replace('<w:pPr>', '<w:pPr><w:spacing w:before="240"/>', 1) + head[di:]
    head = head.replace('>Title of the project<', '>' + esc(C.TITLE) + '<', 1)
    head = head.replace('>Prof. <', '>' + esc(GUIDE) + '<', 1).replace('>/Dr<', '><', 1)
    head = head.replace('>Student Name<', '>' + esc(', '.join(STUDENTS)) + '<', 1)
    i = head.find('>s<', head.find(esc(STUDENTS[-1])))
    head = head[:i] + '><' + head[i + 3:]
    head = head.replace('>Mention Project title here”<', '>' + esc(C.TITLE) + '”<', 1)
    head = head.replace('>[Dr/ Prof.<', '>[' + esc(GUIDE.strip('[]')) + '<', 1)
    head = head.replace('>                    ]<', '>]<', 1)
    # placeholders in template were red/blue: make the filled-in values black
    cover_end = head.find('>Date:<')
    head = re.sub(r'<w:color w:val="[0-9A-Fa-f]{6}"[^/]*/>', '', head[:cover_end]) + head[cover_end:]
    head = head.replace('<w:u w:val="single"/>', '')
    # certificate section: no page number shown
    head = head.replace('<w:footerReference r:id="rId4" w:type="default"/>', '<w:footerReference r:id="rId3" w:type="default"/>')

    xml = head + ''.join(fm) + ''.join(d.body) + tail
    return d, xml


def package(d, xml, out_docx):
    work = os.path.join(S, 'pkg')
    shutil.rmtree(work, ignore_errors=True)
    shutil.copytree(TPL, work)
    open(os.path.join(work, 'word', 'document.xml'), 'w', encoding='utf8').write(xml)
    # footers with PAGE field
    fld = ('<w:p><w:pPr><w:pStyle w:val="6"/><w:jc w:val="center"/></w:pPr>'
           '<w:r><w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman"/><w:sz w:val="22"/></w:rPr><w:fldChar w:fldCharType="begin"/></w:r>'
           '<w:r><w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman"/><w:sz w:val="22"/></w:rPr><w:instrText xml:space="preserve"> PAGE </w:instrText></w:r>'
           '<w:r><w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman"/><w:sz w:val="22"/></w:rPr><w:fldChar w:fldCharType="separate"/></w:r>'
           '<w:r><w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman"/><w:sz w:val="22"/></w:rPr><w:t>1</w:t></w:r>'
           '<w:r><w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman"/><w:sz w:val="22"/></w:rPr><w:fldChar w:fldCharType="end"/></w:r></w:p>')
    for fn in ('footer2.xml', 'footer3.xml'):
        fp = os.path.join(work, 'word', fn)
        f = open(fp, encoding='utf8').read()
        f = re.sub(r'(<w:ftr[^>]*>).*(</w:ftr>)', lambda m: m.group(1) + fld + m.group(2), f, flags=re.S)
        open(fp, 'w', encoding='utf8').write(f)
    # media + rels
    rels_p = os.path.join(work, 'word', '_rels', 'document.xml.rels')
    rels = open(rels_p, encoding='utf8').read()
    add = ''
    for rid, fn, src in d.media:
        shutil.copy(src, os.path.join(work, 'word', 'media', fn))
        add += f'<Relationship Id="{rid}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/{fn}"/>'
    rels = rels.replace('</Relationships>', add + '</Relationships>')
    open(rels_p, 'w', encoding='utf8').write(rels)
    # bullet / numbered list definitions
    np_ = os.path.join(work, 'word', 'numbering.xml')
    nx = open(np_, encoding='utf8').read()
    absn = ('<w:abstractNum w:abstractNumId="90"><w:multiLevelType w:val="singleLevel"/><w:lvl w:ilvl="0"><w:start w:val="1"/>'
            '<w:numFmt w:val="bullet"/><w:lvlText w:val="•"/><w:lvlJc w:val="left"/><w:pPr><w:ind w:left="720" w:hanging="360"/></w:pPr>'
            '<w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman"/></w:rPr></w:lvl></w:abstractNum>'
            '<w:abstractNum w:abstractNumId="91"><w:multiLevelType w:val="singleLevel"/><w:lvl w:ilvl="0"><w:start w:val="1"/>'
            '<w:numFmt w:val="decimal"/><w:lvlText w:val="%1."/><w:lvlJc w:val="left"/><w:pPr><w:ind w:left="720" w:hanging="360"/></w:pPr>'
            '<w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman"/><w:sz w:val="24"/></w:rPr></w:lvl></w:abstractNum>')
    k = nx.find('<w:num ')
    nx = nx[:k] + absn + nx[k:]
    # numbered lists restart per list: give each numbered list its own num instance
    nx = nx.replace('</w:numbering>', '<w:num w:numId="90"><w:abstractNumId w:val="90"/></w:num></w:numbering>')
    nums = ''
    def renum(m, c=[200]):
        return m.group(0)
    open(np_, 'w', encoding='utf8').write(nx)
    # numbered lists: allocate a fresh numId per contiguous list so numbering restarts
    dx = open(os.path.join(work, 'word', 'document.xml'), encoding='utf8').read()
    parts = re.split(r'(<w:numId w:val="91"/>)', dx)
    out, cur, nid, newnums, last_end = [], None, 300, '', 0
    pos = 0
    res = ''
    for m in re.finditer(r'<w:p>(?:(?!</w:p>).)*?</w:p>', dx, flags=re.S):
        pass
    # simpler: walk paragraphs in order
    paras = re.split(r'(?=<w:p>)', dx)
    prev91 = False
    for i, seg in enumerate(paras):
        if '<w:numId w:val="91"/>' in seg:
            if not prev91:
                nid += 1
                newnums += (f'<w:num w:numId="{nid}"><w:abstractNumId w:val="91"/>'
                            f'<w:lvlOverride w:ilvl="0"><w:startOverride w:val="1"/></w:lvlOverride></w:num>')
            paras[i] = seg.replace('<w:numId w:val="91"/>', f'<w:numId w:val="{nid}"/>')
            prev91 = True
        else:
            prev91 = False
    dx = ''.join(paras)
    open(os.path.join(work, 'word', 'document.xml'), 'w', encoding='utf8').write(dx)
    nx = open(np_, encoding='utf8').read().replace('</w:numbering>', newnums + '</w:numbering>')
    open(np_, 'w', encoding='utf8').write(nx)
    # content types: png already present? ensure
    ct_p = os.path.join(work, '[Content_Types].xml')
    ct = open(ct_p, encoding='utf8').read()
    if 'Extension="png"' not in ct:
        ct = ct.replace('<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">',
                        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="png" ContentType="image/png"/>')
        open(ct_p, 'w', encoding='utf8').write(ct)
    if os.path.exists(out_docx): os.remove(out_docx)
    with zipfile.ZipFile(out_docx, 'w', zipfile.ZIP_DEFLATED) as z:
        for root, _, files in os.walk(work):
            for f in files:
                full = os.path.join(root, f)
                z.write(full, os.path.relpath(full, work))


def to_pdf(docx, outdir):
    subprocess.run(['soffice', '--headless', '--convert-to', 'pdf', '--outdir', outdir, docx],
                   check=True, capture_output=True)
    return os.path.join(outdir, os.path.basename(docx)[:-5] + '.pdf')


def norm(s):
    return re.sub(r'\s+', ' ', s).strip()


def roman(n):
    vals = [(10, 'x'), (9, 'ix'), (5, 'v'), (4, 'iv'), (1, 'i')]
    r = ''
    for v, s in vals:
        while n >= v: r += s; n -= v
    return r


def find_pages(d, pdf):
    txt = subprocess.run(['pdftotext', '-layout', pdf, '-'], capture_output=True, text=True).stdout
    pg = [[norm(l) for l in t.split('\n') if l.strip()] for t in txt.split('\f')]
    def first(pred, start=0):
        for i in range(start, len(pg)):
            if any(pred(l) for l in pg[i]): return i
        raise KeyError
    ack = first(lambda l: l == 'Acknowledgement')
    ch1 = first(lambda l: l == 'Chapter 1', ack + 1)
    out = {}
    for t in ['Acknowledgement', 'Abstract', 'List of Figures', 'List of Tables']:
        out[('front', t)] = roman(first(lambda l: l == t, ack) - ack + 1)
    for lvl, n, t in d.heads:
        if lvl == 0 and n:
            i = first(lambda l: l == f'Chapter {n}', ch1)
        elif lvl == 0:
            i = first(lambda l: l == t, ch1)
        else:
            pre = norm(f'{n} {t}')[:30]
            i = first(lambda l: l.startswith(pre), ch1)
        out[('head', n, t)] = i - ch1 + 1
    for n, cap in d.figs:
        out[('fig', n)] = first(lambda l: l.startswith(f'Figure {n}:'), ch1) - ch1 + 1
    for n, cap in d.tabs:
        out[('tab', n)] = first(lambda l: l.startswith(f'Table {n}:'), ch1) - ch1 + 1
    return out, len(pg)


if __name__ == '__main__':
    os.makedirs(OUT_DIR, exist_ok=True)
    tmp = os.path.join(S, 'pass')
    os.makedirs(tmp, exist_ok=True)
    pages = None
    for it in range(3):
        d, xml = build(pages)
        docx = os.path.join(tmp, NAME + '.docx')
        package(d, xml, docx)
        pdf = to_pdf(docx, tmp)
        newpages, npg = find_pages(d, pdf)
        print('pass', it, 'pages', npg)
        if newpages == pages: break
        pages = newpages
    shutil.copy(docx, os.path.join(OUT_DIR, NAME + '.docx'))
    shutil.copy(pdf, os.path.join(OUT_DIR, NAME + '.pdf'))
    print('done')
