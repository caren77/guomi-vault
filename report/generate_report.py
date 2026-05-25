"""
将作品内容填入竞赛模板 DOCX，并转换为 PDF
"""
import os
import subprocess
from copy import deepcopy

from docx import Document
from docx.shared import Pt, RGBColor, Inches
from docx.oxml.ns import qn, nsdecls
from docx.oxml import parse_xml


TEMPLATE = "/Users/guanxin/.openclaw/media/qqbot/downloads/附件二---作品设计报告（模板）_1779670162881_da6111.docx"
OUT_DIR = "/Users/guanxin/.openclaw/workspace/guomi-vault/report"


def find_para(doc, text_fragment):
    """Find a paragraph containing the given text fragment"""
    for i, para in enumerate(doc.paragraphs):
        if text_fragment in para.text:
            return para
    return None


def clear_and_set_text(para, text):
    """Clear paragraph and set new text"""
    # Clear existing runs
    for run in para.runs:
        run.text = ""
    # Set first run's text
    if para.runs:
        para.runs[0].text = text
    else:
        para.add_run(text)


def add_paragraph_after(anchor_para, text, bold=False, italic=False, font_size=None, font_name=None):
    """Add a new paragraph after the anchor paragraph using OxmlElement"""
    from docx.oxml import OxmlElement
    from lxml import etree
    
    # Create new paragraph element
    p_elem = OxmlElement('w:p')
    
    # Add run
    r_elem = OxmlElement('w:r')
    
    # Run properties
    rPr = OxmlElement('w:rPr')
    if bold:
        b_elem = OxmlElement('w:b')
        rPr.append(b_elem)
    if italic:
        i_elem = OxmlElement('w:i')
        rPr.append(i_elem)
    if font_size:
        sz_elem = OxmlElement('w:sz')
        sz_elem.set(qn('w:val'), str(font_size * 2))  # half-points
        rPr.append(sz_elem)
        szCs = OxmlElement('w:szCs')
        szCs.set(qn('w:val'), str(font_size * 2))
        rPr.append(szCs)
    if font_name:
        rFonts = OxmlElement('w:rFonts')
        rFonts.set(qn('w:eastAsia'), font_name)
        rPr.append(rFonts)
    
    if len(rPr):
        r_elem.append(rPr)
    
    # Text element
    t_elem = OxmlElement('w:t')
    t_elem.set(qn('xml:space'), 'preserve')
    t_elem.text = text
    r_elem.append(t_elem)
    
    p_elem.append(r_elem)
    
    # Insert after anchor paragraph
    anchor_para._element.addnext(p_elem)
    
    return p_elem


def add_content_after(anchor_para, lines):
    """Add multiple lines of content after anchor paragraph (insert in order, not reversed)"""
    # We need to track the last added element so we can insert after it
    last_elem = anchor_para._element
    for line in lines:
        text = line
        bold = line.startswith("## ")
        italic = False
        if bold:
            text = line[3:]
        elif line.startswith("### "):
            text = line[4:]
            bold = True
            italic = True
        
        new_p = add_paragraph_after_type(last_elem, text, bold=bold, italic=italic)
        last_elem = new_p


def add_paragraph_after_type(after_elem, text, bold=False, italic=False):
    """Add paragraph XML element after a given element"""
    from docx.oxml import OxmlElement
    
    p_elem = OxmlElement('w:p')
    r_elem = OxmlElement('w:r')
    rPr = OxmlElement('w:rPr')
    
    if bold:
        rPr.append(OxmlElement('w:b'))
    if italic:
        rPr.append(OxmlElement('w:i'))
    
    # Font settings
    rFonts = OxmlElement('w:rFonts')
    rFonts.set(qn('w:eastAsia'), '宋体')
    rPr.append(rFonts)
    sz = OxmlElement('w:sz')
    sz.set(qn('w:val'), '24')  # 12pt
    rPr.append(sz)
    szCs = OxmlElement('w:szCs')
    szCs.set(qn('w:val'), '24')
    rPr.append(szCs)
    
    r_elem.append(rPr)
    t_elem = OxmlElement('w:t')
    t_elem.set(qn('xml:space'), 'preserve')
    t_elem.text = text
    r_elem.append(t_elem)
    p_elem.append(r_elem)
    
    after_elem.addnext(p_elem)
    return p_elem


def main():
    print("=" * 50)
    print("  生成作品设计报告")
    print("=" * 50)
    
    # Open template
    doc = Document(TEMPLATE)
    
    # ========== 封面 ==========
    print("\n📄 封面信息...")
    
    p = find_para(doc, "作品编号：")
    if p:
        clear_and_set_text(p, "作品编号：")  # 课程作业，不填编号
    
    p = find_para(doc, "作品类别： □软件设计")
    if p: 
        clear_and_set_text(p, "作品类别： ☑软件设计   □硬件制作   □工程实践   ")
    
    p = find_para(doc, "作品题目：")
    if p: 
        clear_and_set_text(p, "作品题目：基于国密算法的保密文件库")
    
    p = find_para(doc, "注意：作品为匿名评审")
    if p: 
        p._element.getparent().remove(p._element)
    
    p = find_para(doc, "年  月  日")
    if p: 
        clear_and_set_text(p, "2026年01月   日")
    
    # 基本信息 - 作品内容摘要
    p = find_para(doc, "作品内容摘要：")
    if p:
        clear_and_set_text(p,
            "作品内容摘要：本作品实现了一个基于国密算法（SM3、SM4）的保密文件库系统。"
            "系统采用纯 Python 实现，不依赖任何第三方密码库。在算法层面，从零实现了 "
            "SM4 分组密码（CBC 模式）和 SM3 密码杂凑算法，均通过国家标准测试向量验证。"
            '在密钥管理方面，采用"主密钥-文件密钥"的分层密钥派生策略，实现一文件一密。'
            "提供了 CLI 工具支持文件库初始化、文件加密添加、解密提取、安全删除等完整操作。"
            "经测试纯 Python 实现加密吞吐率约 0.6 MB/s。")
    
    # 关键词
    p = find_para(doc, "关键词")
    if p:
        clear_and_set_text(p,
            "关键词（五个）：国密算法；SM4；SM3；保密文件库；密钥派生")
    
    print("  ✅ 封面信息")
    
    # ========== 正文内容 ==========
    print("\n📝 正文内容...")
    
    sections = [
        ("1.作品功能与性能说明", [
            "本作品实现的保密文件库系统提供以下完整功能：",
            "（1）文件库初始化：用户设置口令，系统生成随机盐（salt）并派生主密钥，创建加密存储目录。",
            "（2）文件加密添加：将文件使用 SM4-CBC 模式加密后存入文件库，每个文件使用独立派生的密钥和 IV。",
            "（3）文件解密提取：验证口令后重新派生对应文件密钥，解密并导出到当前目录。",
            "（4）文件列表浏览：显示文件库内文件的名称、原始大小、加密时间等元数据。",
            "（5）文件安全删除：先用随机数据覆盖密文，再执行删除，防止数据残留恢复。",
            "（6）口令修改：验证当前口令后，使用新口令重新派生主密钥。",
            "",
            "性能方面，经测试（纯 Python 实现，无 C 扩展）：",
            "SM4-CBC 加解密速率约 0.6 MB/s，SM3 杂凑速率约 0.57 MB/s。",
        ]),
        ("2.设计与实现方案", [
            "系统采用分层架构设计：CLI 接口层（vault.py）、密钥管理层（key_manager.py）、"
            "国密算法实现层（sm4.py、sm3.py）、文件存储层。",
        ]),
        ("2.1 实现原理", [
            "## SM4 算法",
            "SM4 是 128-bit 分组、128-bit 密钥的分组密码算法，采用 32 轮 Feistel 结构。"
            "轮函数为 X_{i+4}=X_i⊕T(X_{i+1}⊕X_{i+2}⊕X_{i+3}⊕rk_i)，其中 T=L(τ) 为合成置换，"
            "τ 是 4 个 S 盒并行的非线性置换，L 是线性变换 "
            "L(B)=B⊕(B<<<2)⊕(B<<<10)⊕(B<<<18)⊕(B<<<24)。"
            "最后一轮进行反序变换后输出。密钥扩展使用类似结构生成 32 个轮密钥。"
            "本实现支持 ECB 和 CBC 两种模式，采用 PKCS7 填充。",
            "",
            "## SM3 算法",
            "SM3 是 256-bit 输出的密码杂凑算法，采用 Merkle-Damgård 结构。"
            "消息填充后按 512-bit 分组，每块经消息扩展（16 字→68+64 字）和 64 轮压缩函数迭代。"
            "基于 SM3 额外实现了密钥派生函数（SM3-KDF）和消息认证码（HMAC-SM3）。",
            "",
            "## 密钥管理体系",
            '采用"用户口令→主密钥→文件独立密钥"的三级密钥派生策略。'
            "用户口令经 SM3-KDF(salt||password,32) 派生 256-bit 主密钥，"
            "每个文件的加密密钥由 SM3-KDF(master_key||filename||version,16) 派生。"
            "使用 16 字节随机 salt 防彩虹表攻击，存储时仅保存 salt+验证标记，不存储主密钥原文。",
        ]),
        ("2.2运行结果", [
            "SM4 使用国家标准测试向量验证通过（密钥/明文: 0123456789ABCDEFFEDCBA9876543210，"
            "期望密文: 681EDF34D206965E86B3E94F536E4246，实际结果完全匹配）。",
            'SM3 验证通过（输入"abc"输出 66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0）。',
            "端到端功能测试：初始化→添加→列表→提取→删除，全部流程正常运行。错误口令拒绝访问。",
        ]),
        ("2.3技术指标", [
            "加密算法：SM4，分组长度 128 bit，密钥长度 128 bit，32 轮，CBC/ECB 模式。",
            "杂凑算法：SM3，输出 256 bit，块大小 512 bit，64 轮。",
            "密钥管理：主密钥 256 bit，文件密钥 128 bit，salt 128 bit。",
            "运行环境：Python 3.8+，无第三方密码库依赖。",
        ]),
        ("3.系统测试与结果", [
            "测试分三层：单元测试（算法向量验证）、集成测试（端到端流程）、"
            "性能测试（不同数据量下的吞吐率）。",
        ]),
        ("3.1测试方案", [
            "测试环境：MacBook Air (Apple M芯片), macOS, Python 3.12。",
            "测试覆盖算法正确性、功能完整性、加解密性能、安全防护能力。",
        ]),
        ("3.2 功能测试", [
            "8 个功能测试用例全部通过，包括初始化、添加、列表、提取（正确/错误口令）、删除、口令修改。",
        ]),
        ("3.3 性能测试", [
            "SM4-CBC（1KB/10KB/100KB/1MB）：加密速率 0.59/0.61/0.61/0.61 MB/s，"
            "解密速率 0.60/0.61/0.61/0.61 MB/s。",
            "SM3（1KB/10KB/100KB/1MB）：0.53/0.56/0.58/0.57 MB/s。",
            "纯 Python 实现的性能瓶颈来自解释器循环开销，可通过查表法优化 T 盒、使用 JIT 或 C 扩展提升。",
        ]),
        ("3.4 测试数据与结果", [
            "安全性分析：16 字节 salt 防彩虹表；CBC+PKCS7 检测篡改；逐文件独立密钥防横向泄露；"
            "安全删除防止数据残留。",
        ]),
        ("4.应用前景", [
            "个人数据保护、企业文档加密、密码学教学工具、安全审计等场景。"
            "国密算法整体替换是国家密码管理局推进的重要政策方向，本作品展示了国密算法的实际可行性。",
        ]),
        ("5. 结论", [
            "本作品从零实现了 SM4 和 SM3 两种国密算法，均通过标准测试向量验证。"
            "在此基础上构建了完整的保密文件库系统，采用科学的密钥管理体系，"
            "提供完备的功能和安全防护。后续可增加 SM2 公钥加密、图形界面等功能。",
        ]),
    ]
    
    # Add content for each section
    for section_title, content_lines in sections:
        anchor_para = find_para(doc, section_title)
        if anchor_para:
            cursor = anchor_para._element  # last element we inserted after
            for line in content_lines:
                bold = line.startswith("## ")
                text = line[2:] if bold else line
                if line == "":
                    text = ""
                    bold = False
                new_elem = add_paragraph_after_type(cursor, text, bold=bold)
                cursor = new_elem
            print(f"  ✅ {section_title}")
        else:
            print(f"  ⚠️ 未找到: {section_title}")
    
    # ========== 保存 ==========
    out_docx = os.path.join(OUT_DIR, "作品设计报告.docx")
    doc.save(out_docx)
    print(f"\n💾 DOCX: {out_docx}")
    
    # ========== PDF ==========
    print("\n🔄 转换为 PDF...")
    out_pdf = os.path.join(OUT_DIR, "作品设计报告.pdf")
    
    # Try pandoc (needs xelatex for Chinese)
    try:
        result = subprocess.run([
            "pandoc", out_docx, "-o", out_pdf,
            "--pdf-engine=xelatex",
            "-V", "mainfont='Songti SC'",
            "-V", "CJKmainfont='Songti SC'",
        ], capture_output=True, text=True, timeout=60)
        if result.returncode == 0:
            print(f"✅ PDF (pandoc): {out_pdf}")
        else:
            print(f"⚠️  pandoc PDF 转换不完美: {result.stderr[-200:]}")
            print(f"   请在 Word/WPS 中打开 DOCX 另存为 PDF")
    except FileNotFoundError:
        print(f"⚠️  pandoc 未安装，请在 Word/WPS 中打开 DOCX 另存为 PDF")
    
    print("\n✨ 完成！")


if __name__ == "__main__":
    main()
