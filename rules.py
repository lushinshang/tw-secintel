"""公開的挑選規則（關鍵字）。只用來決定「列不列、標哪個詞」，不研判是否為資安事件。"""
import re

# 資訊／資安相關（新聞標題要命中其一）
IT = re.compile(
    r"資安|資訊|資通|駭|個資|網路|網站|官網|系統|伺服器|主機|資料庫|雲端|軟體|程式|App|APP|應用程式|電腦|手機|數位|"
    r"AI|人工智慧|晶片|半導體|資料中心|演算法|帳號|密碼|網銀|行動支付|電子支付|電商|平台|平臺|5G|電信|斷網|當機|"
    r"勒索|釣魚|惡意|病毒|木馬|漏洞|DDoS|加密貨幣|區塊鏈|詐騙(簡訊|網站|App|信)|粉專|臉書|社群帳號", re.I)
# 「資安關鍵字」分頁
SEC = re.compile(r"資安|資通安全|資訊安全|網路安全|網路防禦|駭|個資|詐騙|釣魚|惡意|勒索|外洩|木馬|後門|漏洞|網攻|網路攻擊|DDoS|CVE-", re.I)
# AI 主題（列不列、標哪個主題的依據；不研判內容）。AI 兩字前後不能是英文字母，避免 Gmail、said 之類誤判
_AI_EN = ["ChatGPT", "OpenAI", "Anthropic", "Claude", "Gemini", "Copilot", "DeepSeek", "Grok", "Llama",
          "Mistral", "Qwen", "Perplexity", "Midjourney", "Sora", "Stable Diffusion", "agentic", "prompt injection",
          "jailbreak", "fine-tun(?:e|ed|ing)", "NVIDIA", "Deepfakes?", "generative", "machine learning", "artificial intelligence",
          "neural networks?", "large language models?"]
AI = re.compile(
    r"人工智慧|生成式|大型語言模型|大模型|語言模型|多模態|神經網路|機器學習|深度學習|深偽|AI 代理|代理式|提示詞|越獄|微調|輝達|算力|"
    r"(?<![A-Za-z])(?:(?-i:AI|AGI|LLM|RAG|MCP)|" + "|".join(_AI_EN) + r")s?(?![A-Za-z])", re.I)  # 縮寫要全大寫，避免 Ai Weiwei、rag doll
# 英文來源（NIST 這類綜合來源）用的資安用語
SEC_EN = re.compile(r"cyber|security|vulnerab|exploit|malware|ransomware|breach|phishing|hack|CVE-|zero-day|threat|attack", re.I)
# 金管會裁罰：內文要提到資訊或個資
FSC_BODY = re.compile(
    r"資安|資通安全|資訊安全|資訊系統|資訊作業|個資|個人資料|駭|盜刷|盜用|盜領|"
    r"電腦系統|核心系統|系統[^，。]{0,10}(故障|異常|中斷|容量|壓力測試)|電子郵件")

# 公司重大訊息：主旨命中 KW，或內文命中 KW_BODY，或裁罰且內文提到資訊／個資
MOPS_KW = re.compile(
    r"(?<![投募])資安|資訊安全事件|資通安全|冒名|冒用|盜用|不實發送|網路攻擊|網攻|自動化攻擊|駭客|勒索|電腦病毒|勒索病毒|中毒事件|"
    r"(系統|電腦|伺服器)[^，。]{0,8}病毒|病毒攻擊|公司遭病毒|惡意|入侵|個資|外洩|非法擷取|未經授權|異常存取|"
    r"資訊系統(?![\s\S]{0,3}(股|公司))|系統異常|系統中斷|當機|DDoS|阻斷服務")
MOPS_KW_BODY = re.compile(r"資安事件|資訊安全事件|資通安全事件|冒名|網路攻擊|網攻|自動化攻擊|駭客|暗網|勒索軟體|勒索病毒|未經授權|異常存取|個資外洩|資料外洩|遭入侵|惡意程式|DDoS")
PENALTY = re.compile(r"裁罰|罰鍰|核處|裁處")
PENALTY_BODY = re.compile(r"資訊|個資|個人資料|系統|資安")
NOT_EVENT = re.compile(r"資訊安全(長|主管|專責)|資安(長|主管|專責)")
# 主旨只是撞到「資安」二字的例行公告：公司名含資安、年報修訂、資安委員會人事、投資或增資資安公司
NOISE = re.compile(
    r"使用權資產|年報部[分份]內容|增資安|(?:再)?投資[^，。]{0,8}資安|"
    r"(?:設置|設立|成立|委任|更名)[^，。]{0,20}委員會|委員會[^，。]{0,12}(?:成員|委員|任期|異動)|任期屆滿")
# A 層：主旨明寫資安用詞
TIER_A = re.compile(r"(?<![投募])資安|資通安全|資訊安全|網路攻擊|網攻|駭|勒索(軟體|病毒)|電腦病毒|DDoS|阻斷服務|個資|個人資料|資料外洩|外洩事件|入侵")

# 不放上公開頁的重訊：主旨可能指名個人。加了稱謂的，或「提到訴訟或個人身分、且主旨沒明寫資安」的
PERSON = re.compile(r"先生|女士|小姐")
LEGAL = re.compile(r"訴訟|起訴|公訴|被告|提告|告訴|告發|判決|檢察|檢調|法院|搜索|約談|董事|監察人|監事|獨董|股東|經理|員工|代表人|負責人|發言人|主管|委員|解任|競業")
# 公開資料不得出現的字串
LEAK = re.compile(r"/Users/|/home/runner|protonmail|@gmail\.com")


def mops_private(subject):
    return bool(PERSON.search(subject) or (LEGAL.search(subject) and not TIER_A.search(subject)))


def mops_match(subject, body=""):
    """回傳 (列不列, 命中詞, 層級)。歷史資料沒有內文時只看主旨。"""
    if NOT_EVENT.search(subject) or NOISE.search(subject):
        return False, [], ""
    m = MOPS_KW.search(subject) or MOPS_KW_BODY.search(body)
    if not m and PENALTY.search(subject) and PENALTY_BODY.search(body):
        m = PENALTY.search(subject)
    a = TIER_A.search(subject)
    terms = sorted({x.group(0) for x in (m, a) if x})
    return bool(m or a), terms, ("A" if a else "B")
