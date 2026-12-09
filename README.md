# tw-secintel｜資訊資安情資彙整

整理公開的臺灣與國際資訊、資安、AI 消息，只收錄**日期、標題與原始連結**。  
本站**不研判是否為資安事件**，也不合併同一事件的多則公告或報導，內容以原公告、原報導為準。

[最新情資](https://lushinshang.github.io/tw-secintel/) · [網站說明](https://lushinshang.github.io/tw-secintel/docs.html) · [歷史查詢](https://lushinshang.github.io/tw-secintel/history.html) · [資料敘事](https://lushinshang.github.io/tw-secintel/index2.html)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/preview-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="assets/preview-light.png">
  <img alt="tw-secintel 資料敘事頁：CISA 已知遭利用漏洞點陣圖" src="assets/preview-dark.png">
</picture>

## 資料流程

```mermaid
flowchart TD
  A["公開資訊與資安來源"] --> B["定時收錄（只取日期、標題、原始連結）"]
  B --> C["公開規則挑選與欄位白名單檢查"]
  C --> D["靜態情資頁面（連回原公告與原報導）"]
```

## 收錄範圍

- **漏洞警示**：CISA KEV（近 90 天附 NVD CVSS、CISA-ADP SSVC 與 FIRST EPSS 分數，原樣引用不研判）、TWCERT/CC 與原廠安全通告（Microsoft MSRC、Cisco PSIRT、Fortinet PSIRT、Synology、QNAP）
- **公司重大訊息**：臺灣上市、上櫃公司公開重訊（依 [rules.py](rules.py) 關鍵字篩選，排除例行公告與可能指名個人的主旨）
- **官方資訊與統計**：資通安全署、國家資通安全研究院、TACERT、金管會、CISA
- **新聞與研究部落格**：臺灣與國際資安、AI 相關媒體與部落格

完整來源清單、更新排程與挑選／排除規則請見 [網站說明](https://lushinshang.github.io/tw-secintel/docs.html) 與 [rules.py](rules.py)。

## 來源出處與更正下架

> [!NOTE]
> - 漏洞分數出處：CVSS、SSVC 取自 NVD API；EPSS 取自 [FIRST EPSS](https://www.first.org/epss/)。
> - This product uses the NVD API but is not endorsed or certified by the NVD.
> - 內容有誤或需要下架，請開 [GitHub Issue](https://github.com/lushinshang/tw-secintel/issues)，7 天內處理。
