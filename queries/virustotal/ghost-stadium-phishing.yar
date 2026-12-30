// ==============================================================================
// Astrolabe — VirusTotal Livehunt / YARA Rules for GHOST STADIUM Phishing
// Source: https://www.validin.com/blog/ghost_stadium/
// Authors: Elliot Roe, Sreekar Madabushi (Validin)
// ==============================================================================

rule FifaPhishing {
    meta:
        author = "Elliot Roe, Sreekar Madabushi (Validin)"
        description = "Detects GHOST STADIUM FIFA World Cup 2026 phishing pages based on HTML title, malformed hospitality text, and unspaced food & drink lounge string"
        reference = "https://www.validin.com/blog/ghost_stadium/"
    strings:
        $title = "FIFA World Cup 2026™ Tickets | Host Cities, Dates, Teams, Tickets"
        $a = "FIFA World Cup 2026TOfficial Hospitality"
        $b = "Experience the best of the World Cup with premium tickets food &amp;drinklounge entry and more!"
    condition:
        $title or ($a and $b)
}

rule GoogleTranslate_Chinese_Comments {
    meta:
        author = "Elliot Roe, Sreekar Madabushi (Validin)"
        description = "Detects Chinese translation instructions left in phishing landing page source HTML"
        reference = "https://www.validin.com/blog/ghost_stadium/"
    strings:
        $c1 = "翻译说明："
        $c2 = "保留所有HTML标签"
        $c3 = "仅翻译文本内容"
        $c4 = "专业术语保持行业标准译法"
    condition:
        2 of ($c*)
}
