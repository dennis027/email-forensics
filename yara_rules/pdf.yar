rule PDF_Auto_Action_JavaScript
{
    meta:
        description = "PDF with JavaScript triggered on open"
        severity = "high"
    strings:
        $js1 = "/JavaScript" ascii
        $js2 = "/JS" ascii
        $a1 = "/OpenAction" ascii
        $a2 = "/AA" ascii
    condition:
        uint32(0) == 0x46445025 and any of ($js*) and any of ($a*)
}

rule PDF_Launch_Or_EmbeddedFile
{
    meta:
        description = "PDF that launches a program or carries an embedded file"
        severity = "medium"
    strings:
        $launch = "/Launch" ascii
        $emb = "/EmbeddedFile" ascii
    condition:
        uint32(0) == 0x46445025 and any of them
}

rule PDF_Phishing_Lure_Link
{
    meta:
        description = "Short PDF whose main content is a link button (QR / 'view document' lure)"
        severity = "medium"
    strings:
        $uri = "/URI" ascii
        $s1 = "View Document" ascii nocase
        $s2 = "Click here" ascii nocase
        $s3 = "Open Document" ascii nocase
        $s4 = "secure document" ascii nocase
        $s5 = "Review Document" ascii nocase
    condition:
        uint32(0) == 0x46445025 and filesize < 500KB and $uri and any of ($s*)
}
