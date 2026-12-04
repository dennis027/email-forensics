rule HTML_Smuggling
{
    meta:
        description = "HTML smuggling: script assembles a binary blob client-side and triggers a download"
        severity = "critical"
    strings:
        $b1 = "new Blob" ascii nocase
        $b2 = "msSaveOrOpenBlob" ascii nocase
        $b3 = "createObjectURL" ascii nocase
        $d1 = "atob(" ascii nocase
        $d2 = "Uint8Array" ascii nocase
        $d3 = "charCodeAt" ascii nocase
        $dl = ".download" ascii nocase
    condition:
        filesize < 20MB and any of ($b*) and any of ($d*) and $dl
}

rule HTML_Credential_Harvest_Form
{
    meta:
        description = "HTML page with a password form posting to a remote/scripted endpoint"
        severity = "high"
    strings:
        $form = "<form" ascii nocase
        $pw = /type\s*=\s*["']?password/ ascii nocase
        $post1 = /action\s*=\s*["']?https?:\/\// ascii nocase
        $post2 = ".php" ascii nocase
        $post3 = "fetch(" ascii nocase
        $post4 = "XMLHttpRequest" ascii nocase
        $post5 = "api.telegram.org" ascii nocase
        $post6 = "$.ajax" ascii nocase
    condition:
        filesize < 5MB and $form and $pw and any of ($post*)
}

rule HTML_Telegram_Exfil
{
    meta:
        description = "Phishing kit exfiltrating to a Telegram bot"
        severity = "critical"
    strings:
        $t = /api\.telegram\.org\/bot[0-9]{6,12}:[A-Za-z0-9_\-]{30,}/ ascii nocase
    condition:
        $t
}

rule HTML_Obfuscated_Redirect
{
    meta:
        description = "Heavily obfuscated JavaScript redirect/loader in HTML"
        severity = "medium"
    strings:
        $u1 = "unescape(" ascii nocase
        $u2 = "atob(" ascii nocase
        $u3 = "String.fromCharCode" ascii nocase
        $u4 = "eval(" ascii nocase
        $r1 = "window.location" ascii nocase
        $r2 = "document.location" ascii nocase
        $r3 = "location.replace" ascii nocase
        $r4 = "document.write" ascii nocase
    condition:
        filesize < 5MB and 2 of ($u*) and any of ($r*)
}

rule HTML_Brand_Login_Page
{
    meta:
        description = "Local HTML login page impersonating a major provider"
        severity = "high"
    strings:
        $pw = /type\s*=\s*["']?password/ ascii nocase
        $b1 = "Microsoft" ascii nocase
        $b2 = "Office 365" ascii nocase
        $b3 = "OneDrive" ascii nocase
        $b4 = "SharePoint" ascii nocase
        $b5 = "Outlook" ascii nocase
        $b6 = "DocuSign" ascii nocase
        $b7 = "Adobe" ascii nocase
        $b8 = "PayPal" ascii nocase
        $b9 = "Webmail" ascii nocase
    condition:
        filesize < 5MB and $pw and 2 of ($b*)
}
