rule PE_Executable
{
    meta:
        description = "Windows PE executable"
        severity = "critical"
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550
}

rule Windows_Shortcut_With_Command
{
    meta:
        description = "LNK shortcut that launches a script interpreter"
        severity = "critical"
    strings:
        $p1 = "powershell" wide ascii nocase
        $p2 = "cmd.exe" wide ascii nocase
        $p3 = "mshta" wide ascii nocase
        $p4 = "wscript" wide ascii nocase
        $p5 = "rundll32" wide ascii nocase
        $p6 = "regsvr32" wide ascii nocase
        $p7 = "certutil" wide ascii nocase
    condition:
        uint32(0) == 0x0000004C and any of them
}

rule PowerShell_Encoded_Or_Download_Cradle
{
    meta:
        description = "PowerShell encoded command or download cradle"
        severity = "high"
    strings:
        $enc = /powershell(\.exe)?[^\n]{0,80}\s-(e|en|enc|enco|encodedcommand)\s+[A-Za-z0-9+\/=]{40,}/ nocase ascii wide
        $iex1 = "IEX" ascii wide fullword
        $iex2 = "Invoke-Expression" ascii wide nocase
        $dl1 = "DownloadString" ascii wide nocase
        $dl2 = "DownloadFile" ascii wide nocase
        $dl3 = "Invoke-WebRequest" ascii wide nocase
        $dl4 = "Net.WebClient" ascii wide nocase
    condition:
        $enc or (any of ($iex*) and any of ($dl*))
}

rule Script_Dropper_JS_VBS_HTA
{
    meta:
        description = "Windows Script Host / HTA dropper behaviour"
        severity = "high"
    strings:
        $o1 = "ActiveXObject" ascii nocase
        $o2 = "WScript.Shell" ascii nocase
        $o3 = "Scripting.FileSystemObject" ascii nocase
        $o4 = "ADODB.Stream" ascii nocase
        $r1 = ".Run(" ascii nocase
        $r2 = ".Exec(" ascii nocase
        $r3 = "SaveToFile" ascii nocase
        $hta = "<hta:application" ascii nocase
    condition:
        filesize < 2MB and ((2 of ($o*) and any of ($r*)) or ($hta and any of ($o*)))
}

rule OneNote_Embedded_File
{
    meta:
        description = "OneNote section with embedded file payload (abused to deliver HTA/BAT/EXE)"
        severity = "high"
    strings:
        $embedded_guid = { E7 16 E3 BD 65 26 11 45 A4 C4 8D 4D 0B 7A 9E AC }
        $s1 = ".hta" wide ascii nocase
        $s2 = ".bat" wide ascii nocase
        $s3 = ".cmd" wide ascii nocase
        $s4 = ".vbs" wide ascii nocase
        $s5 = ".exe" wide ascii nocase
    condition:
        uint32(0) == 0x7B5C52E4 and $embedded_guid and any of ($s*)
}

rule ISO_Image_With_Executable
{
    meta:
        description = "ISO 9660 image containing executable/script/shortcut content"
        severity = "high"
    strings:
        $iso = "CD001" ascii
        $e1 = ".EXE;1" ascii nocase
        $e2 = ".LNK;1" ascii nocase
        $e3 = ".DLL;1" ascii nocase
        $e4 = ".BAT;1" ascii nocase
        $e5 = ".JS;1" ascii nocase
        $e6 = ".VBS;1" ascii nocase
        $e7 = ".lnk" wide nocase
        $e8 = ".exe" wide nocase
    condition:
        $iso at 0x8001 and any of ($e*)
}
