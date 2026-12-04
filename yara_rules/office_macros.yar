rule Office_VBA_Macro_AutoExec
{
    meta:
        description = "Office document with a VBA project and an auto-execute entry point"
        severity = "high"
        reference = "https://learn.microsoft.com/en-us/office/vba/library-reference/concepts/getting-started-with-vba-in-office"
    strings:
        $vba1 = "VBA_PROJECT" wide ascii nocase
        $vba2 = "vbaProject.bin" ascii nocase
        $vba3 = "Attribute VB_Name" ascii
        $auto1 = "AutoOpen" ascii nocase
        $auto2 = "Document_Open" ascii nocase
        $auto3 = "Workbook_Open" ascii nocase
        $auto4 = "Auto_Open" ascii nocase
        $auto5 = "Document_Close" ascii nocase
    condition:
        (uint32(0) == 0xE011CFD0 or uint32(0) == 0x04034B50) and any of ($vba*) and any of ($auto*)
}

rule Office_VBA_Suspicious_Calls
{
    meta:
        description = "VBA macro referencing process execution / download primitives"
        severity = "critical"
    strings:
        $vba = "Attribute VB_Name" ascii
        $s1 = "Shell" ascii nocase fullword
        $s2 = "WScript.Shell" ascii nocase
        $s3 = "CreateObject" ascii nocase
        $s4 = "URLDownloadToFile" ascii nocase
        $s5 = "MSXML2.XMLHTTP" ascii nocase
        $s6 = "powershell" ascii nocase
        $s7 = "ADODB.Stream" ascii nocase
        $s8 = "CallByName" ascii nocase
    condition:
        $vba and 3 of ($s*)
}

rule Office_Template_Injection
{
    meta:
        description = "OOXML relationship pointing to a remote template (remote template injection)"
        severity = "high"
    strings:
        $rel = "attachedTemplate" ascii
        $mode = "TargetMode=\"External\"" ascii
        $http = /Target="https?:\/\/[^"]+"/ ascii
    condition:
        $rel and $mode and $http
}

rule RTF_Embedded_Object_Exploit
{
    meta:
        description = "RTF with embedded OLE object (CVE-2017-11882 / Equation Editor style)"
        severity = "high"
    strings:
        $obj = "\\objdata" ascii nocase
        $objupdate = "\\objupdate" ascii nocase
        $eq = "Equation.3" ascii nocase
        $eq_hex = "4571756174696f6e2e33" ascii nocase
    condition:
        uint32(0) == 0x74725C7B and $obj and ($objupdate or $eq or $eq_hex)
}
