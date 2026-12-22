// PoisAV's own rules. They describe behaviour, not one malware family, so a match is
// reported to the administrator and nothing is quarantined.

rule Destroys_backups
{
    meta:
        description = "contains several commands that delete backups and switch recovery off, as ransomware does"
    strings:
        $shadow1 = /delete\s+shadows/ nocase ascii wide
        $shadow2 = /shadowcopy\s+(\/nointeractive\s+)?delete/ nocase ascii wide
        $shadow3 = /resize\s+shadowstorage/ nocase ascii wide
        $catalog = /delete\s+(catalog|systemstatebackup)/ nocase ascii wide
        $boot1 = /recoveryenabled\s+no\b/ nocase ascii wide
        $boot2 = /bootstatuspolicy\s+ignoreallfailures/ nocase ascii wide
    condition:
        (1 of ($shadow*)) and ($catalog or 1 of ($boot*))
}

rule Ransom_note_in_program
{
    meta:
        description = "a program that contains the text of a ransom note"
    strings:
        $files = /(your|all)( of)?( your)? (important |personal )?(files|documents|data)[^\x00]{0,60}(encrypted|locked)/ nocase ascii wide
        $pay1 = "bitcoin" nocase ascii wide
        $pay2 = "monero" nocase ascii wide
        $contact1 = ".onion" nocase ascii wide
        $contact2 = "tor browser" nocase ascii wide
        $key1 = "decryption key" nocase ascii wide
        $key2 = "decryptor" nocase ascii wide
        $key3 = "decrypt your files" nocase ascii wide
    condition:
        uint16(0) == 0x5A4D and $files and 1 of ($key*) and (1 of ($pay*) or 1 of ($contact*))
}

rule Hidden_PowerShell_download
{
    meta:
        description = "runs PowerShell in a hidden window and executes something from the internet"
    strings:
        $powershell = "powershell" nocase ascii wide
        $hidden = /-w[a-z]*\s+(hidden|1)\b/ nocase ascii wide
        $get1 = "downloadstring" nocase ascii wide
        $get2 = "downloaddata" nocase ascii wide
        $get3 = "invoke-webrequest" nocase ascii wide
        $get4 = "invoke-restmethod" nocase ascii wide
        $run1 = "invoke-expression" nocase ascii wide
        $run2 = /[^a-z]iex[^a-z]/ nocase ascii wide
        $run3 = "frombase64string" nocase ascii wide
    condition:
        filesize < 2MB and uint16(0) != 0x5A4D and $powershell and $hidden and 1 of ($get*) and 1 of ($run*)
}

rule Shortcut_runs_script_from_internet
{
    meta:
        description = "a shortcut that starts a script program with something from the internet"
    strings:
        $run1 = "powershell" nocase ascii wide
        $run2 = "mshta" nocase ascii wide
        $run3 = "wscript" nocase ascii wide
        $run4 = "cmd.exe" nocase ascii wide
        $web = /https?:\/\// nocase ascii wide
    condition:
        filesize < 1MB and uint32(0) == 0x0000004C and 1 of ($run*) and $web
}
