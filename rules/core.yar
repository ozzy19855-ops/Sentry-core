rule EICAR_Test_File
{
    meta:
        description = "EICAR anti-malware test file"
        severity = "test"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar at 0
}

rule PowerShell_Download_Cradle
{
    meta:
        description = "PowerShell that downloads and executes a remote payload in memory"
    strings:
        $iex1 = "IEX" ascii wide nocase
        $iex2 = "Invoke-Expression" ascii wide nocase
        $dl1 = "DownloadString" ascii wide nocase
        $dl2 = "DownloadData" ascii wide nocase
        $dl3 = "Net.WebClient" ascii wide nocase
        $dl4 = "Invoke-WebRequest" ascii wide nocase
        $enc = "FromBase64String" ascii wide nocase
        $hidden = "-w hidden" ascii wide nocase
    condition:
        filesize < 2MB and 1 of ($iex*) and 2 of ($dl*, $enc, $hidden)
}

rule Linux_CoinMiner_XMRig
{
    meta:
        description = "XMRig-family cryptocurrency miner"
    strings:
        $a = "xmrig" ascii nocase
        $b = "stratum+tcp://" ascii
        $c = "randomx" ascii nocase
        $d = "--donate-level" ascii
        $e = "cryptonight" ascii nocase
    condition:
        uint32(0) == 0x464c457f and 3 of them
}

rule Linux_Reverse_Shell_Dropper
{
    meta:
        description = "Shell script that fetches a payload into a world-writable location and executes it"
    strings:
        $fetch1 = "curl " ascii
        $fetch2 = "wget " ascii
        $tmp1 = "/tmp/" ascii
        $tmp2 = "/dev/shm/" ascii
        $tmp3 = "/var/tmp/" ascii
        $exec1 = "chmod +x" ascii
        $exec2 = "chmod 777" ascii
        $bg = "nohup " ascii
        $shell = "#!/bin/" ascii
    condition:
        $shell at 0 and filesize < 64KB and 1 of ($fetch*) and 1 of ($tmp*) and 1 of ($exec*, $bg)
}

rule Ransomware_Note_Generic
{
    meta:
        description = "Executable embedding typical ransom-note language and shadow-copy deletion"
    strings:
        $n1 = "your files have been encrypted" ascii wide nocase
        $n2 = "decrypt your files" ascii wide nocase
        $n3 = "bitcoin" ascii wide nocase
        $n4 = ".onion" ascii wide nocase
        $v1 = "vssadmin delete shadows" ascii wide nocase
        $v2 = "wmic shadowcopy delete" ascii wide nocase
        $v3 = "bcdedit /set {default} recoveryenabled no" ascii wide nocase
    condition:
        uint16(0) == 0x5a4d and (2 of ($n*) and 1 of ($v*))
}

rule Process_Injection_Shellcode_Loader
{
    meta:
        description = "PE resolving the classic remote-thread injection API set by name"
    strings:
        $a1 = "VirtualAllocEx" ascii
        $a2 = "WriteProcessMemory" ascii
        $a3 = "CreateRemoteThread" ascii
        $a4 = "OpenProcess" ascii
        $g1 = "GetProcAddress" ascii
        $g2 = "LoadLibraryA" ascii
    condition:
        uint16(0) == 0x5a4d and all of ($a*) and all of ($g*) and filesize < 1MB
}
