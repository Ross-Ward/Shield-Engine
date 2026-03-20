$sourceDir = "f:\Software Developement\Web Developement\Shield\prx-repo\prx-sd-signatures-main"
$rulesDest = "f:\Software Developement\Web Developement\Shield\rules"
$sigDBPath = "f:\Software Developement\Web Developement\Shield\signatures\open_shield_db.txt"
$stagingPath = "f:\Software Developement\Web Developement\Shield\tmp\hashes_staging.txt"

Write-Host "[*] Starting Bulk Integration via PowerShell (Robust)..."

# 1. Process YARA Rules
$yaraRoot = Join-Path $sourceDir "yara"
$yaraFiles = Get-ChildItem -Path $yaraRoot -Filter *.yar -Recurse
$yCount = 0

foreach ($file in $yaraFiles) {
    try {
        $fullPath = $file.FullName
        $relPath = $fullPath.Substring($yaraRoot.Length + 1)
        $category = Split-Path $relPath -Parent
        if ($category -eq "") { $category = "general" }
        
        $destDir = Join-Path $rulesDest $category
        if (!(Test-Path $destDir)) { 
            New-Item -ItemType Directory -Path $destDir -Force | Out-Null 
        }
        
        $content = Get-Content $fullPath -Raw
        $branded = $content -replace 'rule\s+([A-Za-z0-9_]+)', 'rule SHIELD_$1'
        
        $metaInsert = "    meta:`r`n        shield_engine = `"Shield`"`r`n        shield_category = `"$category`"`r`n"
        if ($branded -match "meta:") {
            $branded = $branded -replace "meta:", $metaInsert
        } else {
            $branded = $branded -replace "{", "{`r`n$metaInsert"
        }
        
        Set-Content -Path (Join-Path $destDir $file.Name) -Value $branded -Force
        $yCount++
    } catch {
        Write-Host "[WARN] Failed to process $($file.Name): $($_.Exception.Message)"
    }
}

Write-Host "[+] Processed $yCount YARA rules"

# 2. Process Hash Lists
$hashRoot = Join-Path $sourceDir "hashes"
$hashFiles = Get-ChildItem -Path $hashRoot -Filter *.txt -Recurse
if (Test-Path $stagingPath) { Remove-Item $stagingPath -Force }
New-Item -ItemType File -Path $stagingPath -Force | Out-Null
$hCount = 0

foreach ($file in $hashFiles) {
    $hashType = "SHA256"
    if ($file.Name -like "*md5*") { $hashType = "MD5" }
    elseif ($file.Name -like "*sha1*") { $hashType = "SHA1" }
    
    $lines = Get-Content $file.FullName
    foreach ($line in $lines) {
        $trimmed = $line.Trim()
        if ($trimmed -eq "" -or $trimmed.StartsWith("#")) { continue }
        
        $parts = $trimmed -split "\s+", 2
        if ($parts.Count -ge 1) {
            $hash = $parts[0]
            $name = if ($parts.Count -ge 2) { $parts[1] } else { "PRX.Imported" }
            Add-Content -Path $stagingPath -Value "$hashType|$($hash.ToLower())|$name"
            $hCount++
        }
    }
}

Write-Host "[*] Merging hashes into database..."
Get-Content $stagingPath | Add-Content -Path $sigDBPath -Force

Write-Host "[+] Integrated $hCount hash entries"
Write-Host "[*] Bulk Integration Complete."
