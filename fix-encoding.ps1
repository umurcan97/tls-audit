# Bozuk karakterleri string olarak degistir (char degil, string!)
$path = "$PWD\report\report.md"
$content = [System.IO.File]::ReadAllText($path, [System.Text.Encoding]::UTF8)

# Her bozuk karakter kombinasyonunu string olarak olustur
$badEmDash1 = [string][char]0x00E2 + [char]0x20AC + [char]0x201C
$badEmDash2 = [string][char]0x00E2 + [char]0x20AC + [char]0x201D
$badApostrophe = [string][char]0x00E2 + [char]0x20AC + [char]0x2019
$badQuote = [string][char]0x00E2 + [char]0x20AC + [char]0x2018
$badPrefix = [string][char]0x00E2 + [char]0x20AC

# String.Replace(string, string) kullan
$content = $content.Replace($badEmDash1, [string][char]0x2014)
$content = $content.Replace($badEmDash2, [string][char]0x2014)
$content = $content.Replace($badApostrophe, [string][char]0x2019)
$content = $content.Replace($badQuote, [string][char]0x2018)
$content = $content.Replace($badPrefix, "")

# UTF-8 BOM'suz yaz
[System.IO.File]::WriteAllText($path, $content, [System.Text.UTF8Encoding]::new($false))

Write-Host "Encoding fixed. First 5 lines:"
Get-Content $path | Select-Object -First 5
