# Render every glyph the demo needs, once, into a coverage atlas.
#
# Rasterising a full bitmap per GIF frame would mean millions of GetPixel calls.
# Instead each glyph is drawn once as an alpha mask; the frames are then composed
# from those masks in Node, which is both far faster and gives exact control over
# per-character colour.
param(
  [string]$CharsFile,
  [string]$OutDir,
  [int]$FontSize = 15
)

Add-Type -AssemblyName System.Drawing

$chars = [System.IO.File]::ReadAllText($CharsFile, [System.Text.Encoding]::UTF8)
$chars = $chars -replace "`r", "" -replace "`n", ""

$font = New-Object System.Drawing.Font('Cascadia Mono', $FontSize, [System.Drawing.FontStyle]::Regular)
$sf = [System.Drawing.StringFormat]::GenericTypographic
$sf.FormatFlags = [System.Drawing.StringFormatFlags]::MeasureTrailingSpaces

# Cell metrics from a monospace advance.
$probe = New-Object System.Drawing.Bitmap(10, 10)
$pg = [System.Drawing.Graphics]::FromImage($probe)
# Cast to int: Bitmap's constructor rejects the double that Ceiling returns.
$cellW = [int][Math]::Ceiling($pg.MeasureString('MMMMMMMMMM', $font, 1000, $sf).Width / 10)
$cellH = [int][Math]::Ceiling($font.GetHeight($pg) * 1.32)
$pg.Dispose(); $probe.Dispose()

$n = $chars.Length
$bmp = New-Object System.Drawing.Bitmap(($cellW * $n), $cellH)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.TextRenderingHint = 'AntiAliasGridFit'
$g.Clear([System.Drawing.Color]::Black)
$white = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::White)

for ($i = 0; $i -lt $n; $i++) {
  $g.DrawString([string]$chars[$i], $font, $white, [float]($i * $cellW), [float]0, $sf)
}

# Pull the whole buffer out in one LockBits call, then keep only the green
# channel — the glyphs are pure white on black, so it is the coverage mask.
$rect = New-Object System.Drawing.Rectangle(0, 0, $bmp.Width, $bmp.Height)
$data = $bmp.LockBits($rect, [System.Drawing.Imaging.ImageLockMode]::ReadOnly, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
$bytes = New-Object byte[] ($data.Stride * $bmp.Height)
[System.Runtime.InteropServices.Marshal]::Copy($data.Scan0, $bytes, 0, $bytes.Length)
$bmp.UnlockBits($data)

$alpha = New-Object byte[] ($bmp.Width * $bmp.Height)
for ($y = 0; $y -lt $bmp.Height; $y++) {
  $row = $y * $data.Stride
  $out = $y * $bmp.Width
  for ($x = 0; $x -lt $bmp.Width; $x++) {
    $alpha[$out + $x] = $bytes[$row + ($x * 4) + 1]
  }
}

[System.IO.File]::WriteAllBytes((Join-Path $OutDir 'atlas.bin'), $alpha)
$meta = @{ cellW = $cellW; cellH = $cellH; count = $n; width = $bmp.Width; height = $bmp.Height; chars = $chars }
# WriteAllText with an explicit BOM-less encoding: Windows PowerShell 5.1's
# `Set-Content -Encoding UTF8` prepends a BOM, which JSON.parse rejects.
$utf8NoBom = New-Object System.Text.UTF8Encoding $false
[System.IO.File]::WriteAllText((Join-Path $OutDir 'atlas.json'), ($meta | ConvertTo-Json -Compress), $utf8NoBom)

Write-Output "atlas: $n glyphs, cell ${cellW}x${cellH}, $($bmp.Width)x$($bmp.Height) px"
$g.Dispose(); $bmp.Dispose()
