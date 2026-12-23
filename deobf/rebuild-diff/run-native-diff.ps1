# 编译 rebuild 源码 -> 反向改名 -> 与原始 native 机器码做差分。
# 用法: pwsh -File run-native-diff.ps1 [-WorkDir <临时目录>] [-Filter <方法正则>] [-BudgetMs 700] [-Extra 6]
param(
    [string]$WorkDir = (Join-Path $env:TEMP 'opencode\bd-263-work'),
    [string]$Filter = '.',
    [int]$BudgetMs = 700,
    [int]$Extra = 6,
    [string]$Python = "$env:LOCALAPPDATA\Python\pythoncore-3.14-64\python.exe",
    [string]$JavaHome = "$env:USERPROFILE\.jdks\jdk-25.0.5+8"
)
$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path      # 1223 26.3
$Deobf = Join-Path $Root 'deobf'
$Rebuild = Join-Path $Root 'rebuild'
$Javac = Join-Path $JavaHome 'bin\javac.exe'
$Java = Join-Path $JavaHome 'bin\java.exe'
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
$Work = $WorkDir.Replace('\', '/')

function Step([string]$Name, [scriptblock]$Body) {
    Write-Host "== $Name"
    & $Body
    if ($LASTEXITCODE -ne 0) { throw "$Name failed (exit $LASTEXITCODE)" }
}

# 1) 编译 rebuild 源码。Loom 编译期使用应用过 access widener 的 minecraft jar，位于 rebuild/.gradle/loom-cache。
$Widened = Get-ChildItem (Join-Path $Rebuild '.gradle\loom-cache\minecraftMaven') -Recurse -Filter 'minecraft-merged-*.jar' |
    Where-Object { $_.FullName -notmatch 'sources' } | Select-Object -First 1
if (-not $Widened) { throw '未找到 Loom 的 minecraft-merged-*.jar，请先在 rebuild 下执行一次 compileJava' }
$HostCp = Get-Content (Join-Path $Deobf 'build\host-classpath.txt') |
    Where-Object { $_.Trim() } | ForEach-Object { $_.Trim() } |
    Where-Object { $_ -notmatch 'fabric-loom/26\.3/minecraft-merged\.jar$' }
$Libs = Get-ChildItem (Join-Path $Deobf 'lib') -Filter '*.jar' | ForEach-Object { $_.FullName.Replace('\', '/') }
$CpEntries = @($Widened.FullName.Replace('\', '/')) + $HostCp + $Libs
$CpFile = Join-Path $WorkDir 'javac-cp.txt'
Set-Content -LiteralPath $CpFile -Encoding UTF8 -Value ('-cp "' + ($CpEntries -join ';') + '"')
$SrcFile = Join-Path $WorkDir 'javac-src.txt'
Get-ChildItem (Join-Path $Rebuild 'src\main\java') -Recurse -Filter '*.java' |
    ForEach-Object { '"' + $_.FullName.Replace('\', '/') + '"' } |
    Set-Content -LiteralPath $SrcFile -Encoding UTF8

$Classes = Join-Path $WorkDir 'classes'
if (Test-Path $Classes) { Remove-Item $Classes -Recurse -Force }
New-Item -ItemType Directory -Path $Classes | Out-Null
Step 'javac rebuild sources' { & $Javac -encoding UTF-8 -proc:none -g:none -nowarn -Xmaxerrs 200 -d $Work/classes "@$CpFile" "@$SrcFile" }

# 2) 反向改名工具
$Asm = (Get-ChildItem (Join-Path $Deobf 'lib') -Filter 'asm*.jar' | ForEach-Object { $_.FullName }) -join ';'
$ToolOut = Join-Path $WorkDir 'tool'
New-Item -ItemType Directory -Force -Path $ToolOut | Out-Null
Step 'javac ReverseRename' { & $Javac -encoding UTF-8 -nowarn -cp $Asm -d $Work/tool (Join-Path $PSScriptRoot 'ReverseRename.java') }
$Restored = Join-Path $WorkDir 'rebuild-restored.jar'
Step 'reverse rename' { & $Java -cp "$Work/tool;$Asm" ReverseRename (Join-Path $Root 'mappings\symbols.tsv') $Work/classes $Restored (Join-Path $WorkDir 'unmapped-members.tsv') (Join-Path $PSScriptRoot 'lambda-aliases.tsv') }

# 3) 差分 harness（Cases/JniHost/Scenario）
$Joml = $CpEntries | Where-Object { $_ -match 'joml' } | Select-Object -First 1
$Hc = Join-Path $WorkDir 'hc'
New-Item -ItemType Directory -Force -Path $Hc | Out-Null
Push-Location (Join-Path $Deobf 'native-diff')
try {
    Step 'javac harness' { & $Javac -encoding UTF-8 -nowarn -d $Work/hc -cp "$(Join-Path $Deobf 'native-lift\lib\*');$Joml" Cases.java JniHost.java Scenario.java }
    $CpList = Join-Path $WorkDir 'diff-cp.txt'
    Copy-Item (Join-Path $Deobf 'build\host-classpath.txt') $CpList -Force
    $OrigJar = Get-ChildItem $Root -Filter '*-obf.jar' | Where-Object { $_.Name -notmatch 'deobf' } | Select-Object -First 1
    $env:DEOBF_JDK = $JavaHome
    Step 'native diff' { & $Python -X utf8 diff.py $Work/hc $Restored $OrigJar.FullName $CpList $Filter $BudgetMs $Extra }
    $OutName = if ($Filter -eq '.') { 'rebuild-native-diff.tsv' } else { 'rebuild-native-diff-filtered.tsv' }
    Copy-Item (Join-Path $Deobf 'native-diff\build\diff.tsv') (Join-Path $Root "reports\$OutName") -Force
    Write-Host "result: $(Join-Path $Root "reports\$OutName")"
} finally { Pop-Location }
