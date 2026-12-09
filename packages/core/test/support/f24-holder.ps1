param($p,$share,$ready,$releaseAfterArmedMs,$dir)
# f24: a .NET holder of a file with the given sharing (Read, ReadWrite, or ReadWrite, Delete). With releaseAfterArmedMs >= 0 it
# lets go that long after an armed copy (*.armed) appears in dir; otherwise when its standard input ends.
$ErrorActionPreference='Stop'
$fs=[IO.File]::Open($p,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]$share)
[IO.File]::WriteAllText($ready,[string]$PID)
if($releaseAfterArmedMs -ne 'never'){
 # MR-334 (harness): a deadline of its own. With no armed copy within 120 s (the rotation was refused before arming, or the test
 # ended), the holder lets go and exits 3, so it can never keep the test process alive (the 124c1695 Windows run hung 3 h on one).
 $until=[DateTime]::UtcNow.AddSeconds(120)
 while(@([IO.Directory]::GetFiles($dir,'*.armed')).Count -eq 0){
  if([DateTime]::UtcNow -gt $until){ $fs.Close(); exit 3 }
  [Threading.Thread]::Sleep(5)
 }
 [Threading.Thread]::Sleep([int]$releaseAfterArmedMs)
 $fs.Close(); exit 0
}
while(([Console]::In.ReadLine()) -ne $null){ }
$fs.Close()
