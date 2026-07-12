param(
    [Parameter(Mandatory = $true)]
    [string]$InputPath,

    [int]$StartContestId = 51,
    [int]$EndContestId = 100
)

# Count findings per contest ID from a CSV-like file where the first column is the contest ID.
$findings = @{}
$lines = Get-Content $InputPath
foreach ($line in $lines) {
    if ($line -match '^(\d+),') {
        $contestId = [int]$Matches[1]
        if ($findings.ContainsKey($contestId)) {
            $findings[$contestId]++
        } else {
            $findings[$contestId] = 1
        }
    }
}

# Output findings count for the requested contest range.
for ($i = $StartContestId; $i -le $EndContestId; $i++) {
    $count = if ($findings.ContainsKey($i)) { $findings[$i] } else { 0 }
    Write-Host "$i,$count"
}
