# Count findings per contest ID
$findings = @{}
$lines = Get-Content "C:\Users\24978\.cursor\projects\f-AutoAudit-rag-improvement\agent-tools\79a9aefc-694c-49a0-a553-46cd756329f9.txt"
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

# Output findings count for contests 51-100
for ($i = 51; $i -le 100; $i++) {
    $count = if ($findings.ContainsKey($i)) { $findings[$i] } else { 0 }
    Write-Host "$i,$count"
}
