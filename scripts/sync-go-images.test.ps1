$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/sync-go-images.ps1"

function Assert-Equal($Actual, $Expected) {
	if ("$Actual" -cne "$Expected") { throw "Expected [$Expected], got [$Actual]." }
}

$script:digests = @{}
$script:sourceDigest = 'sha256:' + 'a' * 64
$script:oldDigest = 'sha256:' + 'b' * 64
$script:copies = @()
$script:listings = 0

function gh {
	$global:LASTEXITCODE = 0
	'fake-token'
}

function docker {
	$global:LASTEXITCODE = 0
	if ($args -contains 'list-tags') {
		$script:listings++
		'{"Tags":["c","b","a"]}'
	}
	elseif ($args -contains 'copy') {
		$tag = ($args[-1] -split ':')[-1]
		$script:copies += $tag
		$script:digests[$tag] = $script:sourceDigest
	}
	elseif ($args[0] -eq 'run' -and $args -contains '--entrypoint') {
		$tag = ($args[-1] -split ':')[-1]
		if ($args[-1] -like 'docker://ghcr.io/*') {
			if ($tag -eq 'denied') { $global:LASTEXITCODE = 1; 'unauthorized' }
			elseif ($script:digests.ContainsKey($tag)) { $script:digests[$tag] }
			else { $global:LASTEXITCODE = 1; 'manifest unknown' }
		}
		elseif ($tag -eq 'b' -and $script:failB) {
			$global:LASTEXITCODE = 1
			'manifest unknown'
		}
		else { $script:sourceDigest }
	}
}

$available = @('1.27.9-bookworm', '1.27.10-bookworm', '1.28rc1-bookworm', '1.28.1-windowsservercore', '1.28.2-alpine')
Assert-Equal @(Select-NightlyGoImageTags @('1.27.4-bookworm') $available) @('1.27.10-bookworm', '1.27.4-bookworm')
$script:digests['same'] = $script:sourceDigest
$script:digests['old'] = $script:oldDigest
Sync-GoImage -Tags @('same', 'old', 'missing')
Assert-Equal $script:copies @('old', 'missing')
try { Sync-GoImage -Tags @('denied'); throw 'Expected a destination lookup error.' }
catch { if ($_ -notmatch 'unauthorized') { throw } }
Assert-Equal $script:copies @('old', 'missing')

$dir = [IO.Directory]::CreateTempSubdirectory('statute-sync-test-')
try {
	$path = Join-Path $dir.FullName checkpoint.json
	$script:failB = $true
	try { Sync-GoImage -Checkpoint $path -BatchSize 2; throw 'Expected failed tag to be reported.' }
	catch { if ($_ -notmatch 'Failed tags remain queued: b') { throw } }
	Assert-Equal (Get-Content $path) '["c","b"]'
	Assert-Equal $script:copies @('old', 'missing', 'a')

	# Simulate a runner stopping after the copy, but before saving progress.
	$script:digests['c'] = $script:sourceDigest
	$script:failB = $false
	Sync-GoImage -Checkpoint $path -BatchSize 1
	Assert-Equal (Get-Content $path) '["b"]'
	Sync-GoImage -Checkpoint $path -BatchSize 1
	Assert-Equal (Get-Content $path) '[]'
	Sync-GoImage -Checkpoint $path -BatchSize 1
	Assert-Equal $script:copies @('old', 'missing', 'a', 'b')
	Assert-Equal $script:listings 1
}
finally {
	Remove-Item -LiteralPath $dir.FullName -Recurse -Force
}
'Go image sync tests passed.'
