function Get-GoImageTags {
	param([string[]] $Source)

	foreach ($repository in $Source) {
		$listing = docker run --rm $script:goImageSkopeo --command-timeout 60s list-tags --retry-times 1 "docker://${repository}"
		if ($LASTEXITCODE -ne 0) { continue }
		try { $tags = ($listing | ConvertFrom-Json).Tags }
		catch { Write-Warning "Invalid tag listing from ${repository}."; continue }
		if ($tags) { return $tags }
	}
	throw 'Could not discover tags from any source registry.'
}

function Select-NightlyGoImageTags {
	param([string[]] $Current, [string[]] $Available)

	$selected = @($Current)
	foreach ($tag in $Current) {
		if ($tag -notmatch '^\d+\.\d+\.\d+(-[a-z][a-z0-9.-]*)$') { continue }
		$suffix = $Matches[1]
		$latest = $Available | ForEach-Object {
			if ($_ -match ('^(\d+\.\d+\.\d+)' + [regex]::Escape($suffix) + '$')) {
				[pscustomobject]@{ Tag = $_; Version = [version] $Matches[1] }
			}
		} | Sort-Object Version -Descending | Select-Object -First 1
		if ($latest) { $selected += $latest.Tag }
	}
	$selected | Sort-Object -CaseSensitive -Unique
}

function Get-GoImageDigest {
	param([string] $Reference, [string] $AuthDir)

	$mount = if ($AuthDir) { @('-v', "${AuthDir}:/auth:ro") } else { @() }
	$result = docker run --rm @mount --entrypoint /bin/sh $script:goImageSkopeo -c '
		if [ -f /auth/auth.json ]; then set -- --authfile /auth/auth.json "$1"; fi
		skopeo --command-timeout 30s inspect --raw --retry-times 1 "$@" > /tmp/manifest.json &&
		skopeo manifest-digest /tmp/manifest.json
	' -- "docker://${Reference}" 2>&1
	if ($LASTEXITCODE -ne 0) {
		if ("$result" -match '(?i)manifest unknown|name unknown') { return }
		throw "Could not inspect ${Reference}: $result"
	}
	$digest = "$result".Trim()
	if ($digest -cnotmatch '^sha256:[a-f0-9]{64}$') { throw "Invalid digest for ${Reference}." }
	$digest
}

function Copy-GoImageTag {
	param([string] $Tag, [string[]] $Source, [string] $Destination, [string] $AuthDir)

	$digest = $null
	foreach ($repository in $Source) {
		try { $digest = Get-GoImageDigest "${repository}:${Tag}" }
		catch { Write-Warning $_ }
		if ($digest) { break }
	}
	if (!$digest) { throw "Could not resolve ${Tag} from any source registry." }

	if ((Get-GoImageDigest "${Destination}:${Tag}" $AuthDir) -eq $digest) {
		Write-Host "Unchanged: ${Tag}@${digest}"
		return
	}

	$copySources = @($repository) + @($Source | Where-Object { $_ -ne $repository })
	foreach ($copySource in $copySources) {
		docker run --rm -v "${AuthDir}:/auth:ro" $script:goImageSkopeo --command-timeout 2m copy `
			--all --preserve-digests --retry-times 1 --dest-authfile /auth/auth.json `
			"docker://${copySource}@${digest}" "docker://${Destination}:${Tag}"
		if ($LASTEXITCODE -eq 0) {
			$reference = "FROM ${Destination}:${Tag}@${digest} AS builder"
			Write-Host $reference
			if ($env:GITHUB_STEP_SUMMARY) { Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Value "$reference`n" }
			return
		}
	}
	throw "Copy failed for ${Tag} from every source registry."
}

function Save-GoImageCheckpoint {
	param([string] $Path, [string[]] $Remaining)

	ConvertTo-Json -InputObject @($Remaining) -Compress | Set-Content -LiteralPath "${Path}.tmp"
	Move-Item -LiteralPath "${Path}.tmp" -Destination $Path -Force
}

function Sync-GoImage {
	[CmdletBinding()]
	param(
		[Parameter(Position = 0)]
		[string[]] $Tags,
		[string[]] $Source = @('public.ecr.aws/docker/library/golang', 'docker.io/library/golang'),
		[string] $Destination = 'ghcr.io/kjanat/golang',
		[string] $Username = 'kjanat',
		[switch] $Nightly,
		[string] $Checkpoint,
		[switch] $Initialize,
		[ValidateRange(1, 200)]
		[int] $BatchSize = 50,
		[ValidateRange(1, 1800)]
		[int] $BudgetSeconds = 480
	)

	$ErrorActionPreference = 'Stop'
	$script:goImageSkopeo = 'quay.io/skopeo/stable:latest'
	if ($Initialize -and !$Checkpoint) { throw 'Initialization requires a checkpoint path.' }
	if ($Nightly -and ($Checkpoint -or !$Tags)) { throw 'Nightly requires current tags and no checkpoint.' }
	if ($Checkpoint -and $Tags) { throw 'Supply explicit tags or a backfill checkpoint, not both.' }
	if (!$Nightly -and !$Checkpoint -and !$Tags) { throw 'Specify tags or a backfill checkpoint.' }

	$clock = [Diagnostics.Stopwatch]::StartNew()
	$restored = $Checkpoint -and (Test-Path -LiteralPath $Checkpoint)
	if ($restored) {
		$saved = Get-Content -Raw -LiteralPath $Checkpoint | ConvertFrom-Json -NoEnumerate
		if ($saved -isnot [array]) { throw 'Invalid backfill checkpoint.' }
		$Tags = @($saved)
		if (!$Tags.Count) { Write-Host 'Backfill is complete.'; return }
	}
	docker pull $script:goImageSkopeo
	if ($LASTEXITCODE -ne 0) { throw 'Could not update Skopeo.' }
	if ($Checkpoint -and !$restored) {
		$Tags = @(Get-GoImageTags $Source | Sort-Object -CaseSensitive -Unique)
	}
	elseif ($Nightly) {
		$Tags = @(Select-NightlyGoImageTags $Tags (Get-GoImageTags $Source))
	}
	foreach ($tag in $Tags) {
		if ($tag -cnotmatch '\A[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\z') { throw "Invalid image tag: ${tag}" }
	}

	$remaining = @($Tags)
	if ($Checkpoint) { Save-GoImageCheckpoint $Checkpoint $remaining }
	if ($Initialize) { return }

	$token = gh auth token --hostname github.com
	if ($LASTEXITCODE -ne 0 -or !$token) { throw 'Could not obtain GitHub token.' }

	$authDir = [IO.Directory]::CreateTempSubdirectory('statute-go-images-')
	try {
		$token | docker run --rm -i -v "$($authDir.FullName):/auth" $script:goImageSkopeo login `
			--authfile /auth/auth.json --username $Username --password-stdin ghcr.io
		if ($LASTEXITCODE -ne 0) { throw 'Could not authenticate to GHCR.' }

		$failed = @()
		$attempted = 0
		foreach ($tag in $Tags) {
			if ($Checkpoint -and ($attempted -ge $BatchSize -or $clock.Elapsed.TotalSeconds -ge $BudgetSeconds)) { break }
			$attempted++
			try { Copy-GoImageTag $tag $Source $Destination $authDir.FullName }
			catch {
				if (!$Checkpoint) { throw }
				Write-Warning $_
				$failed += $tag
				continue
			}
			if ($Checkpoint) {
				$remaining = @($remaining | Where-Object { $_ -cne $tag })
				Save-GoImageCheckpoint $Checkpoint $remaining
			}
		}
		if ($Checkpoint) {
			# Defer failed tags behind untouched tags so one bad tag cannot starve the queue.
			$remaining = @($remaining | Where-Object { $_ -cnotin $failed }) + $failed
			Save-GoImageCheckpoint $Checkpoint $remaining
			Write-Host "Backfill: ${attempted} attempted; $($remaining.Count) remaining."
			if ($failed.Count) { throw "Failed tags remain queued: $($failed -join ', ')" }
		}
	}
	finally {
		Remove-Item -LiteralPath $authDir.FullName -Recurse -Force
	}
}
