# Shared inert license fixture for the two unsigned Windows test builds.
param([Parameter(Mandatory)][string]$Directory)
[IO.File]::WriteAllText("$Directory\libsodium-LICENSE.txt", "ISC License`nFrank Denis (stand-in)")
