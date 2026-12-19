# Known bugs

These defects were found while building the Pester suite and are still open.

| Priority | Bug | Explanation / reason | Fix |
| --- | --- | --- | --- |
| Low | Certificate template periods are stored as unreadable text (`src/Collectors.ps1`, `Get-AdcsDirectoryInventory`) | `pKIExpirationPeriod` and `pKIOverlapPeriod` are 8-byte binary values. Casting them with `[string]` joins the byte values with spaces, so validity and renewal periods can't be read or compared. The fix is on hold because the byte encoding could not be confirmed from a primary source: the [MS-CRTD] attribute sections were not retrievable, and the ADSchema pages give only the `Object(Replica-Link)` syntax. | Confirm the encoding in [MS-CRTD] and capture a real template value as a fixture. If it is a little-endian negative count of 100-nanosecond intervals, convert with `[timespan]::FromTicks(-[BitConverter]::ToInt64($bytes, 0))` and store an ISO 8601 duration or a number of days. |
