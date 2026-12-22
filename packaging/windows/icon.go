// Package windows holds the Windows packaging files. The program uses the
// same icon as the installer, for the notification area next to the clock.
package windows

import _ "embed"

//go:embed trafficam.ico
var Icon []byte
