package main

// version is set at build time by packaging/windows/build.sh and the release
// workflow:
//
//	go build -ldflags "-X main.version=v0.1.0" ./cmd/trafficam
//
// A plain "go build" leaves it as "dev".
var version = "dev"

// windowed is "yes" in trafficamw.exe, the Windows build without a console
// (see desktop_windows.go), and empty everywhere else.
var windowed = ""
