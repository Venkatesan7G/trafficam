//go:build !linux && !windows

package main

import "context"

func (d *desktop) runTray(ctx context.Context) { <-ctx.Done() }
