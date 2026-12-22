//go:build !linux && !windows

package peek

import (
	"context"
	"errors"
)

func systemSource(context.Context, func(packet, bool)) error {
	return errors.New("captured text is not available on this system")
}
