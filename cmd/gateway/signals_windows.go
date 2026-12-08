//go:build windows

package main

import (
	"context"
	"log"
	"os"

	"prompt-clean-gateway/internal/config"
)

func shutdownSignals() []os.Signal {
	return nil
}

func watchReloadSignal(_ context.Context, _ *config.Store, _ *log.Logger) {}
