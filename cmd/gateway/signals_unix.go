//go:build !windows

package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"

	"prompt-clean-gateway/internal/config"
)

func shutdownSignals() []os.Signal {
	return []os.Signal{syscall.SIGTERM}
}

func watchReloadSignal(ctx context.Context, store *config.Store, logger *log.Logger) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	go func() {
		defer signal.Stop(ch)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ch:
				logger.Printf("[reload] received SIGHUP, reloading all profile rules...")
				res := store.ReloadAll()
				logger.Printf("[reload] result: %v", res)
			}
		}
	}()
}
