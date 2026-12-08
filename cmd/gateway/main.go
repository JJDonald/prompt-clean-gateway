package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"time"

	"prompt-clean-gateway/internal/admin"
	"prompt-clean-gateway/internal/config"
	"prompt-clean-gateway/internal/debugbuf"
	"prompt-clean-gateway/internal/proxy"
	"prompt-clean-gateway/internal/rules"
	"prompt-clean-gateway/internal/toolmap"
)

var version = "0.1.0"

func main() {
	cfgPath := flag.String("config", envOrDefault("CLEAN_GW_CONFIG", "./configs/config.json"), "path to gateway JSON config")
	checkOnly := flag.Bool("check", false, "validate config and rule files then exit")
	showVersion := flag.Bool("version", false, "print version and exit")

	// CLI offline batch/stdin dry-run mode (useful for regression & Python parity verification).
	applyStdin := flag.Bool("apply-stdin", false, "read JSON request from stdin, apply -rules, output JSON result")
	rulesPath := flag.String("rules", "", "rules JSON file for -apply-stdin")
	toolMapPath := flag.String("tool-mapping", "", "optional toolMapping JSON file for -apply-stdin")
	protocol := flag.String("protocol", "responses", "ingress protocol for -apply-stdin (responses|chat|anthropic)")
	provider := flag.String("provider", "", "virtual provider for -apply-stdin")
	model := flag.String("model", "", "resolved model override for -apply-stdin")
	toolSchema := flag.Bool("tool-schema", false, "enable toolSchemaInToolDescription for -apply-stdin")
	cleanSchemaExamples := flag.Bool("clean-schema-examples", false, "enable cleanToolSchemaExamples for -apply-stdin")
	flag.Parse()

	if *showVersion {
		fmt.Printf("prompt-clean-gateway %s\n", version)
		return
	}

	if *applyStdin {
		if err := runApplyStdin(*rulesPath, *toolMapPath, *protocol, *provider, *model, *toolSchema, *cleanSchemaExamples); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	logger := log.New(os.Stdout, "", log.LstdFlags|log.LUTC)
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		logger.Fatalf("[init] load config failed: %v", err)
	}

	store, err := config.NewStore(cfg, logger)
	if err != nil {
		logger.Fatalf("[init] initialize store failed: %v", err)
	}

	if *checkOnly {
		for _, sum := range store.Summaries() {
			logger.Printf("[check] ok profile=%s prefix=%s upstream=%s provider=%s passthrough=%v rules=%d rev=%s toolMap=%v(exact=%d,prefix=%d,rev=%s)",
				sum.Name, sum.PathPrefix, sum.Upstream, sum.Provider, sum.Passthrough, sum.RuleCount, sum.Revision,
				sum.ToolMappingEnabled, sum.ToolMappingExactCount, sum.ToolMappingPrefixCount, sum.ToolMappingRevision)
		}
		return
	}

	debugRing := debugbuf.New(cfg.Debug.Enabled, cfg.Debug.BufferSize, cfg.Debug.MaxSnippetChars)
	proxyHandler := proxy.NewHandler(store, debugRing, logger)
	adminHandler := admin.NewServer(version, store, debugRing)

	proxyServer := &http.Server{
		Addr:              cfg.Listen,
		Handler:           proxyHandler,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	adminServer := &http.Server{
		Addr:              cfg.AdminListen,
		Handler:           adminHandler,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Background hot-reload file watcher + platform SIGHUP reloader.
	go store.Watch(ctx)
	watchReloadSignal(ctx, store, logger)

	errCh := make(chan error, 2)
	go func() {
		logger.Printf("[proxy] listening on %s (version=%s)", cfg.Listen, version)
		if err := proxyServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("proxy server: %w", err)
		}
	}()
	go func() {
		logger.Printf("[admin] listening on %s (auth=%v)", cfg.AdminListen, cfg.AdminKey != "")
		if err := adminServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("admin server: %w", err)
		}
	}()

	sigCh := make(chan os.Signal, 2)
	sigs := append([]os.Signal{os.Interrupt}, shutdownSignals()...)
	signal.Notify(sigCh, sigs...)

	select {
	case sig := <-sigCh:
		logger.Printf("[shutdown] received signal %v, draining...", sig)
	case err := <-errCh:
		logger.Printf("[fatal] %v", err)
	}

	cancel()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer shutdownCancel()
	_ = adminServer.Shutdown(shutdownCtx)
	_ = proxyServer.Shutdown(shutdownCtx)
	proxyHandler.CloseIdleConnections()
	logger.Printf("[shutdown] clean exit")
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func runApplyStdin(rulesPath, toolMapPath, protocol, provider, model string, toolSchema, cleanExamples bool) error {
	if rulesPath == "" {
		return errors.New("-rules is required with -apply-stdin")
	}
	rawRules, err := os.ReadFile(rulesPath)
	if err != nil {
		return err
	}
	settings, err := rules.ParseAndNormalizeSettings(rawRules)
	if err != nil {
		return err
	}
	eng, err := rules.Compile(settings)
	if err != nil {
		return err
	}
	var tm *toolmap.Mapper
	if toolMapPath != "" {
		rawTM, err := os.ReadFile(toolMapPath)
		if err != nil {
			return err
		}
		tmCfg, err := toolmap.ParseAndNormalize(rawTM)
		if err != nil {
			return err
		}
		tm, err = toolmap.Compile(tmCfg)
		if err != nil {
			return err
		}
	}
	input, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	out, rep, _, err := eng.ApplyToJSON(input, rules.RequestContext{
		IngressProtocol: protocol,
		RequestedModel:  model,
		ResolvedModel:   model,
		Provider:        provider,
	}, rules.ApplyOptions{
		ToolSchemaInToolDescription: toolSchema,
		CleanToolSchemaExamples:     cleanExamples,
	})
	if err != nil {
		return err
	}
	resp := map[string]any{
		"report": rep,
		"body":   json.RawMessage(out),
	}
	if tm != nil && tm.Active() {
		mapped, rm, err := tm.ApplyToRequestJSON(out, protocol, toolSchema, cleanExamples, nil)
		if err != nil {
			return err
		}
		if rm.HasMappings() {
			resp["body"] = json.RawMessage(mapped)
			resp["toolMappings"] = rm.Forward
		}
	}
	encoded, err := rules.MarshalNoEscape(resp)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(append(encoded, '\n'))
	return err
}
