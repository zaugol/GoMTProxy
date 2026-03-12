package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/zaugol/GoMTProxy/internal/api"
	"github.com/zaugol/GoMTProxy/internal/proxy"
	"github.com/zaugol/GoMTProxy/internal/stats"
	"github.com/zaugol/GoMTProxy/internal/user"
)

func main() {
	proxyAddr := flag.String("proxy-addr", "0.0.0.0:443", "Proxy listen address")
	apiAddr := flag.String("api-addr", "127.0.0.1:8080", "API listen address")
	usersFile := flag.String("users-file", "users.json", "Users JSON file path")
	apiKey := flag.String("api-key", "", "API bearer token (empty = no auth)")
	proxyHost := flag.String("proxy-host", "127.0.0.1", "Public proxy hostname for tg:// links")
	proxyPort := flag.Int("proxy-port", 443, "Public proxy port for tg:// links")
	defaultDomain := flag.String("domain", "www.google.com", "Default SNI domain for new user secrets")
	maxConns := flag.Int("max-conns", 4096, "Maximum concurrent connections")
	debug := flag.Bool("debug", false, "Enable debug logging")
	flag.Parse()

	logLevel := slog.LevelInfo
	if *debug {
		logLevel = slog.LevelDebug
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: logLevel})))

	// Initialize components
	userManager, err := user.NewManager(*usersFile)
	if err != nil {
		slog.Error("failed to initialize user manager", "err", err)
		os.Exit(1)
	}

	tracker := stats.NewTracker()

	// Set user names in tracker for existing users
	for _, u := range userManager.ListUsers() {
		tracker.SetUserName(u.ID, u.Name)
	}

	proxyCfg := proxy.Config{
		Listen:         *proxyAddr,
		MaxConnections: *maxConns,
		DefaultDomain:  *defaultDomain,
	}
	proxyServer := proxy.NewServer(proxyCfg, userManager, tracker)

	apiHandler := api.NewHandler(userManager, tracker, *proxyHost, *proxyPort, *apiKey)
	apiServer := api.NewServer(*apiAddr, apiHandler)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Handle signals
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	errCh := make(chan error, 2)

	go func() { errCh <- proxyServer.Serve(ctx) }()
	go func() { errCh <- apiServer.Serve(ctx) }()

	slog.Info("GoMTProxy started",
		"proxy", *proxyAddr,
		"api", *apiAddr,
		"users", userManager.UserCount())

	select {
	case sig := <-sigCh:
		slog.Info("received signal, shutting down", "signal", sig)
		cancel()
	case err := <-errCh:
		if err != nil {
			slog.Error("server error", "err", err)
			cancel()
		}
	}

	// Wait for remaining server to finish
	select {
	case <-errCh:
	default:
	}

	slog.Info("GoMTProxy stopped")
}
