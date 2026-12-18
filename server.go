package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/tphakala/solidserver-mcp/services"
	"github.com/tphakala/solidserver-mcp/tools"
)

const (
	readTimeout     = 30 * time.Second
	writeTimeout    = 60 * time.Second
	idleTimeout     = 120 * time.Second
	shutdownTimeout = 15 * time.Second

	jsonKeyStatus    = "status"
	jsonKeyTransport = "transport"
	jsonKeyVersion   = "version"

	// socketFileMode restricts the Unix socket to its owner. socketUmask masks
	// group and other bits at bind time so the socket is never briefly
	// world-accessible before the chmod lands.
	socketFileMode = 0o600
	socketUmask    = 0o177
)

// newMCPServer creates an MCP server equipped from the catalog. It is the only
// way a server is built, for stdio and for every http and unix session, so the
// catalog's seal and fence middleware are on every server a client can reach.
func newMCPServer(c *tools.Catalog) *mcp.Server {
	return c.NewServer(&mcp.Implementation{Name: "solidserver-mcp", Version: version})
}

// run is the main entry point for the server logic. It builds the client and
// the tool catalog before any transport binds or reads stdin, so an invalid
// policy stops startup instead of the first request. It logs the effective
// tool policy and, when an allow list is set, a warning that names the exposed
// write tools no configured list limits.
func run(ctx context.Context, cfg *Config, logger *slog.Logger) error {
	logger.Info("solidserver-mcp starting", "version", version, "transport", cfg.Transport)

	client, err := newClientFromConfig(cfg)
	if err != nil {
		return fmt.Errorf("creating solidserver client: %w", err)
	}

	c, err := tools.NewCatalog(&tools.CatalogOptions{
		Access:        cfg.Access,
		Toolsets:      cfg.Toolsets,
		DisabledTools: cfg.DisabledTools,
		Guardrails:    guardrailsFromConfig(cfg),
		Client:        client,
		Logger:        logger,
	})
	if err != nil {
		return err
	}
	logger.Info("tool policy",
		"access", cfg.Access.String(),
		"policy", c.PolicyString(),
		"exposed", len(c.Exposed()),
		"hidden", c.Hidden())
	if unscoped := c.UnscopedWrites(); len(unscoped) > 0 {
		logger.Warn("write tools that no configured allow list constrains", "tools", unscoped)
	}

	switch cfg.Transport {
	case TransportStdio:
		return runStdio(ctx, c, logger)
	case TransportHTTP:
		return runHTTP(ctx, cfg, client, c, logger)
	case TransportUnix:
		return runUnix(ctx, cfg, client, c, logger)
	default:
		return fmt.Errorf("unknown transport %q: expected %q, %q or %q", cfg.Transport, TransportStdio, TransportHTTP, TransportUnix)
	}
}

// newClientFromConfig instantiates an APIClientWrapper configured from Config options.
func newClientFromConfig(cfg *Config) (*services.APIClientWrapper, error) {
	return services.NewSolidServerClientWithOptions(services.ClientOptions{
		Host:        cfg.Host,
		TokenID:     cfg.TokenID,
		TokenSecret: cfg.TokenSecret,
		SSLVerify:   cfg.SSLVerify,
		HTTPTimeout: cfg.HTTPTimeout,
		MaxRetries:  cfg.MaxRetries,
		RateLimit:   cfg.RateLimit,
	})
}

// guardrailsFromConfig extracts guardrails parameters from Config.
func guardrailsFromConfig(cfg *Config) *tools.Guardrails {
	return &tools.Guardrails{
		ProtectedSpaces:  cfg.ProtectedSpaces,
		ProtectedZones:   cfg.ProtectedZones,
		ProtectedSubnets: cfg.ProtectedSubnets,
		AllowedSpaces:    cfg.AllowedSpaces,
		AllowedZones:     cfg.AllowedZones,
		AllowedSubnets:   cfg.AllowedSubnets,
	}
}

// runStdio starts the MCP server on stdin/stdout.
func runStdio(ctx context.Context, c *tools.Catalog, logger *slog.Logger) error {
	s := newMCPServer(c)
	logger.Info("solidserver-mcp ready", "transport", "stdio")
	return s.Run(ctx, &mcp.StdioTransport{})
}

// newHTTPMux builds the HTTP routes served by the http and unix transports. Each
// MCP session gets a server built from the catalog c, so the catalog's policy
// holds for every session. The transportLabel is reported on /health and /ready
// so a client can tell which transport answered.
func newHTTPMux(client *services.APIClientWrapper, logger *slog.Logger, c *tools.Catalog, transportLabel string) *http.ServeMux {
	// Factory function returns an *mcp.Server for each request.
	getServer := func(r *http.Request) *mcp.Server {
		return newMCPServer(c)
	}

	mcpHandler := mcp.NewStreamableHTTPHandler(getServer, &mcp.StreamableHTTPOptions{
		Logger: logger,
	})

	// The MCP SDK applied a zero-value CrossOriginProtection by default up to
	// v1.5.0 and dropped that default in v1.6.0, so the CSRF check has to be
	// wired up explicitly now. Applying it as middleware is what the SDK
	// recommends; the StreamableHTTPOptions.CrossOriginProtection field is
	// deprecated.
	protectedMCPHandler := http.NewCrossOriginProtection().Handler(mcpHandler)

	mux := http.NewServeMux()
	mux.Handle("/mcp", protectedMCPHandler)
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		writeJSON(w, logger, map[string]string{
			jsonKeyStatus:    "ok",
			jsonKeyTransport: transportLabel,
			jsonKeyVersion:   version,
		})
	})
	mux.HandleFunc("/ready", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if client != nil {
			if err := client.ProbeUpstream(r.Context()); err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				writeJSON(w, logger, map[string]any{
					jsonKeyStatus:  "unavailable",
					"error":        err.Error(),
					jsonKeyVersion: version,
				})
				return
			}
		}
		writeJSON(w, logger, map[string]any{
			jsonKeyStatus:    "ready",
			jsonKeyTransport: transportLabel,
			jsonKeyVersion:   version,
		})
	})

	return mux
}

// writeJSON encodes v as the response body. Every value written here is a
// string, so Encode can fail only on the write itself (the client went away);
// the status is already committed by then, so the error is only logged.
func writeJSON(w http.ResponseWriter, logger *slog.Logger, v any) {
	if err := json.NewEncoder(w).Encode(v); err != nil {
		logger.Debug("writing JSON response failed", "error", err)
	}
}

// runHTTP starts the MCP server with the Streamable HTTP transport.
func runHTTP(ctx context.Context, cfg *Config, client *services.APIClientWrapper, c *tools.Catalog, logger *slog.Logger) error {
	mux := newHTTPMux(client, logger, c, TransportHTTP)
	addr := net.JoinHostPort(cfg.HTTPHost, strconv.Itoa(cfg.HTTPPort))
	server := &http.Server{
		Addr:         addr,
		Handler:      mux,
		ReadTimeout:  readTimeout,
		WriteTimeout: writeTimeout,
		IdleTimeout:  idleTimeout,
	}

	logger.Info("solidserver-mcp ready", "transport", TransportHTTP, "address", addr)
	return serveHTTP(ctx, logger, server, nil, TransportHTTP)
}

// serveHTTP runs an *http.Server until the context is cancelled, then shuts it
// down gracefully. When ln is nil it listens on server.Addr (TCP); otherwise it
// serves the supplied listener (used by the Unix socket transport). The
// transportLabel names the transport in shutdown log lines and errors.
func serveHTTP(ctx context.Context, logger *slog.Logger, server *http.Server, ln net.Listener, transportLabel string) error {
	errCh := make(chan error, 1)
	go func() {
		var err error
		if ln == nil {
			err = server.ListenAndServe()
		} else {
			err = server.Serve(ln)
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		logger.Info("shutting down server", "transport", transportLabel)
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			logger.Error("server shutdown error", "transport", transportLabel, "error", err)
			return fmt.Errorf("shutting down %s server: %w", transportLabel, err)
		}
		return nil
	case err := <-errCh:
		if err == nil {
			// Channel closed after a clean stop (ErrServerClosed was filtered in
			// the goroutine); there is no serve error to report.
			return nil
		}
		return fmt.Errorf("%s server error: %w", transportLabel, err)
	}
}

// runUnix starts the MCP server on a Unix domain socket. It serves the same
// mux as the HTTP transport, so /mcp, /health, and /ready and concurrent client
// connections all behave identically over a local socket with no TCP port, with
// the tools, resources and prompts of the catalog c.
func runUnix(ctx context.Context, cfg *Config, client *services.APIClientWrapper, c *tools.Catalog, logger *slog.Logger) error {
	mux := newHTTPMux(client, logger, c, TransportUnix)

	ln, err := listenUnixSocket(ctx, cfg.SocketPath, logger)
	if err != nil {
		return err
	}
	// Unlink the socket on any return path (graceful shutdown or serve error).
	// ctx is the signal.NotifyContext from runMain, so SIGINT/SIGTERM cancels it,
	// serveHTTP returns, and this removes the socket file.
	defer func() {
		if rmErr := os.Remove(cfg.SocketPath); rmErr != nil && !os.IsNotExist(rmErr) {
			logger.Warn("could not remove socket file", "socket", cfg.SocketPath, "error", rmErr)
		}
	}()

	server := &http.Server{
		Handler:      mux,
		ReadTimeout:  readTimeout,
		WriteTimeout: writeTimeout,
		IdleTimeout:  idleTimeout,
	}

	logger.Info("solidserver-mcp ready", "transport", TransportUnix, "socket", cfg.SocketPath)
	return serveHTTP(ctx, logger, server, ln, TransportUnix)
}

// listenUnixSocket binds a Unix domain socket at path. It removes a stale socket
// left by a previous run first, then delegates the actual bind to the
// platform-specific bindUnixSocket (owner-only permissions are enforced there,
// via a tight umask plus chmod on Unix; Windows has no umask and relies on
// directory ACLs).
func listenUnixSocket(ctx context.Context, path string, logger *slog.Logger) (net.Listener, error) {
	if info, statErr := os.Stat(path); statErr == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("refusing to bind Unix socket: %q exists and is not a socket", path)
		}
		if rmErr := os.Remove(path); rmErr != nil {
			return nil, fmt.Errorf("removing stale socket %q: %w", path, rmErr)
		}
		logger.Debug("removed stale socket", "socket", path)
	}
	return bindUnixSocket(ctx, path)
}
