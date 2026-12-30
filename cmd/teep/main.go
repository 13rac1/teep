// Command teep is the CLI entrypoint for the TEE proxy and attestation verifier.
//
// Usage:
//
//	teep serve      [flags]                      Start the proxy server.
//	teep verify     --model M [flags] PROVIDER   Fetch and verify attestation, print report.
//	teep self-check                              Verify this binary's build provenance.
//	teep version                                 Print version information.
//
// Configuration is loaded from $TEEP_CONFIG (TOML) and environment variables.
// See the config package for full documentation.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/peterbourgon/ff/v4"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/capture"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/provider/registry"
	"github.com/13rac1/teep/internal/proxy"
	"github.com/13rac1/teep/internal/reqid"
	"github.com/13rac1/teep/internal/verify"
)

// errSilentExit indicates the command has already printed its output and wants
// a non-zero exit without additional error logging.
var errSilentExit = errors.New("silent exit")

func main() {
	// Root flags — inherited by all subcommands via SetParent.
	rootFlags := ff.NewFlagSet("teep")
	logLevel := rootFlags.StringEnumLong("log-level",
		"log verbosity: debug, info, warn, error",
		"info", "debug", "warn", "error")

	// Serve flags.
	serveFlags := ff.NewFlagSet("serve").SetParent(rootFlags)
	serveOffline := serveFlags.BoolLong("offline",
		"skip external verification (Intel PCS, Proof of Cloud, Certificate Transparency)")
	serveForce := registerForceFlag(serveFlags)

	// Verify flags.
	verifyFlags := ff.NewFlagSet("verify").SetParent(rootFlags)
	model := verifyFlags.StringLong("model", "",
		"model name as known to the provider (required)")
	captureDir := verifyFlags.StringLong("capture", "",
		"save all HTTP traffic to DIR for archival")
	reverifyDir := verifyFlags.StringLong("reverify", "",
		"re-verify from a captured attestation directory")
	verifyOffline := verifyFlags.BoolLong("offline",
		"skip external verification (Intel PCS, Proof of Cloud, Certificate Transparency)")
	updateConfig := verifyFlags.BoolLong("update-config",
		"write observed measurements to the config file ($TEEP_CONFIG)")
	configOut := verifyFlags.StringLong("config-out", "",
		"write updated config to this path instead of $TEEP_CONFIG")

	subcmdFlags := map[string]*ff.FlagSet{
		"serve":  serveFlags,
		"verify": verifyFlags,
	}

	root := &ff.Command{
		Name:  "teep",
		Usage: "teep [--log-level LEVEL] <subcommand> ...",
		Flags: rootFlags,
		Exec: func(_ context.Context, args []string) error {
			if len(args) > 0 {
				fmt.Fprintf(os.Stderr, "teep: unknown subcommand %q\n\n", args[0])
			}
			printOverview()
			return errSilentExit
		},
		Subcommands: []*ff.Command{
			{
				Name:      "serve",
				Usage:     "teep serve [--offline]",
				ShortHelp: "Start the proxy server",
				Flags:     serveFlags,
				Exec: func(ctx context.Context, args []string) error {
					if len(args) != 0 {
						fmt.Fprintf(os.Stderr, "teep serve: unexpected arguments: %v\n\n", args)
						printServeHelp()
						return errSilentExit
					}
					return runServe(ctx, *serveOffline, forceValue(serveForce))
				},
			},
			{
				Name:      "verify",
				Usage:     "teep verify (--model M [flags] PROVIDER | --reverify DIR)",
				ShortHelp: "Fetch and verify attestation, print report",
				Flags:     verifyFlags,
				Exec: func(ctx context.Context, args []string) error {
					if err := verifyArgsConflict(args, verifyFlags); err != nil {
						fmt.Fprintf(os.Stderr, "teep %v\n\n", err)
						printVerifyHelp()
						return errSilentExit
					}
					if *reverifyDir != "" {
						return runReverify(ctx, *reverifyDir)
					}
					if len(args) == 0 {
						fmt.Fprintf(os.Stderr, "teep verify: provider is required\n\n")
						printVerifyHelp()
						return errSilentExit
					}
					if len(args) > 1 {
						fmt.Fprintf(os.Stderr, "teep verify: expected one provider argument, got %d\n\n", len(args))
						printVerifyHelp()
						return errSilentExit
					}
					if *model == "" {
						fmt.Fprintf(os.Stderr, "teep verify: --model is required\n\n")
						printVerifyHelp()
						return errSilentExit
					}
					if *captureDir != "" && *verifyOffline {
						fmt.Fprintf(os.Stderr, "teep verify: --capture and --offline are mutually exclusive\n\n")
						printVerifyHelp()
						return errSilentExit
					}
					if *updateConfig && *configOut == "" && os.Getenv("TEEP_CONFIG") == "" {
						fmt.Fprintf(os.Stderr, "teep verify: --update-config requires $TEEP_CONFIG or --config-out\n\n")
						printVerifyHelp()
						return errSilentExit
					}
					return runVerify(ctx, args[0], *model, *captureDir,
						*verifyOffline, *updateConfig, *configOut)
				},
			},
			{
				Name:      "self-check",
				Usage:     "teep self-check",
				ShortHelp: "Verify this binary's build provenance",
				Exec: func(_ context.Context, args []string) error {
					if len(args) != 0 {
						fmt.Fprintf(os.Stderr, "teep self-check: unexpected arguments: %v\n", args)
						return errSilentExit
					}
					return runSelfCheck()
				},
			},
			{
				Name:      "version",
				Usage:     "teep version",
				ShortHelp: "Print version information",
				Exec: func(_ context.Context, args []string) error {
					if len(args) != 0 {
						fmt.Fprintf(os.Stderr, "teep version: unexpected arguments: %v\n", args)
						return errSilentExit
					}
					return runVersion()
				},
			},
			{
				Name:      "help",
				Usage:     "teep help [TOPIC]",
				ShortHelp: "Show help for a command or topic",
				Exec: func(_ context.Context, args []string) error {
					runHelp(args)
					return nil
				},
			},
		},
	}

	// Parse arguments — handles flag parsing and subcommand selection.
	if err := root.Parse(normalizeArgs(os.Args[1:], rootFlags, subcmdFlags)); err != nil {
		if errors.Is(err, ff.ErrHelp) {
			if sel := root.GetSelected(); sel != nil && sel.Name != "teep" {
				runHelp([]string{sel.Name})
			} else {
				runHelp(nil)
			}
			return
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	// Set slog level between parse and execute — *logLevel is populated after Parse.
	slog.SetDefault(slog.New(reqid.NewHandler(
		slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
			Level: parseSlogLevel(*logLevel),
		}))))

	// Execute the selected subcommand.
	ctx := context.Background()
	if err := root.Run(ctx); err != nil {
		if !errors.Is(err, errSilentExit) {
			slog.Error(err.Error())
		}
		os.Exit(1)
	}
}

// parseSlogLevel converts a string log level to slog.Level, defaulting to Info.
func parseSlogLevel(s string) slog.Level {
	switch s {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// verifyArgsConflict returns an error if --reverify is given with an empty
// directory, or together with a positional provider or with another flag of
// the verify command. A re-verification uses none of them. The flags of a
// parent flag set, such as --log-level, stay allowed. It reads --reverify
// from verifyFlags, so a flag that is given counts also when its value is
// empty.
func verifyArgsConflict(args []string, verifyFlags *ff.FlagSet) error {
	reverify, ok := verifyFlags.GetFlag("reverify")
	if !ok || !reverify.IsSet() {
		return nil
	}
	if reverify.GetValue() == "" {
		return errors.New("verify: --reverify needs a capture directory")
	}
	if len(args) > 0 {
		return errors.New("verify: PROVIDER and --reverify are mutually exclusive")
	}
	return verifyFlags.WalkFlags(func(f ff.Flag) error {
		name, ok := f.GetLongName()
		if f.GetFlags() != ff.Flags(verifyFlags) || name == "reverify" || !f.IsSet() {
			return nil
		}
		shown := "--" + name
		if !ok {
			short, _ := f.GetShortName()
			shown = "-" + string(short)
		}
		return fmt.Errorf("verify: %s and --reverify are mutually exclusive", shown)
	})
}

// normalizeArgs reorders trailing flags in subcommand arguments so they precede
// the first positional (provider) argument. The ff library uses POSIX convention —
// it stops flag parsing at the first non-flag argument — so "serve venice --offline"
// would leave "--offline" unclaimed. normalizeArgs moves trailing flags in front
// of the positional, allowing flags anywhere relative to the provider name.
//
// rootFS is used to consume root-level flags before the subcommand name.
// subcmdFS maps each subcommand name to its ff.FlagSet (with SetParent applied).
func normalizeArgs(args []string, rootFS *ff.FlagSet, subcmdFS map[string]*ff.FlagSet) []string {
	isFlagArg := func(a string) bool {
		return strings.HasPrefix(a, "-") && a != "--"
	}
	flagName := func(a string) string {
		name := strings.TrimLeft(a, "-")
		if i := strings.IndexByte(name, '='); i >= 0 {
			name = name[:i]
		}
		return name
	}
	flagTakesValue := func(fs *ff.FlagSet, name string) bool {
		f, ok := fs.GetFlag(name)
		return ok && f.GetPlaceholder() != ""
	}
	// consumeFlags advances i past flag tokens (and their values), appending to out.
	// Stops at the first non-flag argument or "--".
	consumeFlags := func(fs *ff.FlagSet, i int, out *[]string) int {
		for i < len(args) {
			a := args[i]
			if !isFlagArg(a) {
				break
			}
			*out = append(*out, a)
			i++
			if !strings.Contains(a, "=") && flagTakesValue(fs, flagName(a)) && i < len(args) {
				*out = append(*out, args[i])
				i++
			}
		}
		return i
	}

	// Phase 1: consume root-level flags before the subcommand name.
	prefix := make([]string, 0, 1)
	i := consumeFlags(rootFS, 0, &prefix)

	if i >= len(args) || args[i] == "--" {
		return append(prefix, args[i:]...)
	}

	// args[i] is the subcommand name.
	subcmd := args[i]
	prefix = append(prefix, subcmd)
	i++

	fs, ok := subcmdFS[subcmd]
	if !ok {
		return append(prefix, args[i:]...)
	}

	// Phase 2: consume flags before the first positional.
	var before []string
	i = consumeFlags(fs, i, &before)

	if i >= len(args) {
		return append(prefix, before...)
	}

	// args[i] is the first positional (provider name).
	positional := args[i]
	i++

	// Phase 3: collect trailing flags to move before the positional,
	// and extra positionals to preserve after it.
	var trailing, extra []string
	for i < len(args) {
		a := args[i]
		if a == "--" {
			extra = append(extra, args[i:]...)
			break
		}
		if isFlagArg(a) {
			trailing = append(trailing, a)
			i++
			if !strings.Contains(a, "=") && flagTakesValue(fs, flagName(a)) && i < len(args) {
				trailing = append(trailing, args[i])
				i++
			}
		} else {
			extra = append(extra, a)
			i++
		}
	}

	// Rebuild: root_flags + subcmd + pre_positional_flags + trailing_flags + positional + extras.
	out := make([]string, 0, len(args))
	out = append(out, prefix...)
	out = append(out, before...)
	out = append(out, trailing...)
	out = append(out, positional)
	out = append(out, extra...)
	return out
}

// runServe loads config, activates all providers with resolved API keys, and starts listening.
func runServe(ctx context.Context, offline, force bool) error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	cfg.Offline = offline

	if force {
		cfg.Force = true
		slog.Warn("--force enabled: requests will be forwarded even when enforced attestation factors fail")
	}

	if err := pruneInactiveProviders(cfg.Providers); err != nil {
		return err
	}

	warnUnprotectedServe(slog.Default(), cfg)

	srv, err := proxy.New(cfg)
	if err != nil {
		return fmt.Errorf("proxy init: %w", err)
	}

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)

	err = srv.ListenAndServe(ctx)
	stop()
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("server: %w", err)
	}
	slog.Info("server stopped")
	return nil
}

// warnUnprotectedServe logs a warning when teep serve starts with insufficient
// local access controls for its configured listen address:
//   - On non-loopback addresses (e.g. 0.0.0.0:8337), warn unless both api_key
//     and allowed_hosts are configured.
//   - On loopback addresses, warn when neither api_key nor allowed_hosts is
//     configured (built-in cross-origin protection blocks cross-site browser
//     POSTs, while allowed_hosts blocks DNS rebinding and api_key restricts
//     inference to authenticated callers).
func warnUnprotectedServe(logger *slog.Logger, cfg *config.Config) {
	isLoopback, err := config.IsLoopbackAddr(cfg.ListenAddr)
	if err != nil {
		logger.Warn("cannot parse listen address", "addr", cfg.ListenAddr, "err", err)
		return
	}
	if !isLoopback {
		if cfg.APIKey == "" || len(cfg.AllowedHosts) == 0 {
			logger.Warn("listen address is not loopback without both api_key and allowed_hosts; set api_key (TEEP_API_KEY) to require authentication on inference endpoints and allowed_hosts (TEEP_ALLOWED_HOSTS) to restrict accepted Host headers",
				"addr", cfg.ListenAddr)
		}
		return
	}
	if cfg.APIKey == "" && len(cfg.AllowedHosts) == 0 {
		logger.Warn("no local access controls configured; set api_key (TEEP_API_KEY) to require authentication on inference endpoints or allowed_hosts (TEEP_ALLOWED_HOSTS) to block DNS rebinding across all routes")
	}
}

// pruneInactiveProviders removes providers with empty resolved API keys from providers.
// It modifies the map in place.
// Returns an error if no providers remain after pruning.
func pruneInactiveProviders(providers map[string]*config.Provider) error {
	for name, p := range providers {
		if p == nil {
			return fmt.Errorf("provider %q: config is nil", name)
		}
		if p.APIKey == "" {
			delete(providers, name)
		}
	}
	if len(providers) == 0 {
		return errors.New("no providers configured: set at least one provider API key (e.g. VENICE_API_KEY)")
	}
	names := make([]string, 0, len(providers))
	for name := range providers {
		names = append(names, name)
	}
	slices.Sort(names)
	slog.Info("serve: active providers", "count", len(providers), "names", strings.Join(names, ", "))
	return nil
}

// providerNotFoundError returns a descriptive error when a provider is not configured.
func providerNotFoundError(name string, cfg *config.Config) error {
	if err := registry.Disabled(name); err != nil {
		// TINFOIL_API_KEY does not configure the disabled provider.
		return err
	}
	envVar, known := verify.ProviderEnvVar(name)
	if known && len(cfg.Providers) == 0 {
		return fmt.Errorf("provider %q not configured (set %s or add [providers.%s] to config)", name, envVar, name)
	}
	if known {
		return fmt.Errorf("provider %q not configured (set %s or add [providers.%s] to config; known: %s)", name, envVar, name, knownProviders(cfg))
	}
	return fmt.Errorf("provider %q not found (known: %s)", name, knownProviders(cfg))
}

// runVerify fetches attestation from the named provider, builds the
// verification report, prints it to stdout, and returns an error if any
// enforced factor failed.
func runVerify(ctx context.Context, provider, model, captureDir string, offline, updateConfig bool, configOut string) error {
	if model == "" {
		return errors.New("--model is required")
	}
	if captureDir != "" && offline {
		return errors.New("--capture and --offline are mutually exclusive")
	}

	report, err := runVerification(ctx, &verify.Options{
		ProviderName: provider,
		ModelName:    model,
		CaptureDir:   captureDir,
		Offline:      offline,
	})
	if report != nil {
		fmt.Print(verify.FormatReport(report))
	}
	if err != nil {
		return fmt.Errorf("verification failed: %w", err)
	}

	blocked := report.Blocked()

	if updateConfig || configOut != "" {
		if blocked {
			return errors.New("refusing --update-config: attestation blocked (measurements may be untrustworthy)")
		}
		outPath := configOut
		if outPath == "" {
			outPath = os.Getenv("TEEP_CONFIG")
		}
		if outPath == "" {
			return errors.New("--update-config requires $TEEP_CONFIG or --config-out")
		}
		observed := extractObserved(report)
		if err := config.UpdateConfig(outPath, provider, &observed); err != nil {
			return fmt.Errorf("update config: %w", err)
		}
		fmt.Fprintf(os.Stderr, "Config updated: %s (provider %s)\n", outPath, provider)
	}

	if blocked {
		return errSilentExit
	}
	return nil
}

// runReverify re-verifies attestation from a previously captured directory.
// All HTTP traffic is served from the saved responses via a replay transport.
// It prints the new report, under a header that names this teep and the times
// of the capture, and then compares the report, or the error text of a replay
// that ended with an error, with the captured one. The header is not part of
// the comparison.
func runReverify(ctx context.Context, captureDir string) error {
	result, replayErr := verify.Replay(ctx, captureDir, loadConfig)
	if replayErr != nil {
		replayErr = fmt.Errorf("replay verification failed: %w", replayErr)
	}
	if result == nil {
		return replayErr
	}
	fmt.Print(reverifyHeader(result) + result.Text)

	capturedText, err := capture.LoadReport(captureDir)
	if err != nil {
		return errors.Join(replayErr, fmt.Errorf("read captured report: %w", err))
	}
	if err := verify.CompareReports(capturedText, result.Text); err != nil {
		return errors.Join(replayErr, fmt.Errorf("report comparison failed: %w", err))
	}
	if replayErr != nil {
		return replayErr
	}
	if result.Report.Blocked() {
		return errSilentExit
	}
	return nil
}

// reverifyHeader states which teep re-verified a capture, and the times that
// the result depends on.
func reverifyHeader(result *verify.ReplayResult) string {
	return fmt.Sprintf("Re-verified by:    %s\nCapture time:      %s\nVerification time: %s\n\n",
		buildIdentity(), formatReplayTime(result.CapturedAt), formatReplayTime(result.VerificationTime))
}

// buildIdentity names the version and the commit that the build recorded.
func buildIdentity() string {
	if !versionSet() || !commitSet() {
		return "teep built without version information (build it with make)"
	}
	return "teep " + Version + " (commit " + Commit + ")"
}

func formatReplayTime(t time.Time) string {
	if t.IsZero() {
		return "not recorded; the current time is used"
	}
	return t.UTC().Format(time.RFC3339)
}

// runVerification loads config then delegates to verify.Run.
// Callers set override fields (Client, Nonce, CapturedE2EE) directly on opts
// when needed for testing or replay; leave them zero for normal operation.
func runVerification(ctx context.Context, opts *verify.Options) (*attestation.VerificationReport, error) {
	cfg, cp, err := loadConfig(opts.ProviderName)
	if err != nil {
		return nil, fmt.Errorf("load config: %w", err)
	}
	opts.Config = cfg
	opts.Provider = cp
	return verify.Run(ctx, opts)
}

// extractObserved builds an ObservedMeasurements from the verification report
// metadata. Missing metadata keys result in empty strings (no policy change).
func extractObserved(report *attestation.VerificationReport) config.ObservedMeasurements {
	m := report.Metadata
	return config.ObservedMeasurements{
		MRSeam: m["mrseam"],
		MRTD:   m["mrtd"],
		RTMR0:  m["rtmr0"],
		RTMR1:  m["rtmr1"],
		RTMR2:  m["rtmr2"],
		// RTMR3 omitted: verified via event log replay, varies across instances.

		GatewayMRSeam: m["gateway_mrseam"],
		GatewayMRTD:   m["gateway_mrtd"],
		GatewayRTMR0:  m["gateway_rtmr0"],
		GatewayRTMR1:  m["gateway_rtmr1"],
		GatewayRTMR2:  m["gateway_rtmr2"],
		// Gateway RTMR3 omitted for the same reason as RTMR3.
	}
}

// loadConfig loads the TOML config and looks up the named provider.
func loadConfig(providerName string) (*config.Config, *config.Provider, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, nil, fmt.Errorf("load config: %w", err)
	}
	cp, ok := cfg.Providers[providerName]
	if !ok {
		return nil, nil, providerNotFoundError(providerName, cfg)
	}
	return cfg, cp, nil
}

// knownProviders returns the comma-separated list of provider names from cfg
// in deterministic (sorted) order.
func knownProviders(cfg *config.Config) string {
	names := make([]string, 0, len(cfg.Providers))
	for name := range cfg.Providers {
		names = append(names, name)
	}
	slices.Sort(names)
	return strings.Join(names, ", ")
}
