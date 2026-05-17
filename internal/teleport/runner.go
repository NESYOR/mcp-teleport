package teleport

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// RunResult holds the output of a subprocess invocation.
type RunResult struct {
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	Truncated bool   `json:"truncated"`
}

// limitedWriter caps how many bytes are written to the underlying buffer.
type limitedWriter struct {
	buf       *bytes.Buffer
	limit     int64
	written   int64
	truncated *bool
}

func (lw *limitedWriter) Write(p []byte) (int, error) {
	remaining := lw.limit - lw.written
	if remaining <= 0 {
		*lw.truncated = true
		return len(p), nil
	}
	if int64(len(p)) > remaining {
		p = p[:remaining]
		*lw.truncated = true
	}
	n, err := lw.buf.Write(p)
	lw.written += int64(n)
	return n, err
}

// allowlistEntry defines what flags and positional args are permitted for a
// specific binary+subcommand combination.
type allowlistEntry struct {
	allowedFlagPrefixes []string
	allowPositionalArgs bool
}

// Runner executes tctl and tsh subprocesses using a static allowlist.
type Runner struct {
	tctlArgs []string
	tshArgs  []string
	allowlist map[string]allowlistEntry
	maxBytes  int64
}

// NewRunner builds a Runner from the given Config.
func NewRunner(cfg Config) *Runner {
	r := &Runner{
		maxBytes: cfg.MaxOutputBytes,
	}

	// Base flags for tctl.
	if cfg.AuthAddr != "" {
		r.tctlArgs = append(r.tctlArgs, "--auth-server="+cfg.AuthAddr)
	}
	if cfg.IdentityFile != "" {
		r.tctlArgs = append(r.tctlArgs, "--identity="+cfg.IdentityFile)
	}
	if cfg.Insecure {
		r.tctlArgs = append(r.tctlArgs, "--insecure")
	}

	// Base flags for tsh.
	if cfg.ProxyAddr != "" {
		r.tshArgs = append(r.tshArgs, "--proxy="+cfg.ProxyAddr)
	}
	if cfg.IdentityFile != "" {
		r.tshArgs = append(r.tshArgs, "--identity="+cfg.IdentityFile)
	}
	if cfg.Insecure {
		r.tshArgs = append(r.tshArgs, "--insecure")
	}

	r.allowlist = buildAllowlist()
	return r
}

// commonTCTLFlags are allowed on every tctl command.
var commonTCTLFlags = []string{
	"--format", "--config", "--auth-server", "--identity", "--insecure",
}

// commonTSHFlags are allowed on every tsh command.
var commonTSHFlags = []string{
	"--proxy", "--identity", "--user", "--format", "--insecure",
}

func merge(base, extra []string) []string {
	out := make([]string, len(base)+len(extra))
	copy(out, base)
	copy(out[len(base):], extra)
	return out
}

func buildAllowlist() map[string]allowlistEntry {
	m := map[string]allowlistEntry{
		// tctl subcommands
		"tctl status":                            {commonTCTLFlags, false},
		"tctl get nodes":                         {merge(commonTCTLFlags, []string{"--namespace"}), false},
		"tctl get proxies":                       {commonTCTLFlags, false},
		"tctl get db_servers":                    {commonTCTLFlags, false},
		"tctl get db":                            {commonTCTLFlags, false},
		"tctl get kube_servers":                  {commonTCTLFlags, false},
		"tctl get kube_cluster":                  {commonTCTLFlags, false},
		"tctl get app_servers":                   {commonTCTLFlags, false},
		"tctl get apps":                          {commonTCTLFlags, false},
		"tctl get windows_desktop_services":      {commonTCTLFlags, false},
		"tctl get windows_desktops":              {commonTCTLFlags, false},
		"tctl get users":                         {commonTCTLFlags, false},
		"tctl get roles":                         {commonTCTLFlags, false},
		"tctl get cert_authorities":              {merge(commonTCTLFlags, []string{"--with-secrets", "--with-secrets=false"}), false},
		"tctl get tokens":                        {commonTCTLFlags, false},
		"tctl get bots":                          {commonTCTLFlags, false},
		"tctl get cluster_auth_preference":       {commonTCTLFlags, false},
		"tctl get session_recording_config":      {commonTCTLFlags, false},
		"tctl get cluster_networking_config":     {commonTCTLFlags, false},
		"tctl get lock":                          {commonTCTLFlags, false},
		"tctl get access_list":                   {commonTCTLFlags, false},
		"tctl audit log export":                  {merge(commonTCTLFlags, []string{"--start", "--end", "--fields", "--code"}), false},
		"tctl proxy ls":                          {commonTCTLFlags, false},
		"tctl auth ls":                           {commonTCTLFlags, false},
		"tctl requests ls":                       {merge(commonTCTLFlags, []string{"--user", "--roles", "--resource", "--reason", "--state"}), false},
		"tctl requests get":                      {commonTCTLFlags, true},
		"tctl requests approve":                  {merge(commonTCTLFlags, []string{"--reason", "--roles", "--annotations"}), true},
		"tctl requests deny":                     {merge(commonTCTLFlags, []string{"--reason", "--annotations"}), true},
		"tctl requests create":                   {merge(commonTCTLFlags, []string{"--roles", "--reason", "--resource", "--user"}), false},
		"tctl inventory status":                  {commonTCTLFlags, false},
		"tctl inventory list":                    {merge(commonTCTLFlags, []string{"--services", "--version", "--older-than", "--newer-than", "--exact-match"}), false},
		"tctl alerts list":                       {merge(commonTCTLFlags, []string{"--verbose"}), false},
		"tctl alerts create":                     {merge(commonTCTLFlags, []string{"--ttl", "--severity", "--labels"}), false},
		"tctl alerts ack":                        {merge(commonTCTLFlags, []string{"--reason", "--ttl"}), true},
		"tctl recordings ls":                     {merge(commonTCTLFlags, []string{"--start", "--end", "--last", "--namespace", "--limit"}), false},
		"tctl acl ls":                            {commonTCTLFlags, false},
		"tctl acl get":                           {commonTCTLFlags, true},
		"tctl bots instances list":               {merge(commonTCTLFlags, []string{"--bot-name", "--limit"}), false},

		// tsh subcommands
		"tsh status":        {commonTSHFlags, false},
		"tsh version":       {commonTSHFlags, false},
		"tsh whoami":        {commonTSHFlags, false},
		"tsh ls":            {merge(commonTSHFlags, []string{"--cluster", "--query", "--labels", "--search"}), false},
		"tsh clusters":      {commonTSHFlags, false},
		"tsh sessions ls":   {merge(commonTSHFlags, []string{"--cluster", "--kind"}), false},
		"tsh request ls":    {commonTSHFlags, false},
		"tsh request show":  {commonTSHFlags, true},
		"tsh request create": {merge(commonTSHFlags, []string{"--roles", "--reason", "--resource"}), false},
		"tsh kube ls":       {merge(commonTSHFlags, []string{"--cluster", "--labels", "--search", "--query"}), false},
		"tsh apps ls":       {merge(commonTSHFlags, []string{"--cluster", "--labels", "--search", "--query"}), false},
		"tsh db ls":         {merge(commonTSHFlags, []string{"--cluster", "--labels", "--search", "--query"}), false},
		"tsh recordings ls": {merge(commonTSHFlags, []string{"--last", "--start", "--end"}), false},
		"tsh mfa ls":        {commonTSHFlags, false},
	}
	return m
}

// flagRe extracts the flag name (up to =) from a flag token.
var flagRe = regexp.MustCompile(`^(--?[a-zA-Z0-9_-]+)(?:=.*)?$`)

// RunTCTL runs a tctl subcommand with optional extra flags.
func (r *Runner) RunTCTL(ctx context.Context, subcommand []string, extraArgs []string) (RunResult, error) {
	key := "tctl " + strings.Join(subcommand, " ")
	return r.run(ctx, "tctl", key, r.tctlArgs, subcommand, extraArgs)
}

// RunTSH runs a tsh subcommand with optional extra flags.
func (r *Runner) RunTSH(ctx context.Context, subcommand []string, extraArgs []string) (RunResult, error) {
	key := "tsh " + strings.Join(subcommand, " ")
	return r.run(ctx, "tsh", key, r.tshArgs, subcommand, extraArgs)
}

func (r *Runner) run(ctx context.Context, binary, cmdKey string, baseArgs, subArgs, extraArgs []string) (RunResult, error) {
	entry, ok := r.allowlist[cmdKey]
	if !ok {
		return RunResult{}, fmt.Errorf("command %q not in allowlist", cmdKey)
	}

	// Validate extra args.
	for _, arg := range extraArgs {
		if strings.HasPrefix(arg, "-") {
			m := flagRe.FindStringSubmatch(arg)
			if m == nil {
				return RunResult{}, fmt.Errorf("invalid flag syntax: %q", arg)
			}
			flagName := m[1]
			if !flagAllowed(flagName, entry.allowedFlagPrefixes) {
				return RunResult{}, fmt.Errorf("flag %q not permitted for command %q", flagName, cmdKey)
			}
		} else {
			if !entry.allowPositionalArgs {
				return RunResult{}, fmt.Errorf("positional argument %q not permitted for command %q", arg, cmdKey)
			}
		}
	}

	args := append(baseArgs, subArgs...)
	args = append(args, extraArgs...)

	var stdoutBuf bytes.Buffer
	var stderrBuf bytes.Buffer
	truncated := false
	lw := &limitedWriter{buf: &stdoutBuf, limit: r.maxBytes, truncated: &truncated}

	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Stdout = lw
	cmd.Stderr = &stderrBuf

	// Enforce timeout independently via the context.
	_ = time.Duration(0) // ensure time import used

	if err := cmd.Run(); err != nil {
		return RunResult{
			Stdout:    stdoutBuf.String(),
			Stderr:    stderrBuf.String(),
			Truncated: truncated,
		}, fmt.Errorf("run %s %s: %w", binary, strings.Join(subArgs, " "), err)
	}

	return RunResult{
		Stdout:    stdoutBuf.String(),
		Stderr:    stderrBuf.String(),
		Truncated: truncated,
	}, nil
}

func flagAllowed(flag string, allowed []string) bool {
	for _, a := range allowed {
		if a == flag {
			return true
		}
	}
	return false
}

// ensure io is used
var _ io.Writer = (*limitedWriter)(nil)
