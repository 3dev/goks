package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/3dev/goks/v2"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

const envPasskey = "GOKS_PASS"

// normalizeFilename appends ".goks" when filename has no extension.
func normalizeFilename(filename string) string {
	if filepath.Ext(filename) == "" {
		return filename + ".goks"
	}
	return filename
}

// resolvePasskey resolves the keystore passkey in order of precedence:
// --pass flag, GOKS_PASS environment variable, then interactive hidden TTY prompt.
func resolvePasskey(cmd *cobra.Command, flagPass string) (string, error) {
	if flagPass != "" {
		return flagPass, nil
	}
	if env := os.Getenv(envPasskey); env != "" {
		return env, nil
	}

	if f, ok := cmd.InOrStdin().(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fmt.Fprint(cmd.ErrOrStderr(), "Enter passkey: ")
		pw, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(cmd.ErrOrStderr())
		if err != nil {
			return "", fmt.Errorf("failed to read passkey: %w", err)
		}
		if len(pw) == 0 {
			return "", goks.ErrEmptyPasskey
		}
		return string(pw), nil
	}

	return "", errors.New("passkey required: provide --pass, set GOKS_PASS, or run interactively")
}

func openKeyStore(cmd *cobra.Command, filename string, flagPass string) (*goks.KeyStore, error) {
	passkey, err := resolvePasskey(cmd, flagPass)
	if err != nil {
		return nil, err
	}
	return goks.Open(normalizeFilename(filename), passkey)
}
