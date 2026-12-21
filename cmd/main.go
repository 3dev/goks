// Command goks provides a CLI for creating, inspecting, modifying, compacting,
// and migrating encrypted .goks keystore files.
package main

import (
	"fmt"
	"os"

	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

// newRootCmd builds the root Cobra command with SilenceErrors/SilenceUsage so
// main() controls formatted error output and exit codes centrally.
func newRootCmd() *cobra.Command {
	rootCmd := &cobra.Command{
		Use:           "goks",
		Short:         "A tool to create, display and manage encrypted content",
		Long:          "This tool provides commands to generate, inspect, modify, compact, and migrate a Go keystore (.goks) file.",
		SilenceErrors: true,
		SilenceUsage:  true,
	}

	buildVersionCommand(rootCmd)
	buildCreateCommand(rootCmd)
	buildAddCommand(rootCmd)
	buildGetCommand(rootCmd)
	buildDeleteCommand(rootCmd)
	buildListCommand(rootCmd)
	buildStatsCommand(rootCmd)
	buildHexCommand(rootCmd)
	buildCompactCommand(rootCmd)
	buildMigrateCommand(rootCmd)

	return rootCmd
}

func main() {
	if err := newRootCmd().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, color.RedString("error: %v", err))
		os.Exit(1)
	}
}
