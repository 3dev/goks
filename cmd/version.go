package main

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
)

var version string

func buildVersionCommand(rootCmd *cobra.Command) {
	versionCmd := &cobra.Command{
		Use:   "version",
		Short: "Show the version",
		Long:  "Show the version",
		Run: func(cmd *cobra.Command, args []string) {
			v := strings.TrimSpace(version)
			if v == "" {
				v = "dev"
			}
			fmt.Fprintf(cmd.OutOrStdout(), "goks version is '%s'\n", v)
		},
	}

	rootCmd.AddCommand(versionCmd)
}
